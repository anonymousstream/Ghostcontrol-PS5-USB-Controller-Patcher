/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Ephemeral HTTP/HTTPS server: one accept() per call (never a drain loop), one poll event per
 * connection, memory BIOs so no SSL_* call blocks, no SSL state on plain :80, bounded buffers
 * throughout. A clearcut SNI is refused with the raw alert on the socket. Connections are kept
 * alive (HTTP/1.1) like the Python and ESP32 receivers. No malloc: buffers live in the conn or
 * on the stack. */
#include "gc_stadiacast_internal.h"
#include "gc_stadiacast_net.h"
#include "gc_stadiacast_certs.h"
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#define IO_CHUNK 2048u  /* bytes per socket or SSL transfer */
#define FLUSH_MAX 8u    /* bounded wbio drains per poll event */
#define HELLO_MAX 1024u /* a ClientHello bigger than this is not sane */
#define S_CLOSE(c) do { if ((c)->fd >= 0) close((c)->fd); SSL_free((c)->ssl); \
                        memset((c), 0, sizeof *(c)); (c)->fd = -1; } while (0)

static SSL_CTX *g_http_tls; /* :443, TLS1.2 only, never verifies */

/* Leaf + intermediates + key, exactly as gc_stadiacast_dtls.c loads them. */
static int s_load_cred(SSL_CTX *ctx)
{
    BIO *mem = BIO_new_mem_buf(gcs_tls_fullchain_pem, (int)gcs_tls_fullchain_pem_len);
    X509 *leaf, *ca; EVP_PKEY *pk; int ok;
    if (mem == NULL) return -1;
    leaf = PEM_read_bio_X509(mem, NULL, NULL, NULL);
    if (leaf == NULL || SSL_CTX_use_certificate(ctx, leaf) != 1) goto fail;
    X509_free(leaf);
    while ((ca = PEM_read_bio_X509(mem, NULL, NULL, NULL)) != NULL)
        if (SSL_CTX_add_extra_chain_cert(ctx, ca) != 1) { X509_free(ca); goto fail; }
    ERR_clear_error(); /* the end-of-chain read always queues an error */
    BIO_free(mem);
    mem = BIO_new_mem_buf(gcs_tls_privkey_pem, (int)gcs_tls_privkey_pem_len);
    if (mem == NULL) return -1;
    pk = PEM_read_bio_PrivateKey(mem, NULL, NULL, NULL);
    BIO_free(mem);
    if (pk == NULL) return -1;
    ok = SSL_CTX_use_PrivateKey(ctx, pk);
    EVP_PKEY_free(pk);
    return (ok == 1 && SSL_CTX_check_private_key(ctx) == 1) ? 0 : -1;
fail:
    BIO_free(mem);
    return -1;
}
int gcs_sc_http_init(void)
{
    SSL_CTX *ctx;
    if (g_http_tls != NULL) return 1; /* idempotent */
    if ((ctx = SSL_CTX_new(TLS_server_method())) == NULL) return 0;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) != 1 || s_load_cred(ctx) != 0) {
        SSL_CTX_free(ctx); gcs_sc_log("stadiacast: https context init failed"); return 0;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); /* the controller is the only peer */
    g_http_tls = ctx;
    return 1;
}
void gcs_sc_http_shutdown(void) { SSL_CTX_free(g_http_tls); g_http_tls = NULL; }
/* Drain wbio to the socket, pushing unsent bytes back so nothing is lost. */
static void s_flush(GcsScHttpConn *c)
{
    uint8_t buf[IO_CHUNK]; unsigned t;
    for (t = 0u; t < FLUSH_MAX; t++) {
        size_t pend = BIO_ctrl_pending(c->wbio); ssize_t sent; int got;
        if (pend == 0u) return;
        if (pend > sizeof buf) pend = sizeof buf;
        if ((got = BIO_read(c->wbio, buf, (int)pend)) <= 0) return;
        do { sent = send(c->fd, buf, (size_t)got, 0); } while (sent < 0 && errno == EINTR);
        if (sent < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) (void)BIO_write(c->wbio, buf, got);
            else c->state = GCS_SC_HCL_CLOSE;
            return;
        }
        if (sent < (ssize_t)got) { (void)BIO_write(c->wbio, buf + sent, got - (int)sent); return; }
    }
}
/* One read for either transport: 1 = bytes added to req, 0 = nothing yet, -1 = closed/error.
 * TLS ciphertext is staged into rbio first, so SSL_read() decrypts without blocking. */
static int s_recv(GcsScHttpConn *c)
{
    uint8_t buf[IO_CHUNK];
    size_t room = sizeof c->req - c->req_len, added = 0u; ssize_t got; int fin = 0;
    if (room == 0u) return 0; /* head is full: the caller answers 431 */
    if (room > sizeof buf) room = sizeof buf;
    do { got = recv(c->fd, c->is_tls ? buf : c->req + c->req_len,
                    c->is_tls ? sizeof buf : room, 0); } while (got < 0 && errno == EINTR);
    if (!c->is_tls) {
        if (got == 0) return -1; /* peer closed */
        if (got < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
        c->req_len += (size_t)got;
        return 1;
    }
    /* Stage whatever ciphertext arrived, then always try to decrypt: rbio may already hold
     * application data that came in with the Finished message, with no new bytes to read. */
    if (got > 0) { if (BIO_write(c->rbio, buf, (int)got) <= 0) return -1; }
    else if (got == 0) fin = 1; /* TCP FIN */
    else if (errno != EAGAIN && errno != EWOULDBLOCK) return -1;
    /* Drain OpenSSL completely: records already inside it raise no further socket event. */
    while (c->req_len < sizeof c->req) {
        size_t want = sizeof c->req - c->req_len; int ret;
        if (want > IO_CHUNK) want = IO_CHUNK;
        ret = SSL_read(c->ssl, c->req + c->req_len, (int)want);
        if (ret <= 0) {
            long err = (long)SSL_get_error(c->ssl, ret);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
            return added != 0u ? 1 : -1;
        }
        c->req_len += (size_t)ret; added += (size_t)ret;
    }
    if (added == 0u && fin) return -1;
    return added != 0u ? 1 : 0;
}
int gcs_sc_http_accept(int is_tls)
{
    GcsScRuntime *rt = gcs_sc_rt(); GcsScHttpConn *c = NULL; SSL *ssl = NULL;
    BIO *rbio = NULL, *wbio = NULL; int fd, i, idx = -1;
    if (rt == NULL) return -1;
    fd = accept(is_tls ? rt->https_fd : rt->http_fd, NULL, NULL);
    if (fd < 0) return 0; /* EAGAIN or transient: next poll, never a drain loop */
    for (i = 0; i < GCS_SC_HTTP_MAX_CONNS; i++)
        if (rt->conns[i].state == GCS_SC_HCL_FREE) { idx = i; break; }
    if (idx < 0) { close(fd); gcs_sc_log("stadiacast: http connection table full"); return 0; }
    c = &rt->conns[idx]; memset(c, 0, sizeof *c);
    c->fd = fd; c->is_tls = is_tls ? 1 : 0; c->idx = idx;
    c->opened_ms = gcs_sc_now_ms(); c->last_io_ms = c->opened_ms;
    if (!c->is_tls) { c->state = GCS_SC_HCL_READ_REQUEST; return idx; }
    if (g_http_tls == NULL || (ssl = SSL_new(g_http_tls)) == NULL) goto fail;
    rbio = BIO_new(BIO_s_mem());
    if (rbio != NULL) wbio = BIO_new(BIO_s_mem());
    if (rbio == NULL || wbio == NULL) goto fail;
    SSL_set_bio(ssl, rbio, wbio); /* ownership of both BIOs moves to ssl */
    c->ssl = ssl; c->rbio = rbio; c->wbio = wbio;
    SSL_set_accept_state(ssl); /* we are the server: never SSL_set_connect_state */
    c->state = GCS_SC_HCL_WAIT_HELLO;
    return idx;
fail:
    BIO_free(rbio); BIO_free(wbio); SSL_free(ssl); close(fd);
    memset(c, 0, sizeof *c); c->fd = -1;
    return -1;
}
static void s_read_request(GcsScHttpConn *c);
/* Feed one chunk to rbio; while waiting for the hello also sniff its SNI, then hand the
 * connection to OpenSSL. Everything is memory-BIO based, so no step can block. */
static void s_tls_pump(GcsScHttpConn *c)
{
    uint8_t buf[IO_CHUNK];
    size_t room = sizeof buf; ssize_t got; int ret; long err;
    if (c->state == GCS_SC_HCL_WAIT_HELLO) {
        size_t left = sizeof c->req - c->req_len;
        if (left == 0u) { S_CLOSE(c); return; } /* no SNI in a whole buffer: not sane */
        if (left < room) room = left;
    }
    do { got = recv(c->fd, buf, room, 0); } while (got < 0 && errno == EINTR);
    if (got == 0) { S_CLOSE(c); return; } /* peer closed */
    if (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK) { S_CLOSE(c); return; }
    if (got > 0) {
        if (BIO_write(c->rbio, buf, (int)got) <= 0) { S_CLOSE(c); return; }
        if (c->state == GCS_SC_HCL_WAIT_HELLO) { /* keep a copy for the SNI sniff */
            memcpy(c->req + c->req_len, buf, (size_t)got); c->req_len += (size_t)got;
        }
    }
    if (c->state == GCS_SC_HCL_WAIT_HELLO) {
        if (gcs_tls_parse_sni(c->req, c->req_len, c->peer_sni, sizeof c->peer_sni) != 1) {
            if (c->req_len >= (size_t)HELLO_MAX) S_CLOSE(c);
            return; /* need the whole ClientHello before judging it */
        }
        if (gcs_tls_sni_is_blocked(c->peer_sni)) {
            /* Must bypass SSL: this handshake has to fail here, and the controller only backs
             * off when it sees this exact alert on the wire. */
            uint8_t alert[GCS_ALERT_BYTES_LEN];
            size_t n = gcs_tls_build_refuse_alert(alert, sizeof alert), off = 0u;
            while (off < n) {
                ssize_t s;
                do { s = send(c->fd, alert + off, n - off, 0); } while (s < 0 && errno == EINTR);
                if (s <= 0) break;
                off += (size_t)s;
            }
            gcs_sc_log("stadiacast: refused clearcut SNI");
            S_CLOSE(c);
            return;
        }
        c->state = GCS_SC_HCL_HANDSHAKE; c->req_len = 0u; /* rbio owns the hello now */
    }
    ret = SSL_do_handshake(c->ssl);
    if (ret == 1) {
        gcs_sc_log("stadiacast: http conn %d TLS up '%s' (resumed=%d)", c->idx, c->peer_sni,
                   (int)SSL_session_reused(c->ssl));
        c->state = GCS_SC_HCL_READ_REQUEST; c->req_len = 0u;
        s_flush(c);
        if (c->state == GCS_SC_HCL_CLOSE) { S_CLOSE(c); return; }
        s_read_request(c); /* early application data may already sit inside OpenSSL */
        return;
    }
    if ((err = (long)SSL_get_error(c->ssl, ret)) != SSL_ERROR_WANT_READ &&
             err != SSL_ERROR_WANT_WRITE) {
        gcs_sc_log("stadiacast: TLS handshake failed for '%s' (ssl error %ld: %s)", c->peer_sni,
                   err, ERR_error_string(ERR_peek_last_error(), NULL));
        S_CLOSE(c); return;
    }
    s_flush(c); /* ship the server flight (or the tail of the finished one) */
    if (c->state == GCS_SC_HCL_CLOSE) S_CLOSE(c);
}
/* One log line for a request we cannot serve; non-printable bytes of the head shown as '.'. */
static void s_log_bad(const GcsScHttpConn *c, const char *what)
{
    char head[61]; size_t i;
    for (i = 0u; i < sizeof head - 1u && i < c->req_len; i++)
        head[i] = (c->req[i] >= 0x20 && c->req[i] < 0x7f) ? (char)c->req[i] : '.';
    head[i] = '\0';
    gcs_sc_log("stadiacast: http conn %d '%s': %s (%u bytes buffered, head '%.60s')", c->idx,
               c->peer_sni, what, (unsigned)c->req_len, head);
}
/* Answer whatever the request buffer now holds: route it, or fail with 400/404/431. */
static void s_read_request(GcsScHttpConn *c)
{
    const uint8_t *body = NULL;
    size_t blen = 0u, rout = 0u;
    char rbody[GCS_SC_HTTP_RESPONSE_MAX];
    int r, parsed, status = 0, log_it = 0;
    if (c->is_tls) { /* finish a stalled handshake flight before reading app data */
        s_flush(c);
        if (c->state == GCS_SC_HCL_CLOSE) { S_CLOSE(c); return; }
    }
    if ((r = s_recv(c)) < 0) {
        if (c->req_len > 0u || c->requests == 0u)
            gcs_sc_log("stadiacast: http conn %d '%s' closed by peer (%u requests, %u bytes unparsed)",
                       c->idx, c->peer_sni, c->requests, (unsigned)c->req_len);
        S_CLOSE(c); return;
    }
    parsed = gcs_sc_http_parse_request(c, &body, &blen);
    if (parsed == 0) {
        if (c->req_len < (size_t)GCS_SC_HTTP_REQUEST_MAX) {
            if (c->expect_continue && !c->continue_sent) {
                static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
                if (c->is_tls) { (void)SSL_write(c->ssl, cont, (int)(sizeof cont - 1u)); s_flush(c); }
                else (void)send(c->fd, cont, sizeof cont - 1u, 0);
                c->continue_sent = 1;
                gcs_sc_log("stadiacast: http conn %d: sent 100 Continue", c->idx);
                if (c->state == GCS_SC_HCL_CLOSE) S_CLOSE(c);
            }
            return; /* need more */
        }
        s_log_bad(c, "head too large");
        (void)gcs_sc_http_build_response(c, 431, NULL, 0u); /* the head cannot fit */
    } else if (parsed < 0) {
        s_log_bad(c, parsed == -2 ? "chunked body unsupported" : "bad request");
        (void)gcs_sc_http_build_response(c, 400, NULL, 0u);
    } else {
        if (!gcs_sc_route(c->method, c->path, body, blen, c->is_tls,
                          rbody, sizeof rbody, &rout, &status)) { status = 404; rout = 0u; }
        if (!strcmp(c->path, "/gmsg") && rout == 0u) {
            c->empty_polls++;
            if (c->empty_polls <= 3u) log_it = 1;
            else if (c->empty_polls % 100u == 0u)
                gcs_sc_log("stadiacast: gmsg: %u empty polls", c->empty_polls);
        } else log_it = 1;
        if (log_it)
            gcs_sc_log("stadiacast: %s %s%s -> %d (%u bytes in) [conn %d req %u]", c->method,
                       c->peer_sni, c->path, status, (unsigned)blen, c->idx, c->requests);
        (void)gcs_sc_http_build_response(c, status, (const uint8_t *)rbody, rout);
    }
    c->state = GCS_SC_HCL_WRITE_RESPONSE;
}
/* Ready the connection for the next request; a pipelined one may already be buffered. */
static void s_next_request(GcsScHttpConn *c)
{
    size_t left = (c->req_consumed <= c->req_len) ? c->req_len - c->req_consumed : 0u;
    if (left != 0u) memmove(c->req, c->req + c->req_consumed, left);
    c->req_len = left; c->req_consumed = 0u;
    c->resp_len = 0u; c->resp_used = 0u;
    c->method[0] = '\0'; c->path[0] = '\0';
    c->keep_alive = 0; c->expect_continue = 0; c->continue_sent = 0;
    c->requests++;
    c->state = GCS_SC_HCL_READ_REQUEST;
    c->last_io_ms = gcs_sc_now_ms();
    s_read_request(c);
}
/* Resume a partial write on each event; close once everything is out. */
static void s_write_response(GcsScHttpConn *c)
{
    if (c->is_tls) {
        if (c->resp_used < c->resp_len) {
            int ret = SSL_write(c->ssl, c->resp + c->resp_used, (int)(c->resp_len - c->resp_used));
            if (ret > 0) c->resp_used += (size_t)ret;
            else {
                long err = (long)SSL_get_error(c->ssl, ret);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) { S_CLOSE(c); return; }
            }
        }
        s_flush(c);
        if (c->state == GCS_SC_HCL_CLOSE) { S_CLOSE(c); return; }
        if (c->resp_used < c->resp_len || BIO_ctrl_pending(c->wbio) != 0u) return;
    } else if (c->resp_used < c->resp_len) {
        ssize_t sent;
        do { sent = send(c->fd, c->resp + c->resp_used, c->resp_len - c->resp_used, 0); }
        while (sent < 0 && errno == EINTR);
        if (sent > 0) c->resp_used += (size_t)sent;
        else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) { S_CLOSE(c); return; }
        if (c->resp_used < c->resp_len) return; /* resume on the next writable event */
    }
    if (c->keep_alive) s_next_request(c);
    else S_CLOSE(c);
}
void gcs_sc_http_on_event(int conn_index)
{
    GcsScRuntime *rt = gcs_sc_rt(); GcsScHttpConn *c;
    if (rt == NULL || conn_index < 0 || conn_index >= GCS_SC_HTTP_MAX_CONNS) return;
    c = &rt->conns[conn_index];
    if (c->state == GCS_SC_HCL_FREE) return;
    c->last_io_ms = gcs_sc_now_ms();
    switch (c->state) {
    case GCS_SC_HCL_WAIT_HELLO: case GCS_SC_HCL_HANDSHAKE: s_tls_pump(c); break;
    case GCS_SC_HCL_READ_REQUEST: s_read_request(c); break;
    case GCS_SC_HCL_WRITE_RESPONSE: s_write_response(c); break;
    case GCS_SC_HCL_CLOSE: S_CLOSE(c); break;
    default: break; /* FREE, already handled above */
    }
}
void gcs_sc_http_tick(uint64_t now_ms)
{
    GcsScRuntime *rt = gcs_sc_rt(); int i;
    if (rt == NULL) return;
    for (i = 0; i < GCS_SC_HTTP_MAX_CONNS; i++) {
        GcsScHttpConn *c = &rt->conns[i];
        if (c->state != GCS_SC_HCL_FREE && now_ms >= c->last_io_ms &&
            now_ms - c->last_io_ms >= (uint64_t)GCS_SC_HTTP_IDLE_MS) {
            if (c->requests == 0u || c->req_len > 0u)
                gcs_sc_log("stadiacast: http conn %d '%s' idle close (%u requests, %u bytes unparsed)",
                           c->idx, c->peer_sni, c->requests, (unsigned)c->req_len);
            S_CLOSE(c);
        }
    }
}
short gcs_sc_http_poll_events(int i)
{
    GcsScRuntime *rt = gcs_sc_rt(); const GcsScHttpConn *c;
    short ev = POLLIN;
    if (rt == NULL || i < 0 || i >= GCS_SC_HTTP_MAX_CONNS) return POLLIN;
    c = &rt->conns[i];
    if (c->state == GCS_SC_HCL_WRITE_RESPONSE) return (short)(POLLIN | POLLOUT);
    if (c->state == GCS_SC_HCL_CLOSE) return POLLOUT;
    if (c->is_tls && c->wbio != NULL && BIO_ctrl_pending(c->wbio) > 0u) ev = (short)(ev | POLLOUT);
    return ev;
}
void gcs_sc_http_close_all(void)
{
    GcsScRuntime *rt = gcs_sc_rt(); int i;
    if (rt == NULL) return;
    for (i = 0; i < GCS_SC_HTTP_MAX_CONNS; i++) {
        GcsScHttpConn *c = &rt->conns[i];
        if (c->state != GCS_SC_HCL_FREE || c->ssl != NULL) S_CLOSE(c);
    }
}
