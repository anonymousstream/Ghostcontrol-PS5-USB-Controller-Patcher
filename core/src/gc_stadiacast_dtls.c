/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Both contexts are built once from the in-memory Stadia credential, pinned to
 * TLS 1.2 on both bounds, with SSL_VERIFY_NONE (the controller cert is not
 * verified). DTLS carries SRTP_AES128_CM_SHA1_80 and no cookie callbacks.
 * SSL_set_mtu is unused: GCS_TL_MAX_FRAGMENT plus gcs_dtls_split_datagrams()
 * keep each record inside one MTU. feed() never reads app data; read_app() does. */
#include "gc_stadiacast_dtls.h"

#include <string.h>
#include <sys/time.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include "gc_stadiacast_certs.h"

#define TL_PUMP_BUF 8192u /* largest record set drained by one pump() */
static SSL_CTX *g_tls_ctx, *g_dtls_ctx;
static GcsTlLink g_links[GCS_TL_MAX_LINKS];

/* Load leaf + intermediates + key. 0 ok, -1 fail. The ctx owns the extra chain
 * certs, so only the failure path frees them. */
static int tl_ctx_credential(SSL_CTX *ctx)
{
    BIO *mem = BIO_new_mem_buf(gcs_tls_fullchain_pem, (int)gcs_tls_fullchain_pem_len);
    X509 *leaf, *ca;
    EVP_PKEY *pk;
    int ok;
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

/* New server ctx with the shared policy; dgram adds the DTLS extras. */
static int tl_ctx_new(const SSL_METHOD *meth, int dgram, SSL_CTX **out)
{
    SSL_CTX *ctx = SSL_CTX_new(meth);
    if (ctx == NULL) return -1;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_send_fragment(ctx, GCS_TL_MAX_FRAGMENT) != 1 ||
        (dgram && SSL_CTX_set_tlsext_use_srtp(ctx, "SRTP_AES128_CM_SHA1_80") != 0) ||
        tl_ctx_credential(ctx) != 0) {
        SSL_CTX_free(ctx);
        return -1;
    }
    *out = ctx;    return 0;
}

int gcs_tl_ready(void) { return (g_tls_ctx != NULL && g_dtls_ctx != NULL) ? 1 : 0; }

int gcs_tl_fingerprint(char *out, size_t cap)
{
    static const char hex[] = "0123456789ABCDEF";
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int n = 0, i;
    X509 *cert;
    size_t pos;
    if (out == NULL || g_dtls_ctx == NULL) return 0;
    cert = SSL_CTX_get0_certificate(g_dtls_ctx);
    if (cert == NULL || X509_digest(cert, EVP_sha256(), md, &n) != 1 || n == 0u) return 0;
    if (cap < 8u + 3u * (size_t)n) return 0;
    memcpy(out, "sha-256 ", 8u);
    pos = 8u;
    for (i = 0; i < n; i++) {
        if (i) out[pos++] = ':';
        out[pos++] = hex[md[i] >> 4];
        out[pos++] = hex[md[i] & 15u];
    }
    out[pos] = '\0';
    return 1;
}

int gcs_tl_init(void)
{
    SSL_CTX *tls = NULL, *dtls = NULL;
    if (gcs_tl_ready()) return 0;
    if (tl_ctx_new(TLS_server_method(), 0, &tls) != 0) return -1;
    if (tl_ctx_new(DTLS_server_method(), 1, &dtls) != 0) { SSL_CTX_free(tls); return -1; }
    g_tls_ctx = tls;
    g_dtls_ctx = dtls;
    return 0;
}

void gcs_tl_shutdown(void)
{
    SSL_CTX_free(g_tls_ctx);
    SSL_CTX_free(g_dtls_ctx);
    g_tls_ctx = g_dtls_ctx = NULL;
}

GcsTlLink *gcs_tl_at(int idx)
{
    if (idx < 0 || idx >= GCS_TL_MAX_LINKS || !g_links[idx].in_use) return NULL;
    return &g_links[idx];
}

int gcs_tl_open(int slot, int is_game, GcsTlTransport transport,
                uint32_t peer_ip_be, uint16_t peer_port, uint64_t now_ms)
{
    GcsTlLink *ln = NULL;
    SSL *ssl;
    BIO *rbio, *wbio = NULL;
    int i;
    if (!gcs_tl_ready()) return -1;
    if (transport != GCS_TL_TRANSPORT_STREAM && transport != GCS_TL_TRANSPORT_DGRAM)
        return -1;
    for (i = 0; i < GCS_TL_MAX_LINKS && ln == NULL; i++)
        if (!g_links[i].in_use) ln = &g_links[i];
    if (ln == NULL) return -1;
    ssl = SSL_new(transport == GCS_TL_TRANSPORT_DGRAM ? g_dtls_ctx : g_tls_ctx);
    if (ssl == NULL) return -1;
    rbio = BIO_new(BIO_s_mem());
    if (rbio != NULL) wbio = BIO_new(BIO_s_mem());
    if (rbio == NULL || wbio == NULL) { /* BIO_free(NULL) is a no-op */
        BIO_free(rbio); BIO_free(wbio); SSL_free(ssl);
        return -1;
    }
    SSL_set_bio(ssl, rbio, wbio); /* ownership of both BIOs moves to ssl */
    SSL_set_accept_state(ssl);
    *ln = (GcsTlLink){ .in_use = 1, .slot = slot, .is_game = is_game ? 1 : 0,
                       .transport = transport, .state = GCS_TL_ST_HANDSHAKE,
                       .ssl = ssl, .rbio = rbio, .wbio = wbio,
                       .peer_ip_be = peer_ip_be, .peer_port = peer_port,
                       .opened_ms = now_ms, .last_activity_ms = now_ms };
    return i - 1;
}

void gcs_tl_close(int idx)
{
    if (idx < 0 || idx >= GCS_TL_MAX_LINKS) return;
    SSL_free(g_links[idx].ssl); /* frees the BIOs too; NULL is a no-op */
    memset(&g_links[idx], 0, sizeof g_links[idx]);
}

/* Classify the latest SSL_* result and settle the link. 1 data, 0 retry, -1. */
static int tl_post(GcsTlLink *ln, int ret)
{
    long err = (long)SSL_get_error(ln->ssl, ret);
    GcsTlResult r = gcs_tl_classify(ret, err);
    if (ret > 0) return 1;
    if (r == GCS_TL_R_ZERO) ln->state = GCS_TL_ST_CLOSED;
    else if (r == GCS_TL_R_FATAL) {
        ln->state = GCS_TL_ST_FAILED;
        ln->last_error = err;
        return -1;
    }
    return 0;
}

int gcs_tl_feed(int idx, const uint8_t *data, size_t len, uint64_t now_ms)
{
    GcsTlLink *ln = gcs_tl_at(idx);
    GcsTlResult r;
    long err;
    int ret;
    if (ln == NULL || len > 0x7fffffffu || (len > 0u && data == NULL)) return -1;
    if (len > 0u) {
        if (BIO_write(ln->rbio, data, (int)len) <= 0) return -1;
        ln->bytes_in += (uint64_t)len;
    }
    ln->last_activity_ms = now_ms;
    if (ln->state == GCS_TL_ST_CONNECTED)
        return (ln->transport == GCS_TL_TRANSPORT_DGRAM) ? 1 : 0;
    if (ln->state != GCS_TL_ST_HANDSHAKE)
        return (ln->state == GCS_TL_ST_FAILED) ? -1 : 0;
    /* App data is never read here; it stays in the BIO for gcs_tl_read_app(). */
    ret = SSL_do_handshake(ln->ssl);
    if (ret > 0) {
        ln->state = GCS_TL_ST_CONNECTED;
        ln->handshake_ms = (now_ms >= ln->opened_ms) ? now_ms - ln->opened_ms : 0u;
        return 1;
    }
    err = (long)SSL_get_error(ln->ssl, ret);
    r = gcs_tl_classify(ret, err);
    if (r == GCS_TL_R_ZERO) { ln->state = GCS_TL_ST_CLOSED; return 1; }
    if (r != GCS_TL_R_FATAL) return 0; /* WANT_READ / WANT_WRITE / NONE */
    ln->state = GCS_TL_ST_FAILED;
    ln->last_error = err;
    return -1;
}

/* Longest prefix of n bytes made of whole DTLS records (13-byte header with a
 * big-endian length at +11). */
static size_t tl_dtls_prefix(const uint8_t *b, size_t n)
{
    size_t off = 0;
    while (n - off >= (size_t)GCS_DTLS_RECORD_HEADER_LEN) {
        size_t rl = (size_t)GCS_DTLS_RECORD_HEADER_LEN
                    + (((size_t)b[off + 11u] << 8) | (size_t)b[off + 12u]);
        if (rl > n - off) break;
        off += rl;
    }
    return off;
}

int gcs_tl_pump(int idx, size_t mtu, GcsDgramEmit emit, void *ctx, uint64_t now_ms)
{
    GcsTlLink *ln = gcs_tl_at(idx);
    uint8_t buf[TL_PUMP_BUF];
    size_t pend, got, off = 0;
    int emitted = 0;
    if (ln == NULL || emit == NULL) return -1;
    pend = BIO_ctrl_pending(ln->wbio);
    if (pend == 0u) return 0;
    if (pend > (size_t)TL_PUMP_BUF) pend = (size_t)TL_PUMP_BUF;
    got = (size_t)BIO_read(ln->wbio, buf, (int)pend);
    if (got == 0u || got == (size_t)-1) return 0;
    ln->last_activity_ms = now_ms;
    if (ln->transport == GCS_TL_TRANSPORT_DGRAM) {
        size_t whole = tl_dtls_prefix(buf, got);
        size_t m = (mtu != 0u) ? mtu : (size_t)GCS_TL_MTU_DEFAULT;
        emitted = (int)gcs_dtls_split_datagrams(buf, whole, m, emit, ctx);
        ln->bytes_out += (uint64_t)whole;
        if (whole == 0u && got > 0u) { ln->state = GCS_TL_ST_FAILED; return -1; }
        /* A straddling tail goes back into the BIO so nothing is dropped. */
        if (whole < got && BIO_write(ln->wbio, buf + whole, (int)(got - whole)) <= 0)
            return -1;
        return (whole > 0u && emitted == 0) ? -1 : emitted; /* malformed */
    }
    while (off < got) { /* STREAM: one record per emit(), never merged */
        size_t rl = gcs_tls_record_len(buf + off, got - off);
        if (rl == 0u || emit(ctx, buf + off, rl) == 0) break;
        off += rl;
        emitted++;
        ln->bytes_out += (uint64_t)rl;
    }
    if (off < got && BIO_write(ln->wbio, buf + off, (int)(got - off)) <= 0) return -1;
    return emitted;
}

int gcs_tl_read_app(int idx, uint8_t *out, size_t cap, size_t *out_len)
{
    GcsTlLink *ln = gcs_tl_at(idx);
    int ret;
    if (ln == NULL || out == NULL || out_len == NULL || cap == 0u) return 0;
    if (ln->state != GCS_TL_ST_CONNECTED) return 0;
    if (cap > 0x7fffffffu) cap = 0x7fffffffu;
    if ((ret = SSL_read(ln->ssl, out, (int)cap)) <= 0) return tl_post(ln, ret);
    *out_len = (size_t)ret;
    ln->bytes_in += (uint64_t)ret;
    return 1;
}

int gcs_tl_write_app(int idx, const uint8_t *data, size_t len)
{
    GcsTlLink *ln = gcs_tl_at(idx);
    int ret;
    if (ln == NULL || data == NULL || len == 0u || len > 0x7fffffffu) return -1;
    if (ln->state != GCS_TL_ST_CONNECTED) return -1;
    if ((ret = SSL_write(ln->ssl, data, (int)len)) <= 0) return tl_post(ln, ret);
    ln->bytes_out += (uint64_t)ret;
    return 1;
}

int gcs_tl_next_timeout_ms(int idx, long *ms){
    GcsTlLink *ln = gcs_tl_at(idx);
    struct timeval tv;
    long v;
    if (ln == NULL || ms == NULL) return 0;
    if (ln->transport != GCS_TL_TRANSPORT_DGRAM || ln->state != GCS_TL_ST_HANDSHAKE)
        return 0;
    if (DTLSv1_get_timeout(ln->ssl, &tv) != 1) return 0;
    v = (long)tv.tv_sec * 1000L + (long)(tv.tv_usec / 1000L);
    *ms = (v > 0) ? v : 0;
    return 1;
}

int gcs_tl_handle_timeout(int idx)
{
    GcsTlLink *ln = gcs_tl_at(idx);
    int ret;
    if (ln == NULL) return -1;
    if (ln->transport != GCS_TL_TRANSPORT_DGRAM || ln->state != GCS_TL_ST_HANDSHAKE)
        return 0;
    ret = DTLSv1_handle_timeout(ln->ssl);
    if (ret < 0) {
        ln->state = GCS_TL_ST_FAILED;
        ln->last_error = (long)SSL_get_error(ln->ssl, ret);
        return -1;
    }
    return (ret > 0) ? 1 : 0;
}

GcsTlResult gcs_tl_classify(int ssl_ret, long ssl_err)
{
    if (ssl_ret > 0) return GCS_TL_R_DONE;
    if (ssl_err == SSL_ERROR_WANT_READ) return GCS_TL_R_WANT_READ;
    if (ssl_err == SSL_ERROR_WANT_WRITE) return GCS_TL_R_WANT_WRITE;
    if (ssl_err == SSL_ERROR_ZERO_RETURN) return GCS_TL_R_ZERO;
    if (ssl_err == SSL_ERROR_NONE) return GCS_TL_R_NONE;
    return GCS_TL_R_FATAL; /* SSL, SYSCALL and anything unrecognised */
}

int gcs_tl_is_stale(uint64_t now_ms, uint64_t last_ms, uint64_t idle_ms)
{
    if (idle_ms == 0u || now_ms < last_ms) return 0;
    return (now_ms - last_ms) >= idle_ms;
}

const char *gcs_tl_state_name(GcsTlState st)
{
    static const char *const names[] = {"idle", "handshake", "connected", "closed", "failed"};
    return ((unsigned)st < 5u) ? names[(unsigned)st] : names[0];
}
