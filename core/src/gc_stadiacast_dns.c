/* SPDX-License-Identifier: GPL-3.0-or-later */
/* DNS sinkhole/forwarder for the Stadia controller. */
#include "gc_stadiacast_dns.h"
#include "gc_log_sink.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Modern EDNS/UDP payload limit; 4096 bytes * 3 stack buffers ~= 12 kB. */
#define DNS_MAX            4096
#define DNS_PORT           53
#define PENDING_MAX        32
#define PENDING_TIMEOUT_MS 3000
#define POLL_TIMEOUT_MS    200

struct pending_entry {
    uint16_t           client_id;
    uint16_t           wire_id;
    struct sockaddr_in client;
    socklen_t          client_len;
    uint64_t           expire_ms;
    int                used;
};

static int                s_listen_fd  = -1;
static int                s_upstream_fd = -1;
static pthread_t          s_thread;
static volatile sig_atomic_t s_stop;
static int                s_active;
static char               s_bind_err[256];
static struct in_addr     s_lan_addr;
static struct sockaddr_in s_upstream_addr;
static struct pending_entry s_pending[PENDING_MAX];
static uint16_t           s_next_wire;

static const char *k_exact[] = { "stadia.google.com", "google.com", NULL };
static const char *k_suffix[] = {
    ".google.com", ".googleapis.com", ".gstatic.com", ".gvt1.com", ".gvt2.com", NULL
};

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

static void gc_dns_log(const char *fmt, ...)
{
    char buf[256], out[300]; va_list ap;
    va_start(ap, fmt); (void)vsnprintf(buf, sizeof buf, fmt, ap); va_end(ap);
    (void)snprintf(out, sizeof out, "[StadiaCast] dns: %s", buf);
    (void)fprintf(stderr, "%s\n", out); gc_log_sink_emit(out);
}

static int set_nonblock(int fd)
{
#ifdef __PROSPERO__
    int one = 1; return setsockopt(fd, SOL_SOCKET, 0x1200, &one, sizeof one);
#else
    int fl = fcntl(fd, F_GETFL, 0);
    return (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) ? -1 : 0;
#endif
}

static void close_fd(int *fd) { if (*fd >= 0) { (void)close(*fd); *fd = -1; } }

static uint64_t now_ms(void)
{
    struct timespec ts;
    return (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
        ? (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u : 0;
}

static int parse_qname(const uint8_t *req, size_t len, char *name, size_t cap, size_t *query_len)
{
    size_t off = 12u, name_len = 0u, i;
    name[0] = '\0';
    while (1) {
        uint8_t lab;
        if (off >= len) return 0;
        lab = req[off];
        if (lab == 0u) { off++; break; }
        if (lab > 63u) return 0;
        if (off + 1u + lab > len) return 0;
        if (name_len > 0u) { if (name_len + 1u >= cap) return 0; name[name_len++] = '.'; }
        if (name_len + lab >= cap) return 0;
        for (i = 0u; i < lab; i++) {
            char ch = (char)req[off + 1u + i];
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
            name[name_len++] = ch;
        }
        name[name_len] = '\0';
        off += 1u + lab;
    }
    if (off + 4u > len) return 0;
    *query_len = off + 4u;
    return 1;
}

static int sinkholed(const char *name)
{
    size_t len = strlen(name), slen, i;
    for (i = 0u; k_exact[i] != NULL; i++)
        if (strcmp(name, k_exact[i]) == 0) return 1;
    for (i = 0u; k_suffix[i] != NULL; i++) {
        slen = strlen(k_suffix[i]);
        if (len == slen - 1 && memcmp(name, k_suffix[i] + 1, len) == 0) return 1;
        if (len >= slen && memcmp(name + len - slen, k_suffix[i], slen) == 0) return 1;
    }
    return 0;
}

static void reply_a(const uint8_t *req, size_t query_len, const struct sockaddr_in *client, socklen_t client_len)
{
    uint8_t resp[DNS_MAX]; size_t resp_len;
    if (query_len + 16u > sizeof resp) return;
    (void)memcpy(resp, req, query_len);
    wr16(resp + 2, (uint16_t)(0x8080u | (rd16(req + 2) & 0x0100u)));
    wr16(resp + 4, 1u); wr16(resp + 6, 1u); wr16(resp + 8, 0u); wr16(resp + 10, 0u);
    wr16(resp + query_len, 0xC00Cu); wr16(resp + query_len + 2u, 1u); wr16(resp + query_len + 4u, 1u);
    wr16(resp + query_len + 6u, 0u); wr16(resp + query_len + 8u, 60u); wr16(resp + query_len + 10u, 4u);
    (void)memcpy(resp + query_len + 12u, &s_lan_addr.s_addr, 4u);
    resp_len = query_len + 16u;
    (void)sendto(s_listen_fd, (const char *)resp, resp_len, 0, (const struct sockaddr *)client, client_len);
}

static void reply_empty(const uint8_t *req, size_t query_len, const struct sockaddr_in *client, socklen_t client_len)
{
    uint8_t resp[DNS_MAX];
    (void)memcpy(resp, req, query_len);
    wr16(resp + 2, (uint16_t)(0x8080u | (rd16(req + 2) & 0x0100u)));
    wr16(resp + 4, 1u); wr16(resp + 6, 0u); wr16(resp + 8, 0u); wr16(resp + 10, 0u);
    (void)sendto(s_listen_fd, (const char *)resp, query_len, 0, (const struct sockaddr *)client, client_len);
}

static void forward(uint8_t *req, ssize_t len, const struct sockaddr_in *client, socklen_t client_len, uint64_t t)
{
    uint16_t client_id = rd16(req), wire_id; int slot = -1; size_t i; static uint64_t warn_ms;
    for (i = 0u; i < PENDING_MAX; i++) { if (!s_pending[i].used) { slot = (int)i; break; } }
    if (slot < 0) {
        if (t - warn_ms >= 1000u) { gc_dns_log("pending query table full, dropping query"); warn_ms = t; }
        return;
    }
    s_next_wire++; if (s_next_wire == 0u) s_next_wire = 1u; wire_id = s_next_wire;
    wr16(req, wire_id);
    if (send(s_upstream_fd, (const char *)req, (size_t)len, 0) < 0) {
        gc_dns_log("upstream send failed: %s", strerror(errno)); return;
    }
    s_pending[slot].client_id = client_id; s_pending[slot].wire_id = wire_id; s_pending[slot].client = *client;
    s_pending[slot].client_len = client_len; s_pending[slot].expire_ms = t + PENDING_TIMEOUT_MS; s_pending[slot].used = 1;
}

static void client_query(uint8_t *req, ssize_t len, const struct sockaddr_in *client, socklen_t client_len, uint64_t t)
{
    char qname[256]; size_t query_len; uint16_t qtype, qclass;
    static uint64_t warn_ms; static unsigned bad_count;
    if (len < 12) return;
    if (rd16(req + 4) == 0 || !parse_qname(req, (size_t)len, qname, sizeof qname, &query_len)) {
        bad_count++;
        if (t - warn_ms >= 1000u) {
            if (bad_count == 1u) gc_dns_log("dropped 1 malformed DNS query in the last second");
            else gc_dns_log("dropped %u malformed DNS queries in the last second", bad_count);
            bad_count = 0u; warn_ms = t;
        }
        return;
    }
    qtype = rd16(req + query_len - 4u); qclass = rd16(req + query_len - 2u);
    {   /* log each (name, qtype) once; stop when the table is full */
        static struct { char name[64]; uint16_t type; } seen[64];
        static unsigned seen_n;
        unsigned k; int found = 0;
        for (k = 0u; k < seen_n; k++)
            if (seen[k].type == qtype && strncmp(seen[k].name, qname, sizeof seen[k].name - 1u) == 0) { found = 1; break; }
        if (!found && seen_n < 64u) {
            char ipbuf[INET_ADDRSTRLEN];
            (void)snprintf(seen[seen_n].name, sizeof seen[seen_n].name, "%s", qname);
            seen[seen_n].type = qtype; seen_n++;
            if (inet_ntop(AF_INET, &client->sin_addr, ipbuf, sizeof ipbuf) == NULL) ipbuf[0] = '\0';
            gc_dns_log("%s type %u from %s -> %s", qname, (unsigned)qtype, ipbuf,
                       sinkholed(qname) ? "sink" : "upstream");
        }
    }
    if (sinkholed(qname)) {
        if (qtype == 1u && qclass == 1u) reply_a(req, query_len, client, client_len);
        else reply_empty(req, query_len, client, client_len);
        return;
    }
    forward(req, len, client, client_len, t);
}

static void upstream_reply(const uint8_t *resp, ssize_t len, uint64_t t)
{
    uint16_t wire_id; size_t i; (void)t;
    if (len < 2) return;
    wire_id = rd16(resp);
    for (i = 0u; i < PENDING_MAX; i++) {
        struct pending_entry *ent = &s_pending[i];
        if (!ent->used || ent->wire_id != wire_id) continue;
        { uint8_t buf[DNS_MAX]; (void)memcpy(buf, resp, (size_t)len); wr16(buf, ent->client_id);
          (void)sendto(s_listen_fd, (const char *)buf, (size_t)len, 0, (const struct sockaddr *)&ent->client, ent->client_len); }
        ent->used = 0; return;
    }
}

static void *dns_thread(void *arg)
{
    /* 4096-byte buffers: ~12 kB total on this thread's stack. */
    uint8_t req[DNS_MAX], up[DNS_MAX];
    struct pollfd pfd[2]; struct timespec ts;
    int use_clock, listen_fd, upstream_fd; uint64_t t = 0u; size_t i;
    (void)arg;
    listen_fd = s_listen_fd; upstream_fd = s_upstream_fd;
    pfd[0].fd = listen_fd; pfd[0].events = POLLIN; pfd[1].fd = upstream_fd; pfd[1].events = POLLIN;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        use_clock = 1; gc_dns_log("using clock_gettime(CLOCK_MONOTONIC) for DNS expiry");
    } else {
        use_clock = 0; gc_dns_log("clock_gettime unavailable, using tick counting for DNS expiry");
    }
    while (!s_stop) {
        int ret; size_t expired = 0u;
        if (use_clock) t = now_ms(); else t += POLL_TIMEOUT_MS;
        ret = poll(pfd, 2, POLL_TIMEOUT_MS);
        if (ret < 0) { if (errno != EINTR) gc_dns_log("poll failed: %s", strerror(errno)); continue; }
        if (pfd[0].revents & POLLIN) {
            struct sockaddr_in client; socklen_t client_len = sizeof(client);
            ssize_t n = recvfrom(listen_fd, req, sizeof req, 0, (struct sockaddr *)&client, &client_len);
            if (n > 0) client_query(req, n, &client, client_len, t);
        }
        if (pfd[1].revents & POLLIN) { ssize_t n = recv(upstream_fd, up, sizeof up, 0); if (n > 0) upstream_reply(up, n, t); }
        for (i = 0u; i < PENDING_MAX; i++) {
            if (s_pending[i].used && s_pending[i].expire_ms <= t) { s_pending[i].used = 0; expired++; }
        }
        if (expired != 0u) gc_dns_log("expired %zu pending quer%s", expired, (expired == 1u) ? "y" : "ies");
    }
    return NULL;
}

int gc_dns_start(const char *lan_ip, const char *upstream)
{
    struct sockaddr_in bind_addr; struct in_addr up_addr; int one = 1;
    if (s_active) return 0;
    s_bind_err[0] = '\0'; s_active = 0;
    if (lan_ip == NULL || inet_pton(AF_INET, lan_ip, &s_lan_addr) != 1) {
        gc_dns_log("invalid lan_ip: %s", lan_ip ? lan_ip : "(null)"); return -1;
    }
    if (upstream == NULL || inet_pton(AF_INET, upstream, &up_addr) != 1) {
        gc_dns_log("invalid upstream: %s", upstream ? upstream : "(null)"); return -1;
    }
    s_listen_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (s_listen_fd < 0) {
        (void)snprintf(s_bind_err, sizeof s_bind_err, "bind udp %d failed: %s", DNS_PORT, strerror(errno));
        gc_dns_log("%s", s_bind_err); return -1;
    }
    if (setsockopt(s_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0) {
        (void)snprintf(s_bind_err, sizeof s_bind_err, "bind udp %d failed: %s", DNS_PORT, strerror(errno));
        close_fd(&s_listen_fd); gc_dns_log("%s", s_bind_err); return -1;
    }
    (void)memset(&bind_addr, 0, sizeof bind_addr);
    bind_addr.sin_family = AF_INET; bind_addr.sin_port = htons(DNS_PORT); bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
#ifdef __PROSPERO__
    bind_addr.sin_len = sizeof bind_addr;
#endif
    if (bind(s_listen_fd, (const struct sockaddr *)&bind_addr, sizeof bind_addr) != 0) {
        (void)snprintf(s_bind_err, sizeof s_bind_err, "bind udp %d failed: %s", DNS_PORT, strerror(errno));
        close_fd(&s_listen_fd); gc_dns_log("%s", s_bind_err); return -1;
    }
    if (set_nonblock(s_listen_fd) != 0) {
        (void)snprintf(s_bind_err, sizeof s_bind_err, "bind udp %d failed: %s", DNS_PORT, strerror(errno));
        close_fd(&s_listen_fd); gc_dns_log("%s", s_bind_err); return -1;
    }
    s_upstream_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (s_upstream_fd < 0) {
        gc_dns_log("upstream socket failed: %s", strerror(errno)); close_fd(&s_listen_fd); return -1;
    }
    (void)memset(&s_upstream_addr, 0, sizeof s_upstream_addr);
    s_upstream_addr.sin_family = AF_INET;
    s_upstream_addr.sin_port   = htons(DNS_PORT);
    s_upstream_addr.sin_addr   = up_addr;
#ifdef __PROSPERO__
    s_upstream_addr.sin_len = sizeof s_upstream_addr;
#endif
    if (connect(s_upstream_fd, (const struct sockaddr *)&s_upstream_addr, sizeof s_upstream_addr) != 0) {
        gc_dns_log("upstream connect failed: %s", strerror(errno)); close_fd(&s_upstream_fd); close_fd(&s_listen_fd); return -1;
    }
    if (set_nonblock(s_upstream_fd) != 0) {
        gc_dns_log("upstream nonblock failed: %s", strerror(errno)); close_fd(&s_upstream_fd); close_fd(&s_listen_fd); return -1;
    }
    s_stop = 0; (void)memset(s_pending, 0, sizeof s_pending); s_next_wire = 1u;
    s_active = 1;
    if (pthread_create(&s_thread, NULL, dns_thread, NULL) != 0) {
        s_active = 0; close_fd(&s_upstream_fd); close_fd(&s_listen_fd); gc_dns_log("failed to start DNS thread"); return -1;
    }
    return 0;
}

void gc_dns_stop(void)
{
    if (!s_active) return;
    s_stop = 1; (void)pthread_join(s_thread, NULL);
    close_fd(&s_upstream_fd); close_fd(&s_listen_fd); s_active = 0; s_bind_err[0] = '\0';
    (void)memset(s_pending, 0, sizeof s_pending);
}

int gc_dns_active(void) { return s_active ? 1 : 0; }
const char *gc_dns_bind_error(void) { return s_bind_err; }
