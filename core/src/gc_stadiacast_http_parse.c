/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Pure HTTP string work split out of gc_stadiacast_http.c: request parsing and
 * response building. No sockets, no OpenSSL, no allocation - host-compilable. */
#include "gc_stadiacast_internal.h"
#include <string.h>
#include <stdio.h>
#include <time.h>

/* RFC 7231 IMF-fixdate, e.g. "Thu, 11 Dec 2026 12:00:00 GMT", without gmtime_r.
 * Days -> civil date: H. Hinnant's algorithm (valid for t >= 0). */
static void s_http_date(char *out, size_t cap)
{
    static const char *const wd[] = { "Thu","Fri","Sat","Sun","Mon","Tue","Wed" };
    static const char *const mo[] = { "Jan","Feb","Mar","Apr","May","Jun",
                                      "Jul","Aug","Sep","Oct","Nov","Dec" };
    long long t = (long long)time(NULL), days, sod, z, era, doe, yoe, y, doy, mp, d, m;
    if (t < 0) t = 0;
    days = t / 86400; sod = t % 86400;
    z = days + 719468; era = z / 146097; doe = z - era * 146097;
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = yoe + era * 400; doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153; d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9; if (m <= 2) y++;
    snprintf(out, cap, "%s, %02lld %s %04lld %02lld:%02lld:%02lld GMT", wd[days % 7],
             d, mo[m - 1], y, sod / 3600, (sod / 60) % 60, sod % 60);
}
/* Case-insensitive: does b[from..to) contain the word s? */
static int s_val_has(const uint8_t *b, size_t from, size_t to, const char *s)
{
    size_t ln = strlen(s), i;
    for (i = from; i + ln <= to; i++) if (gcs_sc_http_ci_eq(b + i, s, ln)) return 1;
    return 0;
}

size_t gcs_sc_http_find(const uint8_t *b, size_t n, const char *s, size_t ln)
{
    size_t i;
    if (n < ln) return (size_t)-1;
    for (i = 0u; i + ln <= n; i++) if (!memcmp(b + i, s, ln)) return i;
    return (size_t)-1;
}
int gcs_sc_http_ci_eq(const uint8_t *a, const char *s, size_t n) /* ASCII fold */
{
    size_t i;
    for (i = 0u; i < n; i++) {
        int x = (int)a[i], y = (int)(unsigned char)s[i];
        if (x >= 'A' && x <= 'Z') x += 'a' - 'A';
        if (y >= 'A' && y <= 'Z') y += 'a' - 'A';
        if (x != y) return 0;
    }
    return 1;
}
/* Whole reply into c->resp. 204/304 carry no entity headers; a reply that would not fit
 * degrades to a bodiless 500 rather than being truncated. Pure string work, no socket. */
int gcs_sc_http_build_response(GcsScHttpConn *c, int st, const uint8_t *body, size_t n)
{
    static const int code[] = { 200, 204, 304, 400, 404, 431, 503 };
    static const char *const why[] = { "OK", "No Content", "Not Modified", "Bad Request",
        "Not Found", "Request Header Fields Too Large", "Service Unavailable" };
    const size_t cap = sizeof c->resp, ncode = sizeof code / sizeof code[0];
    const char *rs = "Internal Server Error", *ct = "text/plain", *extra = "";
    char hdr[256] = "", date[40];
    size_t i;
    int r;
    for (i = 0u; i < ncode; i++) if (code[i] == st) { rs = why[i]; break; }
    if (st == 204 || st == 304 || body == NULL) n = 0u;
    if (st == 400 || st == 431 || st == 500 || !strcmp(c->path, "/log/batch")) c->keep_alive = 0;
    if (st != 204 && st != 304) { /* 204/304 must not carry entity headers */
        if (strstr(c->path, "v1:") || !strcmp(c->path, "/gmsg")) ct = "application/x-protobuf";
        else if (!strcmp(c->path, "/service/update2")) ct = "text/xml; charset=utf-8";
        else if (!strncmp(c->path, "/cast/", 6)) ct = "application/json";
        r = snprintf(hdr, sizeof hdr, "Content-Type: %s\r\nContent-Length: %zu\r\n", ct, n);
        if (r < 0 || (size_t)r >= sizeof hdr) return 0;
        extra = hdr;
    }
    s_http_date(date, sizeof date);
    r = snprintf((char *)c->resp, cap, "HTTP/1.1 %d %s\r\nDate: %s\r\nServer: stadiacast\r\n"
                 "%sConnection: %s\r\n\r\n", st, rs, date, extra,
                 c->keep_alive ? "keep-alive" : "close");
    if (r < 0 || (size_t)r >= cap || n > cap - (size_t)r) { /* never truncate: 500 */
        c->keep_alive = 0;
        r = snprintf((char *)c->resp, cap, "HTTP/1.1 500 Internal Server Error\r\n"
                     "Server: stadiacast\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        c->resp_len = (r > 0 && (size_t)r < cap) ? (size_t)r : 0u;
    } else {
        if (n > 0u) memcpy(c->resp + (size_t)r, body, n);
        c->resp_len = (size_t)r + n;
    }
    c->resp_used = 0u;
    return c->resp_len != 0u;
}
/* 1 = complete (method and path copied, body located), 0 = need more bytes, -1 = malformed.
 * The query string is stripped while the path is copied, so routing sees a bare path. */
int gcs_sc_http_parse_request(GcsScHttpConn *c, const uint8_t **body, size_t *blen)
{
    const uint8_t *b = c->req;
    size_t hdr, hend, eol, sp1, sp2, pos, i, clen = 0u;
    int cl = 0;
    *body = NULL;
    *blen = 0u;
    hdr = gcs_sc_http_find(b, c->req_len, "\r\n\r\n", 4u);
    if (hdr == (size_t)-1) return 0;               /* head still arriving */
    hend = hdr + 2u;                               /* include the final CRLF */
    eol = gcs_sc_http_find(b, hend, "\r\n", 2u);
    if (eol == (size_t)-1) return -1;              /* no complete request line */
    sp1 = gcs_sc_http_find(b, eol, " ", 1u);
    if (sp1 == (size_t)-1 || sp1 == 0u || sp1 > 7u) return -1;
    sp2 = gcs_sc_http_find(b + sp1 + 1u, eol - sp1 - 1u, " ", 1u);
    if (sp2 == (size_t)-1) return -1;
    sp2 += sp1 + 1u;
    if (sp2 == sp1 + 1u || eol - sp2 - 1u < 8u) return -1;
    if (memcmp(b + sp2 + 1u, "HTTP/1.", 7u) != 0) return -1; /* HTTP/1.x only */
    if (b[sp2 + 8u] < '0' || b[sp2 + 8u] > '9') return -1;
    c->keep_alive = (b[sp2 + 8u] == '1');
    c->expect_continue = 0;
    memcpy(c->method, b, sp1);
    c->method[sp1] = '\0';
    for (i = 0u; i < sp2 - sp1 - 1u && b[sp1 + 1u + i] != '?'; i++) {
        if (i >= sizeof c->path - 1u) return -1; /* only the path is capped, not the query */
        c->path[i] = (char)b[sp1 + 1u + i];
    }
    c->path[i] = '\0';
    if (c->path[0] != '/') return -1;
    for (pos = eol + 2u; pos < hend; ) {             /* header lines */
        size_t e = gcs_sc_http_find(b + pos, hend - pos, "\r\n", 2u), v;
        if (e == (size_t)-1) return -1;
        e += pos;
        if (e >= pos + 15u && gcs_sc_http_ci_eq(b + pos, "content-length", 14) && b[pos + 14u] == ':') {
            cl = 1; clen = 0u;
            for (v = pos + 15u; v < e && (b[v] == ' ' || b[v] == '\t'); v++) { }
            if (v == e) return -1;
            for (; v < e; v++) {
                if (b[v] < '0' || b[v] > '9') return -1;
                if (clen > (size_t)GCS_SC_HTTP_REQUEST_MAX) return -1; /* absurd */
                clen = clen * 10u + (size_t)(b[v] - '0');
            }
        }
        else if (e >= pos + 11u && gcs_sc_http_ci_eq(b + pos, "connection", 10) && b[pos + 10u] == ':') {
            if (s_val_has(b, pos + 11u, e, "close")) c->keep_alive = 0;
            else if (s_val_has(b, pos + 11u, e, "keep-alive")) c->keep_alive = 1;
        }
        else if (e >= pos + 18u && gcs_sc_http_ci_eq(b + pos, "transfer-encoding", 17) && b[pos + 17u] == ':') {
            if (s_val_has(b, pos + 18u, e, "chunked")) return -2; /* unsupported */
        }
        else if (e >= pos + 7u && gcs_sc_http_ci_eq(b + pos, "expect", 6) && b[pos + 6u] == ':') {
            if (s_val_has(b, pos + 7u, e, "100-continue")) c->expect_continue = 1;
        }
        pos = e + 2u;
    }
    c->req_consumed = hdr + 4u + (cl ? clen : 0u);
    if (cl && clen > 0u) {
        if (c->req_len - (hdr + 4u) < clen) return 0; /* body incomplete */
        *body = b + hdr + 4u; *blen = clen;
    }
    return 1;
}
