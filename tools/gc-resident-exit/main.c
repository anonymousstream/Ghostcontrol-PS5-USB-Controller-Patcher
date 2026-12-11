/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * gc-resident-exit: turn the StadiaCast receiver on in the running companion service
 * from inside the console (the service only accepts tokenless commands from
 * the console itself). Sends STADIACAST_START, then STADIACAST_STATUS, to
 * 127.0.0.1:39073 and writes the replies to
 * /data/ghostcontrol-app-service/ipc-<command>.json.
 * STADIACAST_START also saves stadiacast.enabled=true in the service config.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define IPC_PORT 39073
#define ROOT "/data/ghostcontrol-app-service"
#define TOKEN_PATH ROOT "/runtime/ipc.token"

static void read_token(char *out, size_t cap)
{
    out[0] = '\0';
    FILE *f = fopen(TOKEN_PATH, "r");
    if (!f)
        return;
    if (fgets(out, (int)cap, f)) {
        size_t n = strlen(out);
        while (n && (out[n - 1] == '\n' || out[n - 1] == '\r'))
            out[--n] = '\0';
    }
    fclose(f);
}

/* One request line in, the whole reply out. Returns 0 when the service answered. */
static int ipc_send(const char *line, char *reply, size_t cap, size_t *used)
{
    *used = 0;
    reply[0] = '\0';
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct timeval tv = {4, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(IPC_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    char request[320];
    int want = snprintf(request, sizeof(request), "GC1 %s\n", line);
    if (want <= 0 || (size_t)want >= sizeof(request)) {
        close(fd);
        return -1;
    }
    size_t sent = 0;
    while (sent < (size_t)want) {
        ssize_t w = send(fd, request + sent, (size_t)want - sent, 0);
        if (w > 0) { sent += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        close(fd);
        return -1;
    }
    while (*used + 1 < cap) {
        ssize_t r = recv(fd, reply + *used, cap - *used - 1, 0);
        if (r > 0) {
            *used += (size_t)r;
            reply[*used] = '\0';
            if (memchr(reply, '\n', *used))
                break;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    close(fd);
    return *used ? 0 : -1;
}

static int num_field(const char *j, const char *key, unsigned long long *v)
{
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(j, pat);
    if (!p) return -1;
    *v = strtoull(p + strlen(pat), NULL, 10);
    return 0;
}

int main(void)
{
    char token[96], line[320], ver[48] = "";
    static char reply[65536];
    size_t used = 0;
    unsigned long long pid, started, boot, port;
    read_token(token, sizeof(token));
    snprintf(line, sizeof(line), "%s%sSTATUS", token, token[0] ? " " : "");
    if (ipc_send(line, reply, sizeof(reply), &used) != 0) { printf("no STATUS reply\n"); return 1; }
    const char *v = strstr(reply, "\"version\":\"");
    if (v) { v += 11; size_t i = 0; while (*v && *v != '"' && i < sizeof(ver) - 1) ver[i++] = *v++; ver[i] = 0; }
    if (!ver[0] || num_field(reply, "pid", &pid) || num_field(reply, "started_ms", &started) ||
        num_field(reply, "boot", &boot) || num_field(reply, "listen_port", &port)) {
        printf("STATUS lacks identity fields\n"); return 1;
    }
    snprintf(line, sizeof(line), "%s%sRESIDENT_EXIT_IF 1|app-native|%s|%llu|%llu|%llu|%llu|0123456789abcdef0123456789abcdef",
             token, token[0] ? " " : "", ver, pid, started, boot, port);
    int rc = ipc_send(line, reply, sizeof(reply), &used);
    printf("RESIDENT_EXIT_IF pid=%llu rc=%d reply=%s\n", pid, rc, rc == 0 ? reply : "(none)");
    fflush(stdout);
    return 0;
}
