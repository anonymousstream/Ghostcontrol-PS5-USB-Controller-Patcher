"""HTTPS framing probe for the C StadiaCast receiver (host harness).

Sends POST /v1:FirmwareVersionCheck in request shapes a real TLS client can produce and
prints PASS/FAIL per case. Start the receiver first (see run_harness.sh), then:

    python tls_probe.py [https_port]        (default 8443)

Cases A-E: TLS record layout (one record, split records, big bodies, resumed session).
Case F:    HTTP keep-alive - two requests on ONE connection, as the Python receiver
           (stadiacast/src/stadiacast/http_server.py) and the ESP32 (esp_https_server)
           both allow. Expected to FAIL until STADIACAST-FINISH-PLAN.md Phase C is done.
Exit code: 0 when every case passed, 1 otherwise.
"""
import socket
import ssl
import sys
import time

HOST = "127.0.0.1"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8443
SNI = "cloudcast-pa.googleapis.com"
CRLF = "\r\n"
END = b"\r\n\r\n"

CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
CTX.maximum_version = ssl.TLSVersion.TLSv1_2

failures = 0


def head(body_len, extra=""):
    return (
        "POST /v1:FirmwareVersionCheck?key=FAKEKEY HTTP/1.1" + CRLF
        + f"Host: {SNI}:443" + CRLF
        + "Content-Type: application/x-protobuf" + CRLF
        + "controller-device-id: PROBE0000000001" + CRLF
        + extra
        + f"Content-Length: {body_len}" + CRLF + CRLF
    ).encode()


def handshake(session=None):
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = CTX.wrap_bio(inc, out, server_hostname=SNI, session=session)
    s = socket.create_connection((HOST, PORT), timeout=5)
    while True:
        try:
            obj.do_handshake()
            return s, obj, inc, out
        except ssl.SSLWantReadError:
            data = out.read()
            if data:
                s.sendall(data)
            r = s.recv(65536)
            if not r:
                raise ConnectionError("closed during handshake")
            inc.write(r)


def read_head(s, obj, inc, timeout):
    buf = b""
    s.settimeout(timeout)
    try:
        while END not in buf:
            r = s.recv(65536)
            if not r:
                return buf, "(connection closed by receiver)"
            inc.write(r)
            try:
                while True:
                    buf += obj.read(65536)
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLZeroReturnError:
                return buf, "(TLS close_notify)"
    except (socket.timeout, TimeoutError):
        return buf, f"NO RESPONSE within {timeout:.0f}s"
    except (ConnectionError, ssl.SSLError) as e:
        return buf, f"(connection error {e!r})"
    return buf, None


def verdict(label, ok, detail):
    global failures
    failures += 0 if ok else 1
    print(f"[{'PASS' if ok else 'FAIL'}] {label:<58} {detail}")


def run(label, records, session=None, timeout=4.0):
    s, obj, inc, out = handshake(session)
    pending = out.read()  # resumed handshake: client CCS+Finished are still here
    for rec in records:
        obj.write(rec)  # one TLS record per write
    s.sendall(pending + out.read())  # everything in one TCP write
    buf, err = read_head(s, obj, inc, timeout)
    status = buf.split(b"\r\n", 1)[0].decode("latin-1") if buf else err
    verdict(label, status.startswith("HTTP/1.1 200"), f"{status} (resumed={obj.session_reused})")
    sess = obj.session
    s.close()
    return sess


def keepalive():
    s, obj, inc, out = handshake()
    shown = []
    for n in (1, 2):
        obj.write(head(8, "Connection: keep-alive" + CRLF) + body8)
        try:
            s.sendall(out.read())
        except OSError as e:
            shown.append(f"#{n}: send failed {e!r}")
            break
        buf, err = read_head(s, obj, inc, 3.0)
        shown.append(f"#{n}: " + (buf.split(b"\r\n", 1)[0].decode("latin-1") if buf else err))
        if not buf.startswith(b"HTTP/1.1 200"):
            break
    s.close()
    ok = len(shown) == 2 and all("200" in x for x in shown)
    verdict("F  keep-alive: two requests on one connection", ok, " | ".join(shown))


body8 = b"\x0a\x06282115"
big = b"\x0a" + b"x" * 2999  # 3000-byte body (contents irrelevant for this route)

sess = run("A  headers+body in ONE record", [head(8) + body8])
run("B  headers and body as TWO records, one TCP write", [head(8), body8])
run("C  3000-byte body in one record", [head(len(big)) + big])
run("D  3000-byte body split in 1024-byte records", [head(len(big))] + [big[i:i + 1024] for i in range(0, len(big), 1024)])
run("E  resumed session, request sent with client Finished", [head(8) + body8], session=sess)
keepalive()
sys.exit(1 if failures else 0)
