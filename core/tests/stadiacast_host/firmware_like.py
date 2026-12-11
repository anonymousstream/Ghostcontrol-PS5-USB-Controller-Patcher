"""Firmware-like HTTPS client for the C StadiaCast receiver (host harness).

Unlike fake_controller.py (new connection per request, sends Connection: close) this keeps
ONE connection per host and reuses it, and registers with the offer INSIDE RegisterController,
as every real controller boot does.

    python firmware_like.py --host 127.0.0.1 --https-port 8443 [--naive|--polite]
                            [--flow autolink|provisioning]
"""
import sys, os, asyncio, ssl, time
import argparse
import email.utils

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "../../../../stadiacast/tests")))
from fake_controller import FakeController   # needs `pip install -e stadiacast` (already done)


class FirmwareLike(FakeController):
    naive = True

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._conns = {}
        self.reused = 0
        self.dates = []

    async def request(self, method, hostname, path, body=b"", content_type=None,
                      headers=None, port=None, tls=True):
        port = port or self.https_port
        key = (hostname, port, tls)
        conn = self._conns.get(key)
        reused = conn is not None
        if conn is None:
            ctx = None
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            conn = await asyncio.open_connection(
                self.host, port, ssl=ctx, server_hostname=hostname if tls else None)
            self._conns[key] = conn
        reader, writer = conn
        lines = [f"{method} {path} HTTP/1.1", f"Host: {hostname}:{port}"]
        if content_type:
            lines.append(f"Content-Type: {content_type}")
        for k, v in headers or []:
            lines.append(f"{k}: {v}")
        lines.append(f"Content-Length: {len(body)}")
        try:
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            status_line, *hdr_lines = head.decode("latin-1").split("\r\n")
            status = int(status_line.split(" ")[1])
            hdrs = {}
            for ln in hdr_lines:
                if ":" in ln:
                    k, _, v = ln.partition(":")
                    hdrs[k.strip().lower()] = v.strip()
            clen = int(hdrs.get("content-length", "0") or 0)
            resp_body = await asyncio.wait_for(reader.readexactly(clen), 10) if clen else b""
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError, OSError) as e:
            self._conns.pop(key, None)
            if reused:
                print(f"FIRMWARE-LIKE: request on reused connection to {hostname} failed: "
                      f"{type(e).__name__}: {e}", flush=True)
            raise
        if reused:
            self.reused += 1
        self.dates.append(hdrs.get("date"))
        if not self.naive and hdrs.get("connection", "").lower() == "close":
            self._conns.pop(key, None)
            writer.close()
        return status, hdrs, resp_body

    def date_verdict(self):
        if not self.dates or any(d is None for d in self.dates):
            return "DATE MISSING"
        try:
            for d in self.dates:
                dt = email.utils.parsedate_to_datetime(d)
                if abs(dt.timestamp() - time.time()) > 5:
                    return "DATE WRONG"
        except Exception:
            return "DATE WRONG"
        return "DATE OK"

    async def fvc(self):
        p = self.protos
        fvc = p.FirmwareVersionCheckRequest()
        fvc.version = "282115"
        st, _, body = await self.request(
            "POST", "cloudcast-pa.googleapis.com", "/v1:FirmwareVersionCheck?key=FAKEKEY",
            fvc.SerializeToString(), "application/x-protobuf", self.rpc_headers())
        print("FirmwareVersionCheck:", st, len(body), flush=True)


async def run_autolink(fc, args) -> int:
    await fc.fvc()
    await fc.start_udp()
    st, reg = await fc.register(resume=True)
    print("RegisterController:", st, reg, flush=True)
    if "display" not in reg:
        print("RegisterController reply has no display", flush=True)
        print(fc.date_verdict(), flush=True)
        return 1
    for _ in range(20):
        env, bundle = await fc.poll_gmsg()
        if bundle is not None:
            print(f"GMsg #{env.message.id}: answer from receiver:",
                  fc.protos.to_dict(bundle.sdp.sdp_answer), flush=True)
            break
        await asyncio.sleep(0.5)
    else:
        raise RuntimeError("no GMsg answer within 10 s")
    await fc.poll_gmsg()  # acks the message
    print("candidates:", fc.remote_candidates, flush=True)
    fc.connect()
    await fc.wait_connected(10)
    print("DTLS-SRTP connected:", fc.endpoint.srtp_in.profile, flush=True)
    await asyncio.wait_for(fc.display_ready.wait(), 10)
    print(f"ResolveDiscovery after DTLS: HTTP {fc.resolve_status}; READY", flush=True)
    print("GetCurrentTimeRequest ->", await fc.get_current_time(), flush=True)
    print("keepalive -> code", (await fc.keepalive())["code"], flush=True)
    for buttons in (0x10, 0x30, 0x20, 0x0):
        seq = fc.send_gamepad(buttons=buttons, lx=-1000 if buttons else 0)
        print(f"sent series {seq} buttons=0x{buttons:x}; ack ->", await fc.wait_ack(3), flush=True)
        await asyncio.sleep(0.1)
    print(fc.date_verdict(), flush=True)
    print(f"AUTOLINK OK reused={fc.reused}", flush=True)
    fc.close()
    return 0


async def run_provisioning(fc, args) -> int:
    await fc.start_udp()
    st, reg = await fc.register(resume=True)
    print("first registration:", st, "display" in reg, flush=True)
    await asyncio.sleep(0.5)
    st, reg2 = await fc.register(resume=False)
    print(f"SECOND REGISTRATION display={'display' in reg2}", flush=True)
    fc.close()
    return 0


async def main(args) -> int:
    FirmwareLike.naive = not args.polite
    fc = FirmwareLike(args.host, args.https_port, bind_ip="0.0.0.0", dtls_role="client",
                      controlling=True, raw_dtls=True, game_mode=False)
    try:
        if args.flow == "provisioning":
            return await run_provisioning(fc, args)
        return await run_autolink(fc, args)
    except Exception as e:
        print(f"FIRMWARE-LIKE FAILED: {type(e).__name__}: {e}", flush=True)
        print(fc.date_verdict(), flush=True)
        return 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--naive", action="store_true", help="default: always reuse the connection")
    ap.add_argument("--polite", action="store_true", help="drop connection on Connection: close")
    ap.add_argument("--flow", choices=("autolink", "provisioning"), default="autolink")
    sys.exit(asyncio.run(main(ap.parse_args())))
