#!/usr/bin/env bash
# One command: build the C receiver, start it, run the Python fake controller against it,
# print how far the handshake got.  Run from MSYS2 bash (Windows) or any Linux shell.
#   bash run_harness.sh [seconds]   (default 20)
# Two runs: the display link alone (receiver.log / fake.log), then the game session
# (fake_controller.py --game: StartGame, second ICE/DTLS link, game input, rumble;
# receiver-game.log / fake-game.log).
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
secs="${1:-20}"
fake="$here/../../../../stadiacast/tests/fake_controller.py"
PY="${PYTHON:-python}"
cd "$here" && make -s || exit 1
exe=./stadiacast_host; [ -x ./stadiacast_host.exe ] && exe=./stadiacast_host.exe
$exe 8080 8443 8123 30000 >receiver.log 2>&1 &
rx=$!
sleep 1
timeout "$secs" "$PY" "$fake" --host 127.0.0.1 --https-port 8443 >fake.log 2>&1
echo "fake controller exit: $?"
kill $rx 2>/dev/null; wait $rx 2>/dev/null

HARNESS_RUMBLE=1 $exe 8080 8443 8123 30000 >receiver-game.log 2>&1 &
rx=$!
sleep 1
timeout "$secs" "$PY" "$fake" --host 127.0.0.1 --https-port 8443 --game 8 >fake-game.log 2>&1
echo "fake controller (game) exit: $?"
kill $rx 2>/dev/null; wait $rx 2>/dev/null

# Same again with the bare InputProtocolMessage on 0x66: our acks and rumble must mirror it.
HARNESS_RUMBLE=1 $exe 8080 8443 8123 30000 >receiver-raw.log 2>&1 &
rx=$!
sleep 1
timeout "$secs" "$PY" "$fake" --host 127.0.0.1 --https-port 8443 --game 8 --game-framing raw >fake-raw.log 2>&1
echo "fake controller (game, raw framing) exit: $?"
kill $rx 2>/dev/null; wait $rx 2>/dev/null

# Firmware-like client: one reused connection per host, offer inside RegisterController.
$exe 8080 8443 8123 30000 >receiver-autolink.log 2>&1 &
rx=$!
sleep 1
timeout "$secs" "$PY" "$here/firmware_like.py" --host 127.0.0.1 --https-port 8443 >fake-autolink.log 2>&1
echo "firmware-like autolink exit: $?"
kill $rx 2>/dev/null; wait $rx 2>/dev/null

$exe 8080 8443 8123 30000 >receiver-prov.log 2>&1 &
rx=$!
sleep 1
timeout "$secs" "$PY" "$here/firmware_like.py" --host 127.0.0.1 --https-port 8443 --flow provisioning >fake-prov.log 2>&1
echo "firmware-like provisioning exit: $?"
kill $rx 2>/dev/null; wait $rx 2>/dev/null

$exe 8080 8443 8123 30000 >receiver-probe.log 2>&1 &
rx=$!
sleep 1
timeout "$secs" "$PY" "$here/tls_probe.py" 8443 >probe.log 2>&1
echo "tls probe exit: $?"
kill $rx 2>/dev/null; wait $rx 2>/dev/null

echo "===== how far the handshake got ====="
chk(){ if grep -qE "$2" "$3"; then echo "  [x] $1"; else echo "  [ ] $1"; fi; }
chk "boot requests answered (generate_204 ... RegisterController)" "register_controller" fake.log
chk "receiver registered a slot"                                  "slot 0 registered" receiver.log
chk "DiscoverDisplay answered"                                    "DiscoverDisplayResponse" fake.log
chk "WebRTC answer (GMsg) reached the controller"                 "GMsg #[0-9]+: answer from receiver" fake.log
chk "GMsg acked by the controller"                                "GMsg #[0-9]+ acked" receiver.log
chk "ICE: controller's check verified by the receiver"            "ICE check verified" receiver.log
chk "DTLS up (fake controller checked our fingerprint)"           "DTLS-SRTP connected" fake.log
chk "slot reached RPC_READY"                                      "RPC_READY" receiver.log
chk "vpad_add called"                                             "\[vpad\] ADD" receiver.log
chk "vpad_update called"                                          "\[vpad\] UPDATE" receiver.log
echo "===== game session (second run) ====="
chk "StartGame sent, controller got it"                           "StartGame key=" fake-game.log
chk "game-session offer answered (ProxyRequest)"                  "game session offer .* answered" receiver-game.log
chk "game link: ICE check verified"                               "ICE check verified .*\(game\)" receiver-game.log
chk "game link: DTLS up"                                          "game session DTLS up" receiver-game.log
chk "StartGame answered OK (GAME_STARTED)"                        "StartGame OK" receiver-game.log
chk "focus_game answered OK"                                      "focus_game OK" receiver-game.log
chk "game-link input read"                                        "input arrives on the game link" receiver-game.log
chk "game-link input acked (fake got both acks)"                  "game input series [0-9]+ buttons=0x0; ack" fake-game.log
chk "game input reached vpad (A -> Cross 0x4000)"                 "\[vpad\] UPDATE .*buttons=0x00004000" receiver-game.log
chk "rumble reached the fake controller's motors"                 "motors left=[1-9]" fake-game.log
chk "rumble ended with an explicit 0/0"                           "motors left=0 right=0 \(write\)" fake-game.log
chk "RTP framing: no 0x66 framing errors at the controller"       "done: .* 0 framing errors" fake-game.log
echo "===== game session, raw framing (third run) ====="
chk "raw: game-link input acked"                                  "game input series [0-9]+ buttons=0x0; ack" fake-raw.log
chk "raw: receiver mirrored the bare framing"                     "framing is bare" receiver-raw.log
chk "raw: rumble reached the motors"                              "motors left=[1-9]" fake-raw.log
chk "raw: no 0x66 framing errors at the controller"               "done: .* 0 framing errors" fake-raw.log
echo "===== firmware-like client (runs 4-6) ====="
chk "autolink: RegisterController carried the offer"   "offer from controller" receiver-autolink.log
chk "autolink: second request on a reused connection"  "reused=[1-9]" fake-autolink.log
chk "autolink: reached READY and input acked"          "AUTOLINK OK" fake-autolink.log
chk "autolink: replies carry a correct Date"           "DATE OK" fake-autolink.log
chk "provisioning: 2nd registration without display"   "SECOND REGISTRATION display=False" fake-prov.log
chk "probe: all HTTPS cases incl. keep-alive"          "^\[PASS\] F" probe.log
echo "----- last lines: fake.log -----";          tail -n 4 fake.log
echo "----- last lines: fake-game.log -----";     tail -n 12 fake-game.log
echo "----- receiver-game.log (stadiacast lines) -----"; grep -E "slot 0|vpad|harness" receiver-game.log | tail -n 30
