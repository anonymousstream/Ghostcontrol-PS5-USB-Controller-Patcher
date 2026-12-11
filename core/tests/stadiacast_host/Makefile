# Host harness for the StadiaCast receiver. Build inside MSYS2 (or Linux):
#   make        -> ./stadiacast_host
#   make strict -> the receiver sources once more with -Wall -Wextra -Werror (no link)
S := ../../src
all: stadiacast_host
SC := gc_stadiacast.c gc_stadiacast_certs.c gc_stadiacast_proto.c gc_stadiacast_sdp.c \
  gc_stadiacast_stun.c gc_stadiacast_dtls.c gc_stadiacast_pad.c gc_stadiacast_rpc.c \
  gc_stadiacast_link.c gc_stadiacast_rumble.c gc_stadiacast_discovery.c gc_stadiacast_http.c \
  gc_stadiacast_http_parse.c gc_stadiacast_loop.c
SRC := harness_main.c vpad_stub.c $(S)/gc_log_sink.c $(addprefix $(S)/,$(SC))
HDR := $(wildcard $(S)/gc_stadiacast*.h) $(S)/bt/ps5_vpad.h
CFLAGS := -std=gnu11 -O0 -g -w -D_GNU_SOURCE -DGC_APP_STADIACAST=1 -I$(S) -I$(S)/bt

# Two production files are compiled with one function renamed, so the harness
# can stand in for it (see vpad_stub.c): the Clearcut SNI block, and the LAN
# address the receiver advertises as its ICE candidate (127.0.0.1 here).
net_renamed.o: $(S)/gc_stadiacast_net.c $(HDR)
	$(CC) $(CFLAGS) -Dgcs_tls_sni_is_blocked=gcs_tls_sni_is_blocked_orig -c $< -o $@
sock_renamed.o: $(S)/gc_stadiacast_sock.c $(HDR)
	$(CC) $(CFLAGS) -Dgcs_sc_lan_ip=gcs_sc_lan_ip_orig -c $< -o $@
stadiacast_host: $(SRC) $(HDR) net_renamed.o sock_renamed.o
	$(CC) $(CFLAGS) $(SRC) net_renamed.o sock_renamed.o -lssl -lcrypto -lpthread -o $@

# The files Steps 3-5 changed, at the console build's warning level.
STRICT := gc_stadiacast_sdp.c gc_stadiacast_stun.c gc_stadiacast_dtls.c gc_stadiacast_link.c \
  gc_stadiacast_discovery.c gc_stadiacast_loop.c gc_stadiacast_rpc.c gc_stadiacast_proto.c gc_stadiacast_pad.c \
  gc_stadiacast_rumble.c gc_stadiacast_http.c gc_stadiacast_http_parse.c
strict:
	for f in $(STRICT); do $(CC) -std=c11 -D_DEFAULT_SOURCE= -Wall -Wextra -Wshadow -Werror \
	  -DGC_APP_STADIACAST=1 -I$(S) -I$(S)/bt -fsyntax-only $(S)/$$f || exit 1; done; echo strict ok
clean:
	rm -f stadiacast_host stadiacast_host.exe net_renamed.o sock_renamed.o
.PHONY: all strict clean
