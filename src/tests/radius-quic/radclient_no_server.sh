#!/bin/sh
#
#  Check that radclient gives up cleanly when nothing answers on the QUIC
#  port, and that it warns about options which RADIUS/QUIC does not use.
#
#  Nothing listens on PORT, so the kernel refuses the Initial packet, and
#  the handshake fails at once.
#
#  $Id$
#
NAME=radclient_no_server
. "$TESTDIR/common.sh"

rc_run 'User-Name = "bob"' -P quic -t 2 -i 5 \
	-T "ca_file=$CA_FILE" -T "certificate_file=$CLIENT_CERT" \
	-T "private_key_file=$CLIENT_KEY" -T private_key_password=whatever \
	-T "server_name=$SERVER_NAME" \
	"127.0.0.1:$PORT" auth

expect 1 "Failed connecting to the server over QUIC" "nothing listening"

if ! grep -qF "Ignoring '-i', as RADIUS/1.1 over QUIC does not use IDs" "$LOG"; then
	fail "radclient did not warn about '-i'"
fi

pass
