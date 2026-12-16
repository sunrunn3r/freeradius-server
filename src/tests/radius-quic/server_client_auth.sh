#!/bin/sh
#
#  Check that proto_radius_quic refuses clients which it must not accept:
#
#  - a client with no certificate.
#  - a client whose certificate is from a CA which the server does not use.
#  - a client which asks for a different ALPN identifier.
#  - a client whose address is not a configured RADIUS client.  The
#    handshake succeeds, and the server then closes the connection with
#    UNKNOWN_CLIENT (6).
#
#  $Id$
#
NAME=server_client_auth
. "$TESTDIR/common.sh"

server_start

rc_run 'User-Name = "bob", User-Password = "hello"' -P quic -t 2 -r 1 \
	-T "ca_file=$CA_FILE" -T "server_name=$SERVER_NAME" "127.0.0.1:$PORT" auth
[ "$RC" -ne 0 ] || fail "the server accepted a client with no certificate"
grep -qF "Received Access-Accept" "$LOG" && fail "the server answered a client with no certificate"

#
#  The ECC client certificate is signed by the ECC CA.  The server only
#  accepts the RSA CA.  In TLS 1.3 the client may finish its side of the
#  handshake before the server checks the certificate.  The server then closes
#  the connection with the TLS alert unknown_ca (48), which QUIC sends as
#  0x100 + 48 = 304.
#
scenario good "handshake 0|close 304" -c "$CERTDIR/ecc/client.pem" -k "$CERTDIR/ecc/client.key"

#
#  OpenSSL sends nothing when ALPN fails, so the client waits for its
#  timeout.
#
scenario good "handshake 0" -A "radius/1.1" -t 3

server_stop

#
#  The server sends CONNECTION_CLOSE with UNKNOWN_CLIENT straight after the
#  handshake.  The OpenSSL 4.1 client sometimes misses that frame, and then
#  waits for its timeout, so the server log is what this case checks.
#
CLIENT_ADDR=192.0.2.1
server_start
scenario good "close 6|timeout 0" -t 3
server_stop

grep -q "Closing connection .* - Unknown client" "$SERVER_LOG" || fail "radiusd did not close the connection from an unknown client"
grep -q "Sending Access-Accept" "$SERVER_LOG" && fail "radiusd answered an unknown client"

pass
