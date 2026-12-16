#!/bin/sh
#
#  Check what proto_radius_quic does with input which a client must not
#  send.  quic_client_test sends it, and says what the server did.
#
#  - Framing errors close the connection with PROTOCOL_ERROR (2): a Length
#    field of less than 20, a FIN before the end of the packet, data after the
#    packet, two packets on one stream, a malformed attribute, and a
#    unidirectional stream.
#
#  - Requests which the server does not answer reset the stream with
#    REQUEST_DISCARDED (3): one which the policy discards, one which is larger
#    than max_packet_size, and one which is not complete after
#    request_timeout.
#
#  After each one, a good request on a new connection must still be answered.
#
#  The OpenSSL 4.1 client sometimes misses a CONNECTION_CLOSE which arrives
#  straight after the handshake, and then waits for its timeout.  aioquic
#  always sees it.  So for the cases which close the connection, the server
#  log is checked for the reason, and the client may time out.
#
#  $Id$
#
NAME=server_malformed
. "$TESTDIR/common.sh"

CLOSED="close 2|timeout 0"

server_start

scenario good "response 2"
scenario drop "reset 3"
scenario short_length "$CLOSED" -t 2
scenario early_fin "$CLOSED" -t 2
scenario trailing_data "$CLOSED" -t 2
scenario two_requests "$CLOSED" -t 2
scenario bad_attribute "$CLOSED" -t 2
scenario unidirectional "$CLOSED" -t 2
scenario oversize "reset 3"
scenario partial "reset 3"
scenario good "response 2"

server_stop

for reason in "Packet Length field is less than 20" \
	      "Stream ended before the end of the packet" \
	      "Client sent data after the request" \
	      "Malformed RADIUS packet" \
	      "Peer opened a unidirectional stream"; do
	grep -q "Closing connection .* - $reason" "$SERVER_LOG" || fail "radiusd did not close a connection with \"$reason\""
done

count=$(grep -c "Closing connection .* - Client sent data after the request" "$SERVER_LOG")
[ "$count" -eq 2 ] || fail "expected two connections closed for data after the request, found $count"

pass
