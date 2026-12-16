#!/bin/sh
#
#  Check multi-request streams in proto_radius_quic: a client may send many
#  requests on one stream, and the server answers them all on that stream,
#  then sends the FIN once the client has sent its FIN.
#
#  - Two and three requests on one stream are all answered.
#  - On a multi-request stream, a request which the policy discards gets no
#    response, and the stream is not reset, as the other requests on it are
#    answered.
#
#  $Id$
#
NAME=server_multi_request
. "$TESTDIR/common.sh"

server_start

scenario two_requests "responses 2"
scenario multi "responses 3"
scenario multi_drop "responses 2"
scenario good "response 2"

server_stop

count=$(grep -c "Sending Access-Accept .* via socket" "$SERVER_LOG")
[ "$count" -eq 8 ] || fail "radiusd sent $count Access-Accepts, expected 8"

pass
