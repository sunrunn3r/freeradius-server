#!/bin/sh
#
#  Check that proto_radius_quic limits the requests in progress on one
#  connection to max_requests.  The test configuration has max_requests = 2,
#  and User-Name "slow" is answered after one second, so the requests stay in
#  progress.
#
#  - Three requests, each on its own stream: the third stream is reset with
#    EXCESSIVE_LOAD (5).
#  - Three requests on one stream: two are answered, and the third is
#    discarded silently, as the stream carries more than one request.
#
#  $Id$
#
NAME=server_max_requests
. "$TESTDIR/common.sh"

MAX_REQUESTS=2
server_start

scenario max_requests "reset 5"
scenario multi_max_requests "responses 2"
scenario good "response 2"

server_stop

grep -q "has too many requests in progress (max_requests = 2)" "$SERVER_LOG" || \
	fail "radiusd did not log max_requests"

pass
