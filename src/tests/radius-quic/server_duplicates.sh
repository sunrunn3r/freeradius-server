#!/bin/sh
#
#  Check duplicate detection in proto_radius_quic.  A client which gives up
#  on a request, or whose connection fails, may send the same request again,
#  with the same Token, on a new connection.  The server must not run it a
#  second time, and must send the response on the new stream.
#
#  quic_client_test uses Tokens from a random base on each run.  Here `-b`
#  sets the base, so that a run sends a copy of a request from an earlier
#  run.  cleanup_delay is 5s, so that a cached response is still there when
#  the copy arrives.
#
#  - A request which the client cancelled while the server was working on
#    it.  The copy gets the response when the server finishes.
#  - A request whose connection the client left while the server was working
#    on it.  The copy gets the response, and the earlier copy is discarded.
#  - A request which was answered.  The copy gets the cached response.
#  - A request with the same Token as an earlier one, but different
#    contents.  It is not a copy, and the server runs it.
#  - A request which the server discarded, and whose connection the client
#    left.  The copy is discarded too, once the server forgets the earlier
#    one, after cleanup_delay.
#
#  $Id$
#
NAME=server_duplicates
. "$TESTDIR/common.sh"

CONF_DIR="$OUTPUT/$NAME.d"
rm -rf "$CONF_DIR"
mkdir -p "$CONF_DIR"
sed -e 's/^\([	 ]*cleanup_delay = \).*$/\15/' "$TESTDIR/radiusd.conf" > "$CONF_DIR/radiusd.conf"
grep -q 'cleanup_delay = 5$' "$CONF_DIR/radiusd.conf" || fail "radiusd.conf has no cleanup_delay"

server_start

scenario cancel "cancelled 0" -b 0x1000 -u slow
scenario good "response 2" -b 0x1000 -u slow

scenario abandon "cancelled 0" -b 0x2000 -u slow
scenario good "response 2" -b 0x2000 -u slow

scenario good "response 2" -b 0x3000
scenario good "response 2" -b 0x3000

scenario good "response 2" -b 0x4000 -u bob
scenario good "response 2" -b 0x4000 -u alice

scenario abandon "cancelled 0" -b 0x5000 -u drop
scenario drop "reset 3" -b 0x5000

server_stop

#
#  The server ran one request for each of the first three cases, and two for
#  the fourth.  The worker logs each response which it sends.
#
count=$(grep -c "Sending Access-Accept .* via socket" "$SERVER_LOG")
[ "$count" -eq 5 ] || fail "radiusd ran $count requests which it accepted, expected 5"

count=$(grep -c "is a copy of an earlier one" "$SERVER_LOG")
[ "$count" -eq 4 ] || fail "radiusd found $count copies of earlier requests, expected 4"

grep -q "Sending duplicate reply" "$SERVER_LOG" || fail "radiusd did not send a cached response"
grep -q "we are not responding to this request" "$SERVER_LOG" || fail "radiusd ran the copy of a discarded request"

pass
