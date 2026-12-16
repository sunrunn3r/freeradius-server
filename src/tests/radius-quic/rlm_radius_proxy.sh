#!/bin/sh
#
#  Check that the `radius` module proxies over RADIUS/QUIC.  radclient sends
#  RADIUS/UDP to radiusd with front.conf, which proxies each request over
#  QUIC to radiusd with radiusd.conf.
#
#  - Access-Accept with the Reply-Message from the home server,
#    Access-Reject, and Accounting-Response come back through the proxy.
#  - The home server discards a request, and resets its stream.  The module
#    fails the request at once, rather than waiting for a timeout.
#  - 200 requests, 50 at a time, each on its own stream.
#
#  $Id$
#
NAME=rlm_radius_proxy
. "$TESTDIR/common.sh"

server_start
front_start

rc_run 'User-Name = "bob", User-Password = "hello"' -x "127.0.0.1:$FRONT_PORT" auth testing123
expect 0 "Received Access-Accept" "Access-Request with the right password"
expect 0 "Hello over QUIC" "Reply-Message from the home server"

rc_run 'User-Name = "bob", User-Password = "wrong"' -x "127.0.0.1:$FRONT_PORT" auth testing123
expect 1 "Received Access-Reject" "Access-Request with the wrong password"

rc_run 'User-Name = "bob", Acct-Status-Type = Start, Acct-Session-Id = "1"' -x \
	"127.0.0.1:$FRONT_PORT" acct testing123
expect 0 "Received Accounting-Response" "Accounting-Request"

#
#  The home server's cleanup_delay is 0.5s, and the module's timeout is far
#  longer.  So a reply within 5 seconds means that the reset failed the
#  request.
#
rc_run 'User-Name = "drop", User-Password = "hello"' -x -t 5 -r 1 "127.0.0.1:$FRONT_PORT" auth testing123
expect 1 "Received Access-Reject" "Access-Request which the home server discards"
grep -q "Home server discarded the request" "$FRONT_LOG" || fail "the module did not see the stream reset"

i=0
FILES=
while [ $i -lt 50 ]; do
	printf 'User-Name = "user%d"\nUser-Password = "hello"\n' $i > "$OUTPUT/$NAME.request.$i"
	FILES="$FILES -f $OUTPUT/$NAME.request.$i"
	i=$((i + 1))
done

$RADCLIENT -D "$DICT_PATH" -c 4 $FILES -s "127.0.0.1:$FRONT_PORT" auth testing123 > "$LOG" 2>&1
RC=$?
expect 0 "Accepted      : 200" "200 requests, 50 in parallel"

front_stop
server_stop

grep -q "QUIC connection open" "$FRONT_LOG" || fail "the module did not log the QUIC connection"

count=$(grep -c "Sending Access-Accept" "$SERVER_LOG")
[ "$count" -ge 201 ] || fail "the home server sent $count Access-Accepts, expected at least 201"

pass
