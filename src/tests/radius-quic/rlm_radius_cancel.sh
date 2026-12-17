#!/bin/sh
#
#  Check that the `radius` module is cancelled safely while it waits for a
#  RADIUS/QUIC home server.  The request is then suspended in the module,
#  with the module's state on the unlang stack, and a request in progress on
#  a QUIC stream.
#
#  - An unlang `timeout` cancels the module.  The module gives up the stream,
#    and the proxy rejects the request without waiting for the home server.
#    The module has sent the FIN, so OpenSSL can't reset the stream, and
#    freeing it sends STOP_SENDING, which OpenSSL always sends with error
#    code 0.  The home server finishes the request, as a copy may yet
#    arrive.
#  - 50 cancellations at once, mixed with 50 requests which are not
#    cancelled.  The others are all accepted, and no connection closes.
#  - The home server dies while 20 requests wait for it, and is started
#    again.  The proxy must survive, and proxy new requests.  The waiting
#    requests are not checked: the home server acknowledged them before it
#    died, so the module only finds that their connections are dead when it
#    next sends on them, or at the QUIC idle timeout.
#  - Neither server crashes, or fails an assertion.
#
#  $Id$
#
NAME=rlm_radius_cancel
. "$TESTDIR/common.sh"

server_start
front_start

rc_run 'User-Name = "bob", User-Password = "hello"' -x "127.0.0.1:$FRONT_PORT" auth testing123
expect 0 "Received Access-Accept" "Access-Request before the cancellations"

#
#  The home server takes one second to answer "slow".  The timeout cancels
#  the module after 300ms.  The radclient timeout of 5s, with no retries,
#  means that a reply came from the proxy itself.
#
rc_run 'User-Name = "slow", User-Password = "hello", Called-Station-Id = "cancel"' \
	-x -t 5 -r 1 "127.0.0.1:$FRONT_PORT" auth testing123
expect 1 "Received Access-Reject" "Access-Request which the timeout cancels"

grep -q "Timeout reached, signalling interpreter to cancel child section" "$FRONT_LOG" || \
	fail "the timeout did not cancel the module"

#
#  Whether the home server's response is refused by STOP_SENDING, or
#  arrives and is thrown away, depends on timing.  Either way, the proxy
#  must survive it.
#
tries=0
while ! grep -qE "Sending Access-Accept .* via socket|Failed writing response on stream" "$SERVER_LOG"; do
	tries=$((tries + 1))
	[ "$tries" -le 30 ] || fail "the home server did not finish the cancelled request"
	sleep 0.1
done
sleep 0.2
kill -0 "$FRONT_PID" 2> /dev/null || fail "the proxy died after the home server answered a cancelled request"

#
#  50 requests which are cancelled, and 50 which are not, at once.
#
i=0
FILES=
while [ $i -lt 50 ]; do
	printf 'User-Name = "slow"\nUser-Password = "hello"\nCalled-Station-Id = "cancel"\nNAS-Port = %d\n' $i \
		> "$OUTPUT/$NAME.cancel.$i"
	printf 'User-Name = "user%d"\nUser-Password = "hello"\n' $i > "$OUTPUT/$NAME.good.$i"
	FILES="$FILES -f $OUTPUT/$NAME.cancel.$i -f $OUTPUT/$NAME.good.$i"
	i=$((i + 1))
done

$RADCLIENT -D "$DICT_PATH" -t 5 -r 1 $FILES -s "127.0.0.1:$FRONT_PORT" auth testing123 > "$LOG" 2>&1
grep -q "Accepted      : 50" "$LOG" || fail "the requests which were not cancelled were not all accepted"
grep -q "Rejected      : 50" "$LOG" || fail "the cancelled requests were not all rejected"

if grep -qE "Connection changed state .* -> (CLOSED|FAILED)|QUIC connection failed" "$FRONT_LOG"; then
	fail "a QUIC connection closed, but cancelling a request must not close the connection"
fi

#
#  The home server dies while 20 requests wait for it.  The requests are not
#  cancelled by the timeout.
#
i=0
FILES=
while [ $i -lt 20 ]; do
	printf 'User-Name = "slow"\nUser-Password = "hello"\nNAS-Port = %d\n' $i > "$OUTPUT/$NAME.kill.$i"
	FILES="$FILES -f $OUTPUT/$NAME.kill.$i"
	i=$((i + 1))
done

$RADCLIENT -D "$DICT_PATH" -t 2 -r 1 $FILES -s "127.0.0.1:$FRONT_PORT" auth testing123 \
	> "$OUTPUT/$NAME.kill.out" 2>&1 &
RC_PID=$!

#
#  RADIUSD may be a wrapper, which would not pass SIGKILL on, so kill its
#  child if it has one.
#
sleep 0.5
pid=$(pgrep -P "$SERVER_PID" | head -n 1)
kill -9 "${pid:-$SERVER_PID}"
wait "$SERVER_PID" 2> /dev/null
SERVER_PID=
mv "$SERVER_LOG" "$SERVER_LOG.killed"

server_start
kill -0 "$FRONT_PID" 2> /dev/null || fail "the proxy died when the home server died"

#
#  Each worker has its own connections.  A request may go to a connection
#  which the module does not yet know is dead.  The new home server process
#  does not know the connection, and can't send a stateless reset for it, so
#  the request is lost.  So allow a few tries.
#
tries=0
while :; do
	rc_run 'User-Name = "bob", User-Password = "hello"' -x -t 1 -r 1 "127.0.0.1:$FRONT_PORT" auth testing123
	grep -q "Received Access-Accept" "$LOG" && break
	tries=$((tries + 1))
	[ "$tries" -le 30 ] || fail "the proxy did not proxy a request after the home server came back"
done
echo "proxied a request after $tries failed tries"

#
#  radclient waits for each lost request in turn, which takes too long.
#
pid=$(pgrep -P "$RC_PID" | head -n 1)
kill ${pid:-} "$RC_PID" 2> /dev/null
wait "$RC_PID" 2> /dev/null

#
#  The proxy stops while the requests which were sent to the dead home
#  server are still suspended in the module.
#
front_stop
server_stop

pass
