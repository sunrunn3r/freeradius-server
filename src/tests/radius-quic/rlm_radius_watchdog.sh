#!/bin/sh
#
#  Check the RADIUS/QUIC watchdog of the `radius` module.  With a
#  `status_check` section, a connection which has requests waiting, and has
#  received nothing for `quic.watchdog`, gets a Status-Server.  No reply
#  means that the connection is dead, and its requests move to a new
#  connection.
#
#  - The home server takes 3 seconds over a request, and the watchdog is 1
#    second.  The home server answers the Status-Server, so the connection
#    stays open, and the request is accepted.
#  - The home server is killed while 10 requests wait, and started again.
#    It acknowledged the requests, and the new process does not know the
#    connection, so only the watchdog finds that it is dead.  Without the
#    watchdog, the requests would wait for the QUIC idle timeout.  Each
#    worker has only the one connection, so the trunk fails the requests,
#    rather than moving them.  They must fail within a few seconds.
#  - The proxy then reconnects, and proxies new requests.  A new request
#    which goes to a dead connection which the watchdog has not yet probed
#    fails within a few seconds, instead of being lost.
#
#  $Id$
#
NAME=rlm_radius_watchdog
. "$TESTDIR/common.sh"

CONF_DIR="$OUTPUT/$NAME.d"
rm -rf "$CONF_DIR"
mkdir -p "$CONF_DIR"
cp "$TESTDIR/radiusd.conf" "$CONF_DIR/radiusd.conf"
conf_insert "$TESTDIR/front.conf" "$CONF_DIR/front.0.conf" '^		type = Accounting-Request$' '
		status_check {
			type = Status-Server
		}'
conf_insert "$CONF_DIR/front.0.conf" "$CONF_DIR/front.1.conf" '^				server_name = ' '
				watchdog = 1'

#
#  Each worker has its own connections, and a stale connection only fails
#  once a request goes to it.  Two workers keep the number of tries low.
#
conf_insert "$CONF_DIR/front.1.conf" "$CONF_DIR/front.conf" '^cadir' '
thread pool {
	num_workers = 2
}'
rm -f "$CONF_DIR/front.0.conf" "$CONF_DIR/front.1.conf"

server_start
front_start

rc_run 'User-Name = "slower", User-Password = "hello"' -x -t 10 -r 1 "127.0.0.1:$FRONT_PORT" auth testing123
expect 0 "Received Access-Accept" "Access-Request which takes longer than the watchdog"

grep -q "sending a status check on connection" "$FRONT_LOG" || fail "the watchdog did not send a status check"
grep -q "Received a reply to the status check" "$FRONT_LOG" || fail "the watchdog did not see the reply"
if grep -q "No reply to the status check" "$FRONT_LOG"; then
	fail "the watchdog marked a live connection as dead"
fi

#
#  The home server dies while 10 requests wait for it.
#
i=0
FILES=
while [ $i -lt 10 ]; do
	printf 'User-Name = "slow"\nUser-Password = "hello"\nNAS-Port = %d\n' $i > "$OUTPUT/$NAME.kill.$i"
	FILES="$FILES -f $OUTPUT/$NAME.kill.$i"
	i=$((i + 1))
done

START=$(date +%s)
$RADCLIENT -D "$DICT_PATH" -t 15 -r 1 $FILES -s "127.0.0.1:$FRONT_PORT" auth testing123 > "$LOG" 2>&1 &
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

wait "$RC_PID"
ELAPSED=$(($(date +%s) - START))
grep -q "Lost          : 0" "$LOG" || fail "requests which waited on the dead connection got no reply"
[ "$ELAPSED" -le 8 ] || fail "the requests which waited on the dead connection took ${ELAPSED}s to fail"

#
#  Every reply has to come within 5 seconds, so no request is lost.
#
tries=0
while :; do
	rc_run 'User-Name = "bob", User-Password = "hello"' -x -t 5 -r 1 "127.0.0.1:$FRONT_PORT" auth testing123
	grep -q "Received Access-Accept" "$LOG" && break
	grep -q "Received Access-Reject" "$LOG" || fail "a request after the home server came back got no reply"
	tries=$((tries + 1))
	[ "$tries" -le 20 ] || fail "the proxy did not proxy a request after the home server came back"

	#
	#  The trunk refuses requests while it waits to reconnect.
	#
	sleep 0.5
done
echo "the requests failed after ${ELAPSED}s, and the proxy proxied a new request after $tries failed tries"

front_stop
server_stop

grep -q "No reply to the status check, marking connection .* as dead" "$FRONT_LOG" || \
	fail "the watchdog did not find the dead connection"

pass
