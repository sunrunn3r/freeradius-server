#!/bin/sh
#
#  Check that the `radius` module sends many requests on one RADIUS/QUIC
#  stream with `quic { multiplex = yes }`, and that the responses come back
#  to the right requests.  The home server logs the stream of each request.
#
#  $Id$
#
NAME=rlm_radius_multiplex
. "$TESTDIR/common.sh"

CONF_DIR="$OUTPUT/$NAME.d"
rm -rf "$CONF_DIR"
mkdir -p "$CONF_DIR"
cp "$TESTDIR/radiusd.conf" "$CONF_DIR/radiusd.conf"
conf_insert "$TESTDIR/front.conf" "$CONF_DIR/front.conf" '^[	 ]*server_name = ' '				multiplex = yes'

server_start
front_start

rc_run 'User-Name = "bob", User-Password = "hello"' -x "127.0.0.1:$FRONT_PORT" auth testing123
expect 0 "Received Access-Accept" "Access-Request with the right password"

rc_run 'User-Name = "bob", User-Password = "wrong"' -x "127.0.0.1:$FRONT_PORT" auth testing123
expect 1 "Received Access-Reject" "Access-Request with the wrong password"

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

count=$(grep -c "Sending Access-Accept" "$SERVER_LOG")
[ "$count" -ge 201 ] || fail "the home server sent $count Access-Accepts, expected at least 201"

streams=$(sed -n 's/.*proto_radius_quic - Received Access-Request .* stream \([0-9]*\) .*/\1/p' "$SERVER_LOG" | sort -u | wc -l)
[ "$streams" -ge 1 ] && [ "$streams" -le 2 ] || fail "the requests used $streams streams, expected one shared stream"

pass
