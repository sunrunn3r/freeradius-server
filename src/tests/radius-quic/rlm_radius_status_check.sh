#!/bin/sh
#
#  Check that the `radius` module runs status checks over RADIUS/QUIC.  With
#  a `status_check` section, the module only says that the connection is open
#  once the home server has answered a Status-Server, which goes on its own
#  stream like any other packet.
#
#  $Id$
#
NAME=rlm_radius_status_check
. "$TESTDIR/common.sh"

CONF_DIR="$OUTPUT/$NAME.d"
rm -rf "$CONF_DIR"
mkdir -p "$CONF_DIR"
cp "$TESTDIR/radiusd.conf" "$CONF_DIR/radiusd.conf"
conf_insert "$TESTDIR/front.conf" "$CONF_DIR/front.conf" '^		type = Accounting-Request$' '
		status_check {
			type = Status-Server
		}'
grep -q 'status_check {' "$CONF_DIR/front.conf" || fail "could not add the status_check section to front.conf"

server_start
front_start

rc_run 'User-Name = "bob", User-Password = "hello"' -x "127.0.0.1:$FRONT_PORT" auth testing123
expect 0 "Received Access-Accept" "Access-Request after the status check"

front_stop
server_stop

grep -q "QUIC handshake finished" "$FRONT_LOG" || fail "the module did not wait for the status check"
grep -q "Received Status-Server" "$SERVER_LOG" || fail "the home server did not receive a Status-Server"

pass
