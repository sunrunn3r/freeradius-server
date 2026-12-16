#!/bin/sh
#
#  Check that proto_radius_quic answers radclient: Access-Accept,
#  Access-Reject, Accounting-Response and Status-Server, a request which the
#  server discards, and many requests in parallel, each on its own stream.
#
#  $Id$
#
NAME=server_radclient
. "$TESTDIR/common.sh"

TLS="-T ca_file=$CA_FILE -T certificate_file=$CLIENT_CERT -T private_key_file=$CLIENT_KEY -T private_key_password=whatever -T server_name=$SERVER_NAME"

server_start

rc_run 'User-Name = "bob", User-Password = "hello"' -P quic -x $TLS "127.0.0.1:$PORT" auth
expect 0 "Received Access-Accept" "Access-Request with the right password"
expect 0 "Hello over QUIC" "Reply-Message in the Access-Accept"

rc_run 'User-Name = "bob", User-Password = "wrong"' -P quic -x $TLS "127.0.0.1:$PORT" auth
expect 1 "Received Access-Reject" "Access-Request with the wrong password"

rc_run 'User-Name = "bob", Acct-Status-Type = Start, Acct-Session-Id = "1"' -P quic -x $TLS \
	"127.0.0.1:$PORT" acct
expect 0 "Received Accounting-Response" "Accounting-Request"

rc_run 'Message-Authenticator = 0x00' -P quic -x $TLS "127.0.0.1:$PORT" status
expect 0 "Received Access-Accept" "Status-Server"

#
#  The server resets the stream with REQUEST_DISCARDED, so radclient does
#  not wait for its timeout.
#
rc_run 'User-Name = "drop", User-Password = "hello"' -P quic -x -t 20 -r 1 $TLS "127.0.0.1:$PORT" auth
expect 1 "Server discarded the request" "Access-Request which the server discards"

#
#  200 requests, 50 at a time: radclient sends the requests from each '-f'
#  file in parallel with the other files, and '-c 4' sends each one four
#  times.  Each request goes on a new stream.
#
FILES=
i=0
while [ $i -lt 50 ]; do
	printf 'User-Name = "user%d"\nUser-Password = "hello"\n' $i > "$OUTPUT/$NAME.request.$i"
	FILES="$FILES -f $OUTPUT/$NAME.request.$i"
	i=$((i + 1))
done

$RADCLIENT -D "$DICT_PATH" -P quic -c 4 $FILES -s $TLS "127.0.0.1:$PORT" auth > "$LOG" 2>&1
RC=$?
expect 0 "Accepted      : 200" "200 requests, 50 in parallel"

server_stop

count=$(grep -c "Sending Access-Accept" "$SERVER_LOG")
[ "$count" -ge 202 ] || fail "radiusd sent $count Access-Accepts, expected at least 202"

pass
