#
#  Shared by the RADIUS/QUIC test scripts.  Each script sets NAME, then
#  includes this file with ". "$TESTDIR/common.sh"".
#
#  Environment, set by src/tests/radius-quic/all.mk:
#    OUTPUT     directory for the log files and the receipt file
#    TESTDIR    this directory
#    CERTDIR    raddb/certs, which "make" fills with test certificates
#    DICT_PATH  dictionary directory
#    PORT       port for the test to use
#    RADCLIENT  command that runs radclient, possibly several words
#    RADIUSD    command that runs radiusd, possibly several words
#    QUIC_CLIENT command that runs quic_client_test
#
#  $Id$
#

RECEIPT="$OUTPUT/$NAME.receipt"
LOG="$OUTPUT/$NAME.out"
SERVER_PID=
SERVER_LOG=

mkdir -p "$OUTPUT"
rm -f "$RECEIPT" "$LOG"

fail() {
	echo "$NAME.sh: $1"
	if [ -f "$LOG" ]; then
		echo "--- $LOG ---"
		cat "$LOG"
	fi
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2> /dev/null
		wait "$SERVER_PID" 2> /dev/null
	fi
	if [ -n "$SERVER_LOG" ] && [ "$SERVER_LOG" != "$LOG" ] && [ -f "$SERVER_LOG" ]; then
		echo "--- $SERVER_LOG ---"
		cat "$SERVER_LOG"
	fi
	exit 1
}

pass() {
	echo "$NAME.sh: ${1:-passed}" > "$RECEIPT"
	exit 0
}

#
#  radclient only has '-P quic' when it was built with OpenSSL 4.0 or later.
#
if ! $RADCLIENT -h 2>&1 | grep -q 'udp or quic'; then
	echo "$NAME.sh: skipped, radclient was built without RADIUS/QUIC"
	pass "skipped, radclient was built without RADIUS/QUIC"
fi

#
#  The test certificates which raddb/certs makes.  The server certificate is
#  for radius.example.org.
#
CA_FILE="$CERTDIR/rsa/ca.pem"
CLIENT_CERT="$CERTDIR/rsa/client.crt"
CLIENT_KEY="$CERTDIR/rsa/client.key"
SERVER_NAME="radius.example.org"

#
#  Run radclient, with the request on stdin, and save everything which it
#  prints in $LOG.  Sets RC to the exit status.
#
#    rc_run <request> <radclient args...>
#
rc_run() {
	rc_request="$1"
	shift

	echo "$rc_request" | $RADCLIENT -D "$DICT_PATH" "$@" > "$LOG" 2>&1
	RC=$?
}

#
#  Check the exit status of the last rc_run, and that its output has a string.
#
#    expect <exit status> <string> <what the case checks>
#
expect() {
	if [ "$RC" -ne "$1" ]; then
		fail "$3: radclient exited with $RC, expected $1"
	fi

	if ! grep -qF -- "$2" "$LOG"; then
		fail "$3: radclient did not print \"$2\""
	fi
}

#
#  The tests which need a server run radiusd with radiusd.conf in this
#  directory.  These variables configure it, and a script may set them before
#  server_start.
#
#    MAX_STREAMS  max_streams of the listener
#    SERVER_CA    CA which must sign the client certificates
#    CLIENT_ADDR  address of the only RADIUS client
#
MAX_STREAMS=256
SERVER_CA="$CA_FILE"
CLIENT_ADDR=127.0.0.1

#
#  Start radiusd, and wait until it is ready.  Each test has its own
#  directory for the files which radiusd writes, as the tests may run at the
#  same time.
#
#  RADIUSD may be a wrapper which runs radiusd in a child process.  The
#  wrapper passes SIGTERM on, so server_stop works either way.  `-e` stops a
#  radiusd which the script somehow fails to stop.
#
server_start() {
	SERVER_DIR="$OUTPUT/$NAME"
	SERVER_LOG="$OUTPUT/$NAME.radiusd.log"

	rm -rf "$SERVER_DIR"
	mkdir -p "$SERVER_DIR"
	rm -f "$SERVER_LOG"

	OUTPUT="$SERVER_DIR" PORT="$PORT" MAX_STREAMS="$MAX_STREAMS" SERVER_CA="$SERVER_CA" \
		CLIENT_ADDR="$CLIENT_ADDR" \
		$RADIUSD -d "$TESTDIR" -D "$DICT_PATH" -n radiusd -fm -xx -e 60 -l stdout \
		> "$SERVER_LOG" 2>&1 &
	SERVER_PID=$!

	tries=0
	while ! grep -q "Ready to process requests" "$SERVER_LOG" 2> /dev/null; do
		if ! kill -0 "$SERVER_PID" 2> /dev/null; then
			LOG="$SERVER_LOG"
			fail "radiusd did not start"
		fi

		tries=$((tries + 1))
		if [ "$tries" -gt 200 ]; then
			server_stop
			LOG="$SERVER_LOG"
			fail "radiusd was not ready after 20 seconds"
		fi
		sleep 0.1
	done
}

#
#  Stop radiusd, and check that it did not crash or fail an assertion.
#
server_stop() {
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2> /dev/null
		wait "$SERVER_PID" 2> /dev/null
		SERVER_PID=
	fi

	if grep -qE "CAUGHT SIGNAL|ASSERT FAILED|SOFT ASSERT" "$SERVER_LOG"; then
		LOG="$SERVER_LOG"
		fail "radiusd crashed or failed an assertion"
	fi
}

#
#  Run quic_client_test with a scenario, and check what the server did.  The
#  program prints one line, e.g. "OUTCOME close 2".  The expected outcome may
#  list alternatives, e.g. "handshake 0|close 304", when the order of events
#  on the network decides which one the client sees.
#
#    scenario <name> <expected outcome> [quic_client_test args...]
#
scenario() {
	sc_name="$1"
	sc_want="$2"
	shift 2

	$QUIC_CLIENT -s "$sc_name" -p "$PORT" -C "$CA_FILE" -c "$CLIENT_CERT" -k "$CLIENT_KEY" -K whatever \
		-n "$SERVER_NAME" "$@" > "$LOG" 2>&1
	sc_got=$(sed -n 's/^OUTCOME //p' "$LOG")

	if ! echo "|$sc_want|" | grep -qF "|$sc_got|"; then
		server_stop
		fail "scenario $sc_name: expected \"$sc_want\", got \"$sc_got\""
	fi
	echo "scenario $sc_name: $sc_got"
}
