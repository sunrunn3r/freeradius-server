#
#  Shared by the RADIUS/QUIC test scripts.  Each script sets NAME, then
#  includes this file with ". "$TESTDIR/common.sh"".
#
#  Environment, set by src/tests/radius-quic/all.mk:
#    OUTPUT     directory for the log files and the receipt file
#    TESTDIR    this directory
#    CERTDIR    raddb/certs, which "make" fills with test certificates
#    DICT_PATH  dictionary directory
#    PORT       port for the QUIC server
#    FRONT_PORT port for the UDP server which proxies to the QUIC server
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
FRONT_PID=
FRONT_LOG=

mkdir -p "$OUTPUT"
rm -f "$RECEIPT" "$LOG"

fail() {
	echo "$NAME.sh: $1"
	if [ -f "$LOG" ]; then
		echo "--- $LOG ---"
		cat "$LOG"
	fi
	for pid in $SERVER_PID $FRONT_PID; do
		kill "$pid" 2> /dev/null
		wait "$pid" 2> /dev/null
	done
	for log in $SERVER_LOG $FRONT_LOG; do
		if [ "$log" != "$LOG" ] && [ -f "$log" ]; then
			echo "--- $log ---"
			cat "$log"
		fi
	done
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
#    MAX_REQUESTS max_requests of the listener
#    SEND_TIMEOUT send_timeout of the listener
#    MAX_SEND_BUFFER max_send_buffer of the listener
#    SERVER_CA    CA which must sign the client certificates
#    CLIENT_ADDR  address of the only RADIUS client
#
MAX_STREAMS=256
MAX_REQUESTS=256
SEND_TIMEOUT=10.0
MAX_SEND_BUFFER=1048576
SERVER_CA="$CA_FILE"
CLIENT_ADDR=127.0.0.1

#
#  Start radiusd with a configuration file in this directory, or in CONF_DIR
#  if it is set, and wait until it is ready.  Sets RADIUSD_PID.  Each radiusd has its own directory for
#  the files which it writes, as the tests may run at the same time.
#
#  RADIUSD may be a wrapper which runs radiusd in a child process.  The
#  wrapper passes SIGTERM on, so radiusd_stop works either way.  `-e` stops a
#  radiusd which the script somehow fails to stop.
#
#    radiusd_start <configuration name> <directory> <log file>
#
radiusd_start() {
	rm -rf "$2"
	mkdir -p "$2"
	rm -f "$3"

	OUTPUT="$2" PORT="$PORT" FRONT_PORT="$FRONT_PORT" \
		MAX_STREAMS="$MAX_STREAMS" MAX_REQUESTS="$MAX_REQUESTS" \
		SEND_TIMEOUT="$SEND_TIMEOUT" MAX_SEND_BUFFER="$MAX_SEND_BUFFER" \
		SERVER_CA="$SERVER_CA" CLIENT_ADDR="$CLIENT_ADDR" \
		$RADIUSD -d "${CONF_DIR:-$TESTDIR}" -D "$DICT_PATH" -n "$1" -fm -xx -e 60 -l stdout \
		> "$3" 2>&1 &
	RADIUSD_PID=$!

	tries=0
	while ! grep -q "Ready to process requests" "$3" 2> /dev/null; do
		if ! kill -0 "$RADIUSD_PID" 2> /dev/null; then
			LOG="$3"
			fail "radiusd -n $1 did not start"
		fi

		tries=$((tries + 1))
		if [ "$tries" -gt 200 ]; then
			LOG="$3"
			fail "radiusd -n $1 was not ready after 20 seconds"
		fi
		sleep 0.1
	done
}

#
#  Stop radiusd, and check that it did not crash or fail an assertion.
#
#    radiusd_stop <pid> <log file>
#
radiusd_stop() {
	kill "$1" 2> /dev/null
	wait "$1" 2> /dev/null

	if grep -qE "CAUGHT SIGNAL|ASSERT FAILED|SOFT ASSERT" "$2"; then
		LOG="$2"
		fail "radiusd crashed or failed an assertion"
	fi
}

#
#  Copy a configuration file, and insert lines after the first line which
#  matches a regular expression.  awk, as the sed in BSD and macOS can't
#  insert lines portably.  The lines go through the environment, as the awk
#  in macOS refuses a newline in a `-v` value.
#
#    conf_insert <input> <output> <regular expression> <lines>
#
conf_insert() {
	CONF_INSERT_TEXT="$4" awk -v re="$3" \
		'{ print } !done && $0 ~ re { print ENVIRON["CONF_INSERT_TEXT"]; done = 1 }' "$1" > "$2"
	[ "$(wc -l < "$2")" -gt "$(wc -l < "$1")" ] || fail "no line of $1 matches $3"
}

#
#  The RADIUS/QUIC server, with radiusd.conf.
#
server_start() {
	SERVER_LOG="$OUTPUT/$NAME.radiusd.log"
	radiusd_start radiusd "$OUTPUT/$NAME" "$SERVER_LOG"
	SERVER_PID=$RADIUSD_PID
}

#
#  Wait until the server log has not grown for a second, or for at most ten
#  seconds.  A client which is closed with requests in progress leaves the
#  workers answering them.  Stopping radiusd while they do sometimes leaves
#  it waiting for them forever, which is not what these tests check.
#
server_idle() {
	tries=0
	size=-1
	while [ "$tries" -lt 10 ]; do
		now=$(wc -c < "$SERVER_LOG")
		[ "$now" -eq "$size" ] && return
		size=$now
		tries=$((tries + 1))
		sleep 1
	done
}

server_stop() {
	pid=$SERVER_PID
	SERVER_PID=
	[ -z "$pid" ] || radiusd_stop "$pid" "$SERVER_LOG"
}

#
#  The RADIUS/UDP server which proxies to the RADIUS/QUIC server, with
#  front.conf.
#
front_start() {
	FRONT_LOG="$OUTPUT/$NAME.front.log"
	radiusd_start front "$OUTPUT/$NAME.front" "$FRONT_LOG"
	FRONT_PID=$RADIUSD_PID
}

front_stop() {
	pid=$FRONT_PID
	FRONT_PID=
	[ -z "$pid" ] || radiusd_stop "$pid" "$FRONT_LOG"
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
