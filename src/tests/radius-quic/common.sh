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
#
#  $Id$
#

RECEIPT="$OUTPUT/$NAME.receipt"
LOG="$OUTPUT/$NAME.out"

mkdir -p "$OUTPUT"
rm -f "$RECEIPT" "$LOG"

fail() {
	echo "$NAME.sh: $1"
	if [ -f "$LOG" ]; then
		echo "--- $LOG ---"
		cat "$LOG"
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
