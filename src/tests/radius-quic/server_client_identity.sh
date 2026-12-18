#!/bin/sh
#
#  Check that proto_radius_quic accepts a client certificate only when it
#  belongs to the client which the source address matched:
#
#  - a certificate with one of the client's `certificate_identity` values is
#    accepted, by its email address or by its SHA-256 fingerprint.
#  - a certificate from the right CA, with none of them, is refused with
#    UNKNOWN_CLIENT (6), even with `accept_any_certificate = yes`.
#  - a client with no `certificate_identity` is refused, unless the listener
#    has `accept_any_certificate = yes`.
#  - an invalid `certificate_identity` is a configuration error.
#
#  $Id$
#
NAME=server_client_identity
. "$TESTDIR/common.sh"

TLS="-T ca_file=$CA_FILE -T certificate_file=$CLIENT_CERT -T private_key_file=$CLIENT_KEY -T private_key_password=whatever -T server_name=$SERVER_NAME"

CONF_DIR="$OUTPUT/$NAME.d"
rm -rf "$CONF_DIR"
mkdir -p "$CONF_DIR"

#
#  Write radiusd.conf with the client's certificate_identity replaced by the
#  given lines, which may be empty, and with the given listener setting.
#
#    identity_conf <client lines> <listener lines>
#
identity_conf() {
	grep -v 'certificate_identity = ' "$TESTDIR/radiusd.conf" > "$CONF_DIR/radiusd.conf.tmp"
	[ -n "$1" ] || cp "$CONF_DIR/radiusd.conf.tmp" "$CONF_DIR/radiusd.conf.tmp2"
	[ -z "$1" ] || conf_insert "$CONF_DIR/radiusd.conf.tmp" "$CONF_DIR/radiusd.conf.tmp2" \
		'secret = not-used-with-quic' "$1"
	if [ -n "$2" ]; then
		conf_insert "$CONF_DIR/radiusd.conf.tmp2" "$CONF_DIR/radiusd.conf" 'max_packet_size = ' "$2"
	else
		cp "$CONF_DIR/radiusd.conf.tmp2" "$CONF_DIR/radiusd.conf"
	fi
	rm -f "$CONF_DIR/radiusd.conf.tmp" "$CONF_DIR/radiusd.conf.tmp2"
}

#
#  Start the server, send one request, and check whether it was answered.
#
#    accepted <what the case checks>
#    refused  <what the case checks> <reason in the server log>
#
accepted() {
	server_start
	rc_run 'User-Name = "bob", User-Password = "hello"' -P quic -x -t 3 -r 1 $TLS "127.0.0.1:$PORT" auth
	server_stop
	expect 0 "Received Access-Accept" "$1"
	echo "accepted: $1"
}

refused() {
	server_start
	rc_run 'User-Name = "bob", User-Password = "hello"' -P quic -x -t 3 -r 1 $TLS "127.0.0.1:$PORT" auth
	server_stop
	[ "$RC" -ne 0 ] || fail "$1: radclient was answered"
	grep -qF "Received Access-Accept" "$LOG" && fail "$1: radclient was answered"
	grep -qF -- "$2" "$SERVER_LOG" || fail "$1: radiusd did not log \"$2\""
	grep -q "Sending Access-Accept" "$SERVER_LOG" && fail "$1: radiusd answered"
	echo "refused: $1"
}

FINGERPRINT=$(openssl x509 -in "$CLIENT_CERT" -noout -fingerprint -sha256 | sed 's/^.*=//')
[ -n "$FINGERPRINT" ] || fail "could not get the fingerprint of $CLIENT_CERT"

#
#  The radiusd.conf in this directory names the email address in the test
#  client certificate.
#
CONF_DIR="$TESTDIR"
accepted "certificate_identity with the email address of the certificate"
CONF_DIR="$OUTPUT/$NAME.d"

identity_conf "		certificate_identity = \"dns:nas.example.org\"
		certificate_identity = \"sha256:$FINGERPRINT\"" ""
accepted "the second certificate_identity, the SHA-256 fingerprint of the certificate"

identity_conf "		certificate_identity = \"sha256:$(echo "$FINGERPRINT" | tr 'A-F' 'a-f' | tr -d ':')\"" ""
accepted "the fingerprint in lower case, without separators"

identity_conf "		certificate_identity = \"email:other@example.org\"
		certificate_identity = \"cn:Other user\"" ""
refused "a certificate with none of the identities" "has no 'certificate_identity' of client test"

identity_conf "		certificate_identity = \"cn:Other user\"" "			accept_any_certificate = yes"
refused "accept_any_certificate does not apply to a client with identities" \
	"has no 'certificate_identity' of client test"

identity_conf "" ""
refused "a client with no certificate_identity" \
	"client test has no 'certificate_identity', and 'accept_any_certificate = no'"

identity_conf "" "			accept_any_certificate = yes"
accepted "a client with no certificate_identity, and accept_any_certificate = yes"

#
#  The test client certificate has a CN, which cn: compares exactly.
#
identity_conf "		certificate_identity = \"cn:Example user\"" ""
accepted "the CN of the certificate"

#
#  A typo is a configuration error, and radiusd does not start.
#
identity_conf "		certificate_identity = \"user@example.org\"" ""
OUTPUT="$OUTPUT/$NAME.check" PORT="$PORT" MAX_STREAMS=256 MAX_REQUESTS=256 SEND_TIMEOUT=10.0 MAX_SEND_BUFFER=1048576 \
	SERVER_CA="$SERVER_CA" \
	CLIENT_ADDR="$CLIENT_ADDR" $RADIUSD -C -d "$CONF_DIR" -D "$DICT_PATH" -n radiusd -l stdout > "$LOG" 2>&1 && \
	fail "radiusd accepted a certificate_identity with no type"
grep -qF "must start with dns:, ip:, email:, cn: or sha256:" "$LOG" || fail "radiusd did not say why the certificate_identity is invalid"

pass
