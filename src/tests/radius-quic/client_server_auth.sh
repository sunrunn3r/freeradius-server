#!/bin/sh
#
#  Check that the RADIUS/QUIC client refuses servers which it must not
#  trust.  The server is radiusd with radiusd.conf, so these are the checks
#  in src/lib/bio/quic.c, which radclient and the `radius` module share.
#
#  - radclient with the right CA and server name is answered.  The other
#    cases differ from this one in one setting.
#  - a server name which is not in the server certificate.
#  - a CA which did not sign the server certificate.
#  - no server name, so the client checks the server's IP address, and the
#    server certificate has no IP address in it.
#  - the `radius` module with a server name which is not in the server
#    certificate.  It does not send the request.
#
#  When the openssl command can set the dates of a certificate (OpenSSL 3.4
#  or later), it makes more server certificates, signed by the RSA CA:
#
#  - no server name, and a server certificate for 127.0.0.1.  The client
#    accepts it.
#  - a server name, and a server certificate only for 127.0.0.1.
#  - a server certificate which has expired.  The server loads it with
#    `verify_mode = none`, so only the client checks it.
#
#  $Id$
#
NAME=client_server_auth
. "$TESTDIR/common.sh"

REQUEST='User-Name = "bob", User-Password = "hello"'
CLIENT_TLS="-T certificate_file=$CLIENT_CERT -T private_key_file=$CLIENT_KEY -T private_key_password=whatever"

#
#  Send one Access-Request over QUIC, and check that the handshake failed
#  for the right reason.  The server must not have answered it.
#
#    refused <what the case checks> <verify error> <radclient args...>
#
refused() {
	rf_what="$1"
	rf_error="$2"
	shift 2

	rc_run "$REQUEST" -P quic -t 2 -r 1 $CLIENT_TLS "$@" "127.0.0.1:$PORT" auth
	expect 1 "$rf_error" "$rf_what"
	grep -qF "Received Access-Accept" "$LOG" && fail "$rf_what: the client accepted the server"
	echo "$rf_what: ok"
}

server_start

rc_run "$REQUEST" -P quic -x $CLIENT_TLS -T "ca_file=$CA_FILE" -T "server_name=$SERVER_NAME" \
	"127.0.0.1:$PORT" auth
expect 0 "Received Access-Accept" "right CA and server name"

refused "server name not in the certificate" "hostname mismatch" \
	-T "ca_file=$CA_FILE" -T "server_name=other.example.org"

#
#  The ECC CA did not sign the RSA server certificate.
#
refused "CA which did not sign the certificate" "unable to get local issuer certificate" \
	-T "ca_file=$CERTDIR/ecc/ca.pem" -T "server_name=$SERVER_NAME"

refused "no server name, and no IP address in the certificate" "IP address mismatch" \
	-T "ca_file=$CA_FILE"

#
#  The `radius` module, with the wrong server name.  The module fails the
#  request, so radclient gets an Access-Reject or nothing.
#
CONF_DIR="$OUTPUT/$NAME.d"
rm -rf "$CONF_DIR"
mkdir -p "$CONF_DIR"
cp "$TESTDIR/radiusd.conf" "$CONF_DIR/radiusd.conf"
sed -e 's/^\([	 ]*server_name = \).*$/\1other.example.org/' "$TESTDIR/front.conf" > "$CONF_DIR/front.conf"
grep -q 'server_name = other.example.org' "$CONF_DIR/front.conf" || fail "front.conf has no server_name"

front_start

rc_run "$REQUEST" -x -t 2 -r 1 "127.0.0.1:$FRONT_PORT" auth testing123
grep -qF "Received Access-Accept" "$LOG" && fail "the module accepted a server with the wrong name"

front_stop

grep -q "QUIC connection failed .*hostname mismatch" "$FRONT_LOG" || \
	fail "the module did not log the server name mismatch"

server_stop

#
#  Only the first request, with the right CA and server name, reached the
#  server.
#
count=$(grep -c "^proto_radius_quic - Received Access-Request" "$SERVER_LOG")
[ "$count" -eq 1 ] || fail "radiusd received $count Access-Requests, expected 1"

#
#  The rest needs server certificates which raddb/certs does not have.  The
#  openssl command makes them, signed by the RSA CA, if it can set the dates
#  of a certificate.
#
if ! command -v openssl > /dev/null 2>&1 || ! openssl x509 -help 2>&1 | grep -q -- '-not_after'; then
	echo "$NAME.sh: the openssl command cannot set certificate dates, skipping the IP address and expiry cases"
	pass "passed, without the IP address and expiry cases"
fi

#
#  Make a server certificate, and a radiusd.conf which uses it.
#
#    make_server_cert <name> <subjectAltName> <openssl x509 date args...>
#
make_server_cert() {
	mc_name="$1"
	mc_san="$2"
	shift 2

	mc_out="$CONF_DIR/$mc_name"
	printf 'basicConstraints = CA:FALSE\nextendedKeyUsage = serverAuth\nsubjectAltName = %s\n' "$mc_san" \
		> "$mc_out.ext"

	openssl req -new -newkey rsa:2048 -nodes -keyout "$mc_out.key" -subj "/CN=$mc_name" \
		-out "$mc_out.csr" > "$LOG" 2>&1 || fail "openssl did not make the key and request for $mc_name"
	openssl x509 -req -in "$mc_out.csr" -CA "$CA_FILE" -CAkey "$CERTDIR/rsa/ca.key" -passin pass:whatever \
		-set_serial "0x$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')" \
		-extfile "$mc_out.ext" "$@" -out "$mc_out.crt" >> "$LOG" 2>&1 || \
		fail "openssl did not sign the certificate for $mc_name"

	sed -e "s#\${certdir}/rsa/server.pem#$mc_out.crt#" \
	    -e "s#\${certdir}/rsa/server.key#$mc_out.key#" \
	    "$TESTDIR/radiusd.conf" > "$mc_out.conf.tmp"
	conf_insert "$mc_out.conf.tmp" "$CONF_DIR/radiusd.conf" "certificate_file = $mc_out.crt" \
		'					verify_mode = none'
	rm -f "$mc_out.conf.tmp"
}

#
#  No server name, and the certificate is for 127.0.0.1.
#
make_server_cert ip "IP:127.0.0.1" -days 30
server_start

rc_run "$REQUEST" -P quic -x $CLIENT_TLS -T "ca_file=$CA_FILE" "127.0.0.1:$PORT" auth
expect 0 "Received Access-Accept" "no server name, and the certificate is for 127.0.0.1"

refused "server name, and the certificate is only for 127.0.0.1" "hostname mismatch" \
	-T "ca_file=$CA_FILE" -T "server_name=$SERVER_NAME"

server_stop

#
#  An expired certificate, which is otherwise right.
#
make_server_cert expired "DNS:$SERVER_NAME" -not_before 20200101000000Z -not_after 20200201000000Z
server_start

refused "expired certificate" "certificate has expired" \
	-T "ca_file=$CA_FILE" -T "server_name=$SERVER_NAME"

server_stop

pass
