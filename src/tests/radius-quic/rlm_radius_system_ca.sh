#!/bin/sh
#
#  Check that the `radius` module trusts the system CAs for the certificate
#  of a RADIUS/QUIC home server only with `use_system_ca = yes`.
#
#  OpenSSL finds the system CAs with SSL_CERT_FILE and SSL_CERT_DIR, so the
#  test points them at a CA, which then stands in for a public CA.  The
#  proxy has no `ca_file` of its own.
#
#  - The system CA issued the home server's certificate: the module proxies.
#  - Another CA is the system CA: the module refuses the home server.
#
#  Without `use_system_ca`, a proxy with no `ca_file` is refused when it
#  starts, see rlm_radius_config.
#
#  $Id$
#
NAME=rlm_radius_system_ca
. "$TESTDIR/common.sh"

FRONT_CONF_DIR="$OUTPUT/$NAME.d"
rm -rf "$FRONT_CONF_DIR"
mkdir -p "$FRONT_CONF_DIR"

grep -v '^				ca_file = ' "$TESTDIR/front.conf" > "$FRONT_CONF_DIR/no_ca.conf"
conf_insert "$FRONT_CONF_DIR/no_ca.conf" "$FRONT_CONF_DIR/front.conf" '^				server_name = ' \
	'				use_system_ca = yes'

server_start

SSL_CERT_DIR=/nonexistent
export SSL_CERT_DIR

#
#  The CA which issued the home server's certificate.
#
SSL_CERT_FILE="$CERTDIR/rsa/ca.pem"
export SSL_CERT_FILE
CONF_DIR="$FRONT_CONF_DIR" front_start

rc_run 'User-Name = "bob", User-Password = "hello"' -x "127.0.0.1:$FRONT_PORT" auth testing123
expect 0 "Received Access-Accept" "Access-Request, with the system CA which issued the home server's certificate"
front_stop

#
#  Another CA.
#
SSL_CERT_FILE="$CERTDIR/ecc/ca.pem"
CONF_DIR="$FRONT_CONF_DIR" front_start

rc_run 'User-Name = "bob", User-Password = "hello"' -x -t 3 -r 1 "127.0.0.1:$FRONT_PORT" auth testing123
grep -q "Received Access-Accept" "$LOG" && fail "the module accepted a home server certificate from another CA"
front_stop
server_stop

grep -q "unable to get local issuer certificate" "$FRONT_LOG" || fail "the module did not refuse the home server's certificate"

pass
