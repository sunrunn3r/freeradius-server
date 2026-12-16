#!/bin/sh
#
#  Check that radclient refuses bad '-P quic' and '-T' options, with a
#  message which says what is wrong, before it sends anything.
#
#  No server is needed: every case fails before radclient connects, or when
#  it loads its certificates.
#
#  $Id$
#
NAME=radclient_options
. "$TESTDIR/common.sh"

REQUEST='User-Name = "bob"'
DEST="127.0.0.1:$PORT"

rc_run "$REQUEST" -P quic "$DEST" auth
expect 1 "'-P quic' requires '-T ca_file=<file>' or '-T ca_path=<dir>'" "no CA"

rc_run "$REQUEST" -P quic -T ca_file "$DEST" auth
expect 1 "Invalid '-T ca_file'.  It must be '-T <item>=<value>'" "no value"

rc_run "$REQUEST" -P quic -T =foo "$DEST" auth
expect 1 "Invalid '-T =foo'" "no item"

rc_run "$REQUEST" -P quic -T ca_file= "$DEST" auth
expect 1 "Invalid '-T ca_file='" "empty value"

rc_run "$REQUEST" -P quic -T foo=bar "$DEST" auth
expect 1 "Unknown item in '-T foo=bar'" "unknown item"

rc_run "$REQUEST" -P quic -T "ca_file=$CA_FILE" -T private_key_file=x "$DEST" auth
expect 1 "require '-T certificate_file'" "key without certificate"

rc_run "$REQUEST" -P quic -T "ca_file=$CA_FILE" -T private_key_password=x "$DEST" auth
expect 1 "require '-T certificate_file'" "password without certificate"

rc_run "$REQUEST" -P quic -T "ca_file=$CA_FILE" -T multiplex=sometimes "$DEST" auth
expect 1 "Invalid '-T multiplex=sometimes'.  It must be 'no', 'yes' or 'auto'" "bad multiplex"

rc_run "$REQUEST" -P udp -T "ca_file=$CA_FILE" "$DEST" auth testing123
expect 1 "'-T' can only be used with '-P quic'" "-T without -P quic"

rc_run "$REQUEST" -P quic -T ca_file=/nonexistent/ca.pem "$DEST" auth
expect 1 "Failed reading CA certificates from \"/nonexistent/ca.pem\"" "missing CA file"

rc_run "$REQUEST" -P quic -T "ca_file=$CA_FILE" -T certificate_file=/nonexistent/client.crt "$DEST" auth
expect 1 "Failed reading client certificate from \"/nonexistent/client.crt\"" "missing certificate"

rc_run "$REQUEST" -P quic -T "ca_file=$CA_FILE" -T "certificate_file=$CLIENT_CERT" \
	-T "private_key_file=$CLIENT_KEY" -T private_key_password=wrong "$DEST" auth
expect 1 "Failed reading client private key from" "wrong key password"

#
#  The CA certificate is not the key for the client certificate.
#
rc_run "$REQUEST" -P quic -T "ca_file=$CA_FILE" -T "certificate_file=$CLIENT_CERT" \
	-T "private_key_file=$CERTDIR/rsa/server.key" -T private_key_password=whatever "$DEST" auth
expect 1 "key values mismatch" "key for another certificate"

pass
