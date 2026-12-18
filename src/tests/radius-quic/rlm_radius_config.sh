#!/bin/sh
#
#  Check that the `radius` module refuses a `quic` section which it cannot
#  use, and says why, and that it warns about settings which it changes.
#  Each case is front.conf with one change, checked with `radiusd -C`.
#
#  $Id$
#
NAME=rlm_radius_config
. "$TESTDIR/common.sh"

CONFDIR="$OUTPUT/$NAME.d"
rm -rf "$CONFDIR"
mkdir -p "$CONFDIR"

#
#  Check $CONFDIR/<case>.conf, and look for a message.
#
#    check <case> <exit status> <message>
#
check() {
	OUTPUT="$CONFDIR" PORT="$PORT" FRONT_PORT="$FRONT_PORT" \
		$RADIUSD -d "$CONFDIR" -D "$DICT_PATH" -n "$1" -C -l stdout > "$LOG" 2>&1
	RC=$?

	if [ "$RC" -ne "$2" ]; then
		fail "$1: radiusd -C exited with $RC, expected $2"
	fi

	if ! grep -qF -- "$3" "$LOG"; then
		fail "$1: radiusd -C did not print \"$3\""
	fi
	echo "$1: ok"
}

sed -e 's/^		mode = proxy$/		mode = replicate/' "$TESTDIR/front.conf" > "$CONFDIR/mode_replicate.conf"
check mode_replicate 1 "The 'quic' section can only be used with 'mode = proxy' or 'mode = client'"

awk '/^			tls {$/ { skip = 1 } !skip { print } skip && /^			}$/ { skip = 0 }' \
	"$TESTDIR/front.conf" > "$CONFDIR/no_tls.conf"
check no_tls 1 "RADIUS/QUIC requires a 'tls' section in the 'udp' section"

conf_insert "$TESTDIR/front.conf" "$CONFDIR/idle_timeout_low.conf" '^				server_name = ' '				idle_timeout = 5'
check idle_timeout_low 0 'Ignoring "quic.idle_timeout = 5", forcing to "quic.idle_timeout = 10"'

conf_insert "$TESTDIR/front.conf" "$CONFDIR/multiplex_bad.conf" '^				server_name = ' '				multiplex = sometimes'
check multiplex_bad 1 "Invalid value 'quic.multiplex = sometimes'.  It must be 'no', 'yes' or 'auto'"

#
#  No CA to verify the home server with, and the system CAs are not trusted
#  unless the configuration says so.
#
grep -v '^				ca_file = ' "$TESTDIR/front.conf" > "$CONFDIR/no_ca.conf"
check no_ca 1 "RADIUS/QUIC requires 'tls.ca_file' or 'tls.ca_path' to verify the server certificate, or 'quic.use_system_ca = yes'"

conf_insert "$CONFDIR/no_ca.conf" "$CONFDIR/no_ca_system.conf" '^				server_name = ' '				use_system_ca = yes'
check no_ca_system 0 ""
grep -q "requires 'tls.ca_file'" "$LOG" && fail "no_ca_system: radiusd -C still required a 'ca_file'"

conf_insert "$TESTDIR/front.conf" "$CONFDIR/secret.conf" '^			port = ' '			secret = testing123'
check secret 0 "RADIUS/QUIC does not use a shared secret.  The 'secret' is ignored"

pass
