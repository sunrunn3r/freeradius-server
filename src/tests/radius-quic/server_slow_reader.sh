#!/bin/sh
#
#  Check that proto_radius_quic closes the connection of a client which does
#  not read its responses, with EXCESSIVE_LOAD (5):
#
#  - when the client has acknowledged none of the responses on a stream for
#    send_timeout.
#  - when the responses which the client has not acknowledged come to more
#    than max_send_buffer.
#
#  And that it does not close the connection of a client which reads slowly
#  enough to fill its small flow control windows, or of one whose requests
#  take longer than send_timeout to answer.
#
#  quic_client_test '-W 512' gives the server flow control windows of 512
#  octets, so that a few responses fill them.  That needs OpenSSL 4.1.
#
#  $Id$
#
NAME=server_slow_reader
. "$TESTDIR/common.sh"

#
#  The client reads, so the windows open again as fast as it reads.
#
SEND_TIMEOUT=1.0
server_start

scenario multi "responses 3" -W 512
if grep -q "^OUTCOME unsupported" "$LOG"; then
	server_stop
	pass "skipped, this OpenSSL can't set the QUIC flow control windows"
fi

#
#  The request takes three seconds to answer, which is longer than
#  send_timeout, but nothing is waiting to be sent while it does.
#
scenario good "response 2" -u slower

server_stop

#
#  The client does not read.  A server of its own, so that the log shows the
#  close of this connection only.  The client must see the close, although it
#  has not acknowledged the responses which the server sent.
#
server_start
scenario no_read "close 5" -W 512 -t 5
server_idle
server_stop

grep -q "client is not reading responses (send_timeout = " "$SERVER_LOG" || \
	fail "radiusd did not close the connection after send_timeout"

#
#  The send timeout is long, and the responses waiting are over the limit.
#
SEND_TIMEOUT=60.0
MAX_SEND_BUFFER=2048
server_start
scenario no_read "close 5" -W 512 -t 5
server_idle
server_stop

grep -q "client is not reading responses (max_send_buffer = 2048)" "$SERVER_LOG" || \
	fail "radiusd did not close the connection after max_send_buffer"

pass
