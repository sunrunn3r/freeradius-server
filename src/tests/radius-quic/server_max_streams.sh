#!/bin/sh
#
#  Check that proto_radius_quic resets streams over max_streams with
#  EXCESSIVE_LOAD (5).  quic_client_test opens five streams, each with part of
#  a request, and the server allows four.
#
#  $Id$
#
NAME=server_max_streams
. "$TESTDIR/common.sh"

MAX_STREAMS=4
server_start

scenario max_streams "reset 5"
scenario good "response 2"

server_stop
pass
