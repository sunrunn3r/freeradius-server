# RADIUS/QUIC interoperability tests

These tests drive the `proto_radius_quic` listener with an independent QUIC
implementation (Python [aioquic](https://github.com/aiortc/aioquic)), so they do
not depend on OpenSSL's QUIC stack on the client side.

They are not yet wired into `make test`.

## Running

1. Build FreeRADIUS against OpenSSL 4.0 or later.
2. Create test certificates: `./make-certs.sh` (writes `./certs`).
3. Copy `server.conf` into a test raddb as `sites-enabled/quic`, replacing
   `CERTDIR` with the absolute path of `./certs`.  Remove other sites, and
   remove any global `client` for 127.0.0.1 if you want to run the
   unknown-client test.
4. Start the server: `radiusd -fxx -l stdout -d <raddb>`.
5. `pip install aioquic`, then `python3 quic_test.py` (or `positive` / `multi` / `negative`).

The tests expect `max_streams = 4`, `max_requests = 8` and `request_timeout = 2.0`, as in
`server.conf`, and a `do_not_respond` for `User-Name == "drop"`.

## What is tested

* Access-Accept / Access-Reject / Accounting-Response / Status-Server, with the Token echoed.
* Concurrent requests with the same Token, each on its own stream.
* A request split over several frames, with a separate FIN.
* `do_not_respond` resets the stream with REQUEST_DISCARDED.
* Unknown packet code and over-size packets reset the stream, and the connection keeps working.
* Streams over `max_streams` are reset with EXCESSIVE_LOAD.
* Incomplete requests are reset after `request_timeout`.
* Multi-request streams: several requests on one stream, answered on the
  same stream and matched by Token, then FIN after the client's FIN; a stream
  left open with requests sent over time; packets split across frames; a
  discarded request on a multi-request stream is silent; an over-size packet
  is skipped; an empty stream gets an empty response.
* Requests over `max_requests` are refused with EXCESSIVE_LOAD.
* Length < 20 (first or later packet), a partial packet before the FIN,
  early FIN, malformed attributes and unidirectional streams close the
  connection with PROTOCOL_ERROR.
* Wrong ALPN, no client certificate, and a certificate from another CA are refused.

## Client tests (rlm_radius)

The client side is tested by proxying through FreeRADIUS itself:

1. Run the server from `server.conf` as above.
2. In a second raddb, enable `client.conf` as `mods-enabled/radius_quic`
   and `front.conf` as `sites-enabled/front` (remove the other sites), and
   run a second `radiusd` with it.  It proxies RADIUS/UDP on port 1812 to
   RADIUS/QUIC on port 2084.
3. Send requests to 127.0.0.1:1812 with `radclient` (secret from the
   global `clients.conf`), e.g. `bob` / `hello` is accepted, any other user
   is rejected, and `drop` is rejected after the server resets the stream.

What was checked by hand:

* Access-Accept, Access-Reject and Accounting-Response through the proxy,
  including 300 requests with 100 in parallel.
* A request which the server discards fails at once (no proxy timeout).
* A server with `max_streams = 4`: extra requests fail with EXCESSIVE_LOAD.
* Status-Server checks bring the connection up.
* A wrong `server_name`, and a server certificate without the server's IP
  address when `server_name` is not set, fail the handshake.
* Server down (ICMP unreachable) and server restart: the client reconnects.
* No file descriptor leaks across reconnects, and valgrind is clean.
* `multiplex = no`, `yes` and `auto` (the `quic` subsection of
  `client.conf`): 300 requests with 100 in parallel are all correct in each
  mode.  With `yes`, a discarded request waits for the proxy timeout, as the
  draft requires a silent discard on a multi-request stream.

`mock_server.py` is a small aioquic server which grants only a few streams
(8 by default) and answers every request after a delay.  Point the
`radius_quic` module at port 2085 to see the effect of `multiplex`: with
`no`, requests wait for stream credit, and with `auto` or `yes` they share a
stream.  The effect shows best with one connection, so set
`num_workers = 1` in the front (each worker opens its own connection).  With
100 parallel requests, 8 streams and a 1 second delay, `no` took 14.2s and
`auto` 2.2s.
