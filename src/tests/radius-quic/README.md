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
5. `pip install aioquic`, then `python3 quic_test.py` (or `positive` / `negative`).

The tests expect `max_streams = 4` and `request_timeout = 2.0`, as in
`server.conf`, and a `do_not_respond` for `User-Name == "drop"`.

## What is tested

* Access-Accept / Access-Reject / Accounting-Response / Status-Server, with the Token echoed.
* Concurrent requests with the same Token, each on its own stream.
* A request split over several frames, with a separate FIN.
* `do_not_respond` resets the stream with REQUEST_DISCARDED.
* Unknown packet code and over-size packets reset the stream, and the connection keeps working.
* Streams over `max_streams` are reset with EXCESSIVE_LOAD.
* Incomplete requests are reset after `request_timeout`.
* Length < 20, data after the packet, early FIN, malformed attributes and
  unidirectional streams close the connection with PROTOCOL_ERROR.
* Wrong ALPN, no client certificate, and a certificate from another CA are refused.
