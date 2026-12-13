"""Minimal RADIUS/QUIC server on aioquic which grants only a few streams, to test client multiplexing.

Usage: mock_server.py [max_streams [delay]].  Listens on 127.0.0.1:2085, and answers every request
with an Access-Accept after `delay` seconds, on the stream of the request.  QCERTS sets the certificate
directory.
"""
import asyncio
import os
import struct
import sys

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived

MAXS = int(sys.argv[1]) if len(sys.argv) > 1 else 8
DELAY = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0
CERTS = os.environ.get("QCERTS", os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs"))
stats = {"streams": 0, "requests": 0, "per_stream_max": 0}

class P(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._quic._local_max_streams_bidi.value = MAXS
        self._quic._local_max_streams_bidi.sent = MAXS
        self.buf, self.out, self.fin, self.count = {}, {}, set(), {}

    def quic_event_received(self, ev):
        if not isinstance(ev, StreamDataReceived):
            return
        sid = ev.stream_id
        if sid not in self.buf:
            stats["streams"] += 1
        b = self.buf.get(sid, b"") + ev.data
        while len(b) >= 20:
            ln = struct.unpack("!H", b[2:4])[0]
            if len(b) < ln:
                break
            req, b = b[:ln], b[ln:]
            self.out[sid] = self.out.get(sid, 0) + 1
            self.count[sid] = self.count.get(sid, 0) + 1
            stats["requests"] += 1
            stats["per_stream_max"] = max(stats["per_stream_max"], self.count[sid])
            asyncio.get_event_loop().call_later(DELAY, self.answer, sid, req)
        self.buf[sid] = b
        if ev.end_stream:
            self.fin.add(sid)
            self.maybe_fin(sid)

    def answer(self, sid, req):
        resp = bytes([2, req[1]]) + struct.pack("!H", 20) + req[4:8] + b"\0" * 12
        self._quic.send_stream_data(sid, resp)
        self.out[sid] -= 1
        self.maybe_fin(sid)
        self.transmit()

    def maybe_fin(self, sid):
        if sid in self.fin and self.out.get(sid, 0) == 0:
            self.fin.discard(sid)
            self._quic.send_stream_data(sid, b"", end_stream=True)
            self.transmit()

async def main():
    c = QuicConfiguration(is_client=False, alpn_protocols=["radius/1.1-quic"])
    c.load_cert_chain(os.path.join(CERTS, "server.crt"), os.path.join(CERTS, "server.key"))
    await serve("127.0.0.1", 2085, configuration=c, create_protocol=P)
    while True:
        await asyncio.sleep(1)
        print(stats, flush=True)

asyncio.run(main())
