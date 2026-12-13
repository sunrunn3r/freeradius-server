#!/usr/bin/env python3
"""
Independent RADIUS/QUIC test client, using aioquic (not OpenSSL's QUIC stack).

Runs a set of positive and negative tests against a FreeRADIUS proto_radius_quic listener.
"""
import asyncio
import os
import ssl
import struct
import sys

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (ConnectionTerminated, StreamDataReceived, StreamReset,
                                 HandshakeCompleted)

HOST = "127.0.0.1"
PORT = int(os.environ.get("QPORT", "2084"))
CERTS = os.environ.get("QCERTS", os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs"))
ALPN = "radius/1.1-quic"

ACCESS_REQUEST = 1
ACCESS_ACCEPT = 2
ACCESS_REJECT = 3
ACCOUNTING_REQUEST = 4
ACCOUNTING_RESPONSE = 5
STATUS_SERVER = 12

NO_ERROR, INTERNAL_ERROR, PROTOCOL_ERROR, REQUEST_DISCARDED, REQUEST_CANCELLED, EXCESSIVE_LOAD, \
    UNKNOWN_CLIENT, STREAM_REFUSED = range(8)


def attr(t, v):
    if isinstance(v, str):
        v = v.encode()
    return bytes([t, len(v) + 2]) + v


def packet(code, token, attrs=b"", length=None):
    if length is None:
        length = 20 + len(attrs)
    return struct.pack("!BBHI12s", code, 0, length, token, b"\0" * 12) + attrs


def split(data):
    """Split a stream's data into RADIUS packets, using the Length field"""
    out = []
    while len(data) >= 20:
        length = struct.unpack("!H", data[2:4])[0]
        if length < 20 or length > len(data):
            break
        out.append(data[:length])
        data = data[length:]
    return out, data


def parse(data):
    code, res, length, token = struct.unpack("!BBHI", data[:8])
    attrs = {}
    p = 20
    while p < length:
        t, l = data[p], data[p + 1]
        attrs.setdefault(t, []).append(data[p + 2:p + l])
        p += l
    return code, token, length, attrs


class Client(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.buffers = {}
        self.waiters = {}
        self.terminated = asyncio.get_event_loop().create_future()

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            buf = self.buffers.setdefault(event.stream_id, b"") + event.data
            self.buffers[event.stream_id] = buf
            if event.end_stream and event.stream_id in self.waiters:
                w = self.waiters.pop(event.stream_id)
                if not w.done():
                    w.set_result(("data", buf))
        elif isinstance(event, StreamReset):
            if event.stream_id in self.waiters:
                w = self.waiters.pop(event.stream_id)
                if not w.done():
                    w.set_result(("reset", event.error_code))
        elif isinstance(event, ConnectionTerminated):
            for w in self.waiters.values():
                if not w.done():
                    w.set_result(("closed", event.error_code))
            self.waiters = {}
            if not self.terminated.done():
                self.terminated.set_result(event.error_code)

    def send(self, data, end=True, unidirectional=False):
        sid = self._quic.get_next_available_stream_id(is_unidirectional=unidirectional)
        fut = asyncio.get_event_loop().create_future()
        self.waiters[sid] = fut
        self._quic.send_stream_data(sid, data, end_stream=end)
        self.transmit()
        return sid, fut

    def more(self, sid, data, end=False):
        """Send more data on a stream which we opened with send()"""
        self._quic.send_stream_data(sid, data, end_stream=end)
        self.transmit()

    async def responses(self, sid, n, t=5):
        """Wait until n whole packets have arrived on a stream, which may still be open"""
        for _ in range(int(t * 20)):
            pkts, _ = split(self.buffers.get(sid, b""))
            if len(pkts) >= n:
                return pkts
            await asyncio.sleep(0.05)
        return split(self.buffers.get(sid, b""))[0]


def config(cert="client", alpn=ALPN, cafile="ca.pem"):
    c = QuicConfiguration(is_client=True, alpn_protocols=[alpn] if alpn else None)
    c.load_verify_locations(os.path.join(CERTS, cafile))
    if cert:
        c.load_cert_chain(os.path.join(CERTS, cert + ".crt"), os.path.join(CERTS, cert + ".key"))
    c.server_name = "server.example"
    c.idle_timeout = 10
    return c


results = []


def check(name, ok, detail=""):
    results.append((name, ok))
    print(("PASS " if ok else "FAIL ") + name + ((" - " + detail) if detail else ""))


async def wait(fut, t=5):
    try:
        return await asyncio.wait_for(asyncio.shield(fut), t)
    except asyncio.TimeoutError:
        return ("timeout", None)


async def test_positive():
    async with connect(HOST, PORT, configuration=config(), create_protocol=Client) as c:
        # 1. Access-Accept
        _, f = c.send(packet(ACCESS_REQUEST, 0x11111111, attr(1, "bob") + attr(2, "hello")))
        kind, val = await wait(f)
        ok = kind == "data"
        if ok:
            code, token, length, attrs = parse(val)
            ok = code == ACCESS_ACCEPT and token == 0x11111111 and attrs.get(18) == [b"Hello over QUIC"]
            check("Access-Request bob/hello gets Access-Accept with the same Token", ok,
                  "code=%d token=%x attrs=%r" % (code, token, attrs))
        else:
            check("Access-Request bob/hello gets Access-Accept", False, "%s %r" % (kind, val))

        # 2. Access-Reject for a wrong password
        _, f = c.send(packet(ACCESS_REQUEST, 0x22222222, attr(1, "bob") + attr(2, "wrong")))
        kind, val = await wait(f)
        check("Wrong password gets Access-Reject", kind == "data" and parse(val)[0] == ACCESS_REJECT,
              "%s %r" % (kind, val if kind != "data" else parse(val)[0]))

        # 3. Status-Server
        _, f = c.send(packet(STATUS_SERVER, 0x33333333))
        kind, val = await wait(f)
        check("Status-Server gets Access-Accept", kind == "data" and parse(val)[0] == ACCESS_ACCEPT,
              "%s" % kind)

        # 4. Accounting
        _, f = c.send(packet(ACCOUNTING_REQUEST, 0x44444444, attr(1, "bob") + attr(40, struct.pack("!I", 1))))
        kind, val = await wait(f)
        check("Accounting-Request gets Accounting-Response",
              kind == "data" and parse(val)[0] == ACCOUNTING_RESPONSE, "%s" % kind)

        # 5. Concurrent requests, each on its own stream, all with the same Token
        futs = []
        for i in range(3):
            futs.append(c.send(packet(ACCESS_REQUEST, 7, attr(1, "bob") + attr(2, "hello")))[1])
        res = await asyncio.gather(*[wait(f) for f in futs])
        check("Concurrent requests with the same Token are all answered",
              all(k == "data" and parse(v)[0] == ACCESS_ACCEPT for k, v in res), repr([k for k, v in res]))

        # 6. Split writes: header then body in separate frames
        sid = c._quic.get_next_available_stream_id()
        f = asyncio.get_event_loop().create_future()
        c.waiters[sid] = f
        p = packet(ACCESS_REQUEST, 0x66666666, attr(1, "bob") + attr(2, "hello"))
        c._quic.send_stream_data(sid, p[:7], end_stream=False)
        c.transmit()
        await asyncio.sleep(0.2)
        c._quic.send_stream_data(sid, p[7:], end_stream=False)
        c.transmit()
        await asyncio.sleep(0.2)
        c._quic.send_stream_data(sid, b"", end_stream=True)
        c.transmit()
        kind, val = await wait(f)
        check("Request split over several frames, FIN sent separately", kind == "data" and parse(val)[0] == ACCESS_ACCEPT,
              kind)

        # 7. do_not_respond: the stream is reset with REQUEST_DISCARDED
        _, f = c.send(packet(ACCESS_REQUEST, 0x77777777, attr(1, "drop")))
        kind, val = await wait(f, 8)
        check("Discarded request is reset with REQUEST_DISCARDED", kind == "reset" and val == REQUEST_DISCARDED,
              "%s %r" % (kind, val))

        # 8. Unknown code: stream reset, connection stays
        _, f = c.send(packet(99, 0x88888888))
        kind, val = await wait(f)
        check("Unknown code is reset with REQUEST_DISCARDED", kind == "reset" and val == REQUEST_DISCARDED,
              "%s %r" % (kind, val))

        # 9. Too large for max_packet_size (4096): stream reset, connection stays
        big = attr(1, "bob") + b"".join(attr(26, b"\0\0\0\x09" + b"x" * 200) for _ in range(25))
        _, f = c.send(packet(ACCESS_REQUEST, 0x99999999, big))
        kind, val = await wait(f)
        check("Packet larger than max_packet_size is reset with REQUEST_DISCARDED",
              kind == "reset" and val == REQUEST_DISCARDED, "%s %r len=%d" % (kind, val, len(big) + 20))

        # 10. The connection still works
        _, f = c.send(packet(ACCESS_REQUEST, 0xaaaaaaaa, attr(1, "bob") + attr(2, "hello")))
        kind, val = await wait(f)
        check("Connection still works after stream errors", kind == "data" and parse(val)[0] == ACCESS_ACCEPT, kind)

        # 11. max_streams = 4: open 6 incomplete requests, the extra ones are reset with EXCESSIVE_LOAD
        futs = []
        for i in range(6):
            futs.append(c.send(packet(ACCESS_REQUEST, 0xb0 + i, attr(1, "bob"))[:10], end=False)[1])
        res = await asyncio.gather(*[wait(f, 2) for f in futs])
        n_busy = sum(1 for k, v in res if k == "reset" and v == EXCESSIVE_LOAD)
        check("Streams over max_streams are reset with EXCESSIVE_LOAD", n_busy == 2, repr(res))

        # 12. The incomplete requests are reset after request_timeout (2s)
        res = await asyncio.gather(*[wait(f, 5) for f in futs])
        n_timeout = sum(1 for k, v in res if k == "reset" and v == REQUEST_DISCARDED)
        check("Incomplete requests are reset with REQUEST_DISCARDED after request_timeout", n_timeout == 4, repr(res))

        # 13. And the slots are free again
        _, f = c.send(packet(ACCESS_REQUEST, 0xcccccccc, attr(1, "bob") + attr(2, "hello")))
        kind, val = await wait(f)
        check("Connection works after the slow requests time out", kind == "data" and parse(val)[0] == ACCESS_ACCEPT, kind)


def good(token):
    return packet(ACCESS_REQUEST, token, attr(1, "bob") + attr(2, "hello"))


def bad(token):
    return packet(ACCESS_REQUEST, token, attr(1, "bob") + attr(2, "wrong"))


def drop(token):
    return packet(ACCESS_REQUEST, token, attr(1, "drop"))


async def test_multi():
    async with connect(HOST, PORT, configuration=config(), create_protocol=Client) as c:
        # 14. Three requests on one stream, then FIN: three responses matched by Token, then FIN
        _, f = c.send(good(0x1001) + bad(0x1002) + packet(STATUS_SERVER, 0x1003))
        kind, val = await wait(f)
        ok = False
        detail = kind
        if kind == "data":
            pkts, rest = split(val)
            got = {parse(p)[1]: parse(p)[0] for p in pkts}
            ok = (rest == b"" and len(pkts) == 3 and
                  got == {0x1001: ACCESS_ACCEPT, 0x1002: ACCESS_REJECT, 0x1003: ACCESS_ACCEPT})
            detail = repr(got)
        check("Multi-request stream: all responses on the stream, matched by Token, then FIN", ok, detail)

        # 15. A long-lived stream: requests sent over time, responses arrive before the FIN
        sid, f = c.send(good(0x2001), end=False)
        pkts = await c.responses(sid, 1)
        ok1 = len(pkts) == 1 and parse(pkts[0])[1] == 0x2001 and not f.done()
        c.more(sid, bad(0x2002))
        await asyncio.sleep(0.1)
        c.more(sid, good(0x2003))
        pkts = await c.responses(sid, 3)
        ok2 = [parse(p)[1] for p in pkts] == [0x2001, 0x2002, 0x2003] and not f.done()
        c.more(sid, b"", end=True)
        kind, val = await wait(f)
        check("Multi-request stream left open: responses before the FIN, FIN after ours",
              ok1 and ok2 and kind == "data" and len(split(val)[0]) == 3, "%r %r %s" % (ok1, ok2, kind))

        # 16. A request split across frames on a multi-request stream, with the next one in the same frame
        p1, p2 = good(0x3001), good(0x3002)
        sid, f = c.send(p1[:30], end=False)
        await asyncio.sleep(0.1)
        c.more(sid, p1[30:] + p2[:5])
        await asyncio.sleep(0.1)
        c.more(sid, p2[5:], end=True)
        kind, val = await wait(f)
        check("Multi-request stream with packets split across frames",
              kind == "data" and sorted(parse(p)[1] for p in split(val)[0]) == [0x3001, 0x3002], kind)

        # 17. A discarded request on a multi-request stream is silent; the others are answered, then FIN
        _, f = c.send(good(0x4001) + drop(0x4002) + good(0x4003))
        kind, val = await wait(f, 8)
        check("Discarded request on a multi-request stream is silent, the stream ends with FIN",
              kind == "data" and sorted(parse(p)[1] for p in split(val)[0]) == [0x4001, 0x4003],
              "%s %r" % (kind, val))

        # 18. An oversized packet on a multi-request stream is skipped, and the next one is answered
        big = attr(1, "bob") + b"".join(attr(26, b"\0\0\0\x09" + b"x" * 200) for _ in range(25))
        _, f = c.send(packet(ACCESS_REQUEST, 0x5001, big) + good(0x5002))
        kind, val = await wait(f)
        check("Oversized packet on a multi-request stream is skipped, the next is answered",
              kind == "data" and [parse(p)[1] for p in split(val)[0]] == [0x5002], "%s" % kind)

        # 19. A FIN with no data gets a FIN with no data
        _, f = c.send(b"")
        kind, val = await wait(f)
        check("Empty stream gets an empty response", kind == "data" and val == b"", "%s %r" % (kind, val))

        # 20. max_requests = 8: hold 8 requests on one stream, then a single-request stream is refused
        sid, fa = c.send(b"".join(drop(0x6000 + i) for i in range(8)), end=False)
        await asyncio.sleep(0.3)
        _, f = c.send(good(0x6100))
        kind, val = await wait(f)
        check("Requests over max_requests are refused with EXCESSIVE_LOAD", kind == "reset" and val == EXCESSIVE_LOAD,
              "%s %r" % (kind, val))
        c.more(sid, b"", end=True)
        kind, val = await wait(fa, 8)
        check("Multi-request stream of discarded requests ends with FIN", kind == "data" and val == b"",
              "%s %r" % (kind, val))

        # 21. The connection still works
        _, f = c.send(good(0x7001))
        kind, val = await wait(f)
        check("Connection works after max_requests", kind == "data" and parse(val)[0] == ACCESS_ACCEPT, kind)


async def expect_close(name, data_fn, code):
    async with connect(HOST, PORT, configuration=config(), create_protocol=Client) as c:
        data_fn(c)
        try:
            err = await asyncio.wait_for(c.terminated, 5)
        except asyncio.TimeoutError:
            err = "timeout"
        check(name, err == code, "close code %r" % (err,))


async def test_negative():
    await expect_close("Length field < 20 closes connection with PROTOCOL_ERROR",
                       lambda c: c.send(packet(ACCESS_REQUEST, 1, b"", length=19) ), PROTOCOL_ERROR)
    await expect_close("Partial second packet then FIN closes connection with PROTOCOL_ERROR",
                       lambda c: c.send(packet(ACCESS_REQUEST, 1, attr(1, "bob")) + b"junk"), PROTOCOL_ERROR)
    await expect_close("Second packet with Length < 20 closes connection with PROTOCOL_ERROR",
                       lambda c: c.send(good(1) + packet(ACCESS_REQUEST, 2, b"", length=4)), PROTOCOL_ERROR)
    await expect_close("FIN before the end of the packet closes connection with PROTOCOL_ERROR",
                       lambda c: c.send(packet(ACCESS_REQUEST, 1, attr(1, "bob"))[:15]), PROTOCOL_ERROR)
    await expect_close("Malformed attribute closes connection with PROTOCOL_ERROR",
                       lambda c: c.send(packet(ACCESS_REQUEST, 1, b"\x01\x01x")), PROTOCOL_ERROR)
    await expect_close("Unidirectional stream closes connection with PROTOCOL_ERROR",
                       lambda c: c.send(packet(ACCESS_REQUEST, 1, attr(1, "bob")), unidirectional=True),
                       PROTOCOL_ERROR)

    for name, cfg in (("Wrong ALPN is refused", config(alpn="radius/1.1")),
                      ("No client certificate is refused", config(cert=None)),
                      ("Client certificate from another CA is refused", config(cert="rogue"))):
        try:
            async with connect(HOST, PORT, configuration=cfg, create_protocol=Client) as c:
                _, f = c.send(packet(ACCESS_REQUEST, 1, attr(1, "bob") + attr(2, "hello")))
                kind, val = await wait(f, 3)
                check(name, kind != "data", "%s %r" % (kind, val))
        except Exception as e:
            check(name, True, "handshake failed: %s" % type(e).__name__)


async def main():
    which = sys.argv[1:] or ["positive", "multi", "negative"]
    if "positive" in which:
        await test_positive()
    if "multi" in which:
        await test_multi()
    if "negative" in which:
        await test_negative()
    failed = [n for n, ok in results if not ok]
    print("\n%d passed, %d failed" % (len(results) - len(failed), len(failed)))
    sys.exit(1 if failed else 0)


asyncio.run(main())
