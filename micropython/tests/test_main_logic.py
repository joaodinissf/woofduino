"""
Host-runnable tests for micropython/main.py (round-3 review fixes).

The test double models the ACTUAL Pico 2 W / MicroPython v1.29.0 API:
- the raw socket is nonblocking (setblocking) and raises OSError(EAGAIN)
  when no data is available;
- the TLS stream exposes read/write/close/setblocking but NO settimeout
  (R6 regression guard: hasattr check below);
- the TLS handshake is deferred (do_handshake_on_connect=False) and is
  driven by the first reads/writes, which may report EAGAIN while the
  handshake progresses;
- select.poll models bounded blocking waits that consume clock time.

Run: python micropython/tests/test_main_logic.py
"""

import builtins
import io
import json as real_json
import os
import sys
import time as real_time
import types


class FakeTime(types.ModuleType):
    def __init__(self, real):
        super().__init__("time")
        self._real = real
        self.now = 0  # milliseconds
        # H2 round 4: when nonzero, every ticks_ms() call advances the
        # mocked clock by this many ms AFTER returning the current value,
        # modeling real time passing between successive clock reads.
        self.advance_per_read = 0

    def __getattr__(self, name):
        return getattr(self._real, name)

    def ticks_ms(self):
        v = self.now
        if self.advance_per_read:
            self.now += self.advance_per_read
        return v

    def ticks_add(self, a, b):
        return a + b

    def ticks_diff(self, a, b):
        return a - b

    def sleep(self, s):
        self.now += int(round(s * 1000))

    def sleep_ms(self, ms):
        self.now += ms


fake_time = FakeTime(real_time)


def _module(name, **attrs):
    m = types.ModuleType(name)
    for k, v in attrs.items():
        setattr(m, k, v)
    sys.modules[name] = m
    return m


EAGAIN = 11
EINPROGRESS = 119
errno_stub = _module("errno", EAGAIN=EAGAIN, EINPROGRESS=EINPROGRESS)
_module("uerrno", EAGAIN=EAGAIN, EINPROGRESS=EINPROGRESS)

EAGAIN_SENTINEL = object()  # script marker: raise OSError(EAGAIN)

config = _module("config")
config.WIFI_SSID = "TestNet"
config.WIFI_PASSWORD = "password123"
config.TELEGRAM_BOT_TOKEN = "123:ABC"
config.TELEGRAM_CHAT_ID = "1"
config.TELEGRAM_MESSAGE = "PicoWoof!"
config.DELAY_SHORT = 0.25
config.DELAY_LONG = 1.0
config.ERROR_BLINK_DELAY = 0.125
config.WIFI_RETRY_DELAY = 2.0
config.MAX_WIFI_RETRIES = 5
config.WIFI_CONNECT_TIMEOUT_MS = 30000
config.HTTPS_TIMEOUT_S = 30


class FakePin:
    OUT = 1

    def __init__(self, *a, **k):
        self._on = False

    def on(self):
        self._on = True

    def off(self):
        self._on = False


class FakeRTC:
    year = 2021
    datetime_calls = []

    def datetime(self, value=None):
        # Models machine.RTC().datetime([datetime]): no argument gets,
        # a tuple sets.
        if value is None:
            return (FakeRTC.year, 1, 1, 0, 0, 0, 0, 0)
        FakeRTC.datetime_calls.append(tuple(value))
        FakeRTC.year = value[0]


_module("machine", Pin=FakePin, RTC=FakeRTC)


class FakeWLAN:
    script = {}
    instances = []

    def __init__(self, iface):
        if FakeWLAN.script.get("init_error"):
            raise FakeWLAN.script["init_error"]
        self.connect_times = []
        self.disconnect_called = False
        FakeWLAN.instances.append(self)

    def active(self, flag):
        if FakeWLAN.script.get("active_error"):
            raise FakeWLAN.script["active_error"]

    def connect(self, ssid, password):
        self.connect_times.append(fake_time.now)

    def isconnected(self):
        behave = FakeWLAN.script.get("isconnected", False)
        return behave(self) if callable(behave) else bool(behave)

    def ifconfig(self):
        return ("10.0.0.2", "255.255.255.0", "10.0.0.1", "8.8.8.8")

    def disconnect(self):
        self.disconnect_called = True


_module("network", WLAN=FakeWLAN, STA_IF=0)


def _is_numeric_ipv4(host):
    parts = host.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or not 0 <= int(p) <= 255:
            return False
    return True


class FakeSocket:
    """Raw socket. Nonblocking mode raises OSError(EAGAIN) when no data is
    available; script items: bytes=data, None=EOF, EAGAIN_SENTINEL=raise,
    callable=called with the socket (may advance the clock).

    UDP datagrams use the separate "udp_reads" script: items are
    (bytes, source_addr) tuples, EAGAIN_SENTINEL, or callables returning
    such a tuple. sendto() records into sent_datagrams."""

    script = {}
    instances = []

    def __init__(self, *a, **k):
        self.reads = list(FakeSocket.script.get("reads", []))
        self.pending = b""
        self.written = bytearray()
        self.sent_datagrams = []
        self.connected_to = None
        self.nonblocking = False
        self.closed = False
        self.settimeout_calls = 0
        FakeSocket.instances.append(self)

    def setblocking(self, flag):
        self.nonblocking = not flag

    def settimeout(self, t):
        # Real raw sockets have settimeout; the code under test must not
        # need it (deadlines are enforced by the I/O helpers instead).
        self.settimeout_calls += 1

    def connect(self, addr):
        host, port = addr
        if not _is_numeric_ipv4(host):
            raise ValueError("non-numeric address")  # lwIP numeric parser (R2)
        if FakeSocket.script.get("connect_error"):
            raise FakeSocket.script["connect_error"]
        self.connected_to = addr
        if self.nonblocking:
            raise OSError(EINPROGRESS, "EINPROGRESS")

    def write(self, data):
        budget = FakeSocket.script.get("write_eagain", 0)
        if self.nonblocking and budget > 0:
            FakeSocket.script["write_eagain"] = budget - 1
            raise OSError(EAGAIN, "EAGAIN")
        chunk = FakeSocket.script.get("write_chunk", len(data))
        n = min(len(data), chunk)
        self.written += data[:n]
        return n

    def read(self, n):
        if self.pending:
            out, self.pending = self.pending[:n], self.pending[n:]
            return out
        if not self.reads:
            if self.nonblocking:
                raise OSError(EAGAIN, "EAGAIN")  # peer open, no data yet
            return b""
        item = self.reads.pop(0)
        if callable(item):
            item = item(self)
        if item is None or item == b"":
            return b""  # explicit EOF marker
        if item is EAGAIN_SENTINEL:
            raise OSError(EAGAIN, "EAGAIN")
        out, self.pending = item[:n], item[n:]
        return out

    def close(self):
        self.closed = True

    def sendto(self, data, addr):
        if FakeSocket.script.get("udp_send_error"):
            raise FakeSocket.script["udp_send_error"]
        self.sent_datagrams.append((bytes(data), addr))
        return len(data)

    def recvfrom(self, n):
        # Datagrams are consumed from the SHARED script queue: several
        # SNTP attempts (each with its own socket) draw from one network.
        reads = FakeSocket.script.get("udp_reads")
        if not reads:
            if self.nonblocking:
                raise OSError(EAGAIN, "EAGAIN")  # no datagram yet
            return b"", None
        item = reads.pop(0)
        if callable(item):
            item = item(self)
        if item is EAGAIN_SENTINEL:
            raise OSError(EAGAIN, "EAGAIN")
        data, source = item
        return data[:n], source  # real recvfrom truncates oversized datagrams


getaddrinfo_calls = []


def fake_getaddrinfo(host, port):
    getaddrinfo_calls.append((host, port))
    delay = FakeSocket.script.get("dns_delay_ms", 0)
    if delay:
        fake_time.now += delay  # lwIP getaddrinfo blocks (H2 round 3)
    return [(2, 1, 6, "", ("93.184.216.34", port))]


class FakePoll:
    # H2 round 4: every timeout handed to poll() is recorded here so tests
    # can assert no nonpositive value ever reaches poll().
    poll_timeouts = []

    def __init__(self):
        self.reg = []

    def register(self, obj, events):
        self.reg.append((obj, events))

    def poll(self, timeout=None):
        FakePoll.poll_timeouts.append(timeout)
        delay = FakeSocket.script.get("connect_delay_ms", 0)
        if delay:
            fake_time.now += delay
            FakeSocket.script["connect_delay_ms"] = 0
            return [(obj, 4) for obj, _ in self.reg]  # POLLOUT
        if FakeSocket.script.get("connect_never_ready"):
            if timeout:
                fake_time.now += timeout  # blocked wait consumed the budget
            return []
        return [(obj, 4) for obj, _ in self.reg]


select_stub = _module("select", POLLIN=1, POLLOUT=4, POLLERR=8, POLLHUP=16, poll=FakePoll)
_module("uselect", POLLIN=1, POLLOUT=4, POLLERR=8, POLLHUP=16, poll=FakePoll)

socket_stub = _module("socket", socket=FakeSocket, getaddrinfo=fake_getaddrinfo,
                      AF_INET=2, SOCK_STREAM=1, SOCK_DGRAM=2)
_module("usocket", socket=FakeSocket, getaddrinfo=fake_getaddrinfo,
        AF_INET=2, SOCK_STREAM=1, SOCK_DGRAM=2)


class FakeUrandom(types.ModuleType):
    """Deterministic urandom stub: getrandbits(8) returns scripted bytes
    in order, then 0xAB forever, so the SNTP nonce is known to tests."""

    def __init__(self):
        super().__init__("urandom")
        self.script = []

    def getrandbits(self, n):
        assert n == 8, n
        if self.script:
            return self.script.pop(0)
        return 0xAB


urandom_stub = FakeUrandom()
sys.modules["urandom"] = urandom_stub
DEFAULT_NONCE = bytes([0xAB] * 8)


tls_wrap_calls = []


class FakeTLSSocket:
    """Models the v1.29.0 mbedTLS stream: read/write/close/setblocking only.
    Deliberately NO settimeout method."""

    def __init__(self, raw):
        self.raw = raw

    def setblocking(self, flag):
        self.raw.setblocking(flag)

    def _handshake_gate(self):
        hs = FakeSocket.script.get("handshake_eagain", 0)
        if hs > 0:
            FakeSocket.script["handshake_eagain"] = hs - 1
            raise OSError(EAGAIN, "EAGAIN")  # handshake still in progress

    def read(self, n):
        self._handshake_gate()
        return self.raw.read(n)

    def write(self, data):
        self._handshake_gate()
        return self.raw.write(data)

    def close(self):
        self.raw.close()


class FakeSSLContext:
    def __init__(self, protocol):
        self.verify_mode = None
        self.ca = None

    def load_verify_locations(self, cadata=None, *args):
        self.ca = cadata if cadata is not None else (args[0] if args else None)

    def wrap_socket(self, sock, server_side=False, do_handshake_on_connect=True,
                    server_hostname=None, client_id=None):
        tls_wrap_calls.append({
            "server_hostname": server_hostname,
            "verify_mode": self.verify_mode,
            "ca": self.ca,
            "do_handshake_on_connect": do_handshake_on_connect,
        })
        return FakeTLSSocket(sock)


ssl_stub = _module("ssl", SSLContext=FakeSSLContext, PROTOCOL_TLS_CLIENT=2,
                   PROTOCOL_TLS_SERVER=1, CERT_NONE=0, CERT_OPTIONAL=1, CERT_REQUIRED=2,
                   wrap_socket=lambda sock, **kw: FakeTLSSocket(sock))
_module("ussl", SSLContext=FakeSSLContext, PROTOCOL_TLS_CLIENT=2,
        PROTOCOL_TLS_SERVER=1, CERT_NONE=0, CERT_OPTIONAL=1, CERT_REQUIRED=2,
        wrap_socket=lambda sock, **kw: FakeTLSSocket(sock))

# R6 regression guard: the TLS stream double must not grow settimeout back.
assert not hasattr(FakeTLSSocket, "settimeout"), "TLS fake must not implement settimeout"

json_stub = _module("json")
json_stub.dumps = lambda obj: real_json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
json_stub.loads = real_json.loads
_module("ujson", dumps=json_stub.dumps, loads=json_stub.loads)

sys.modules["time"] = fake_time

_real_open = builtins.open


def fake_open(path, mode="r", *a, **k):
    if path == "ca.der":
        return io.BytesIO(b"DUMMY-CA-DER")
    return _real_open(path, mode, *a, **k)


builtins.open = fake_open

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import main  # noqa: E402

_orig_send = main.send_telegram_message
_orig_success = main.success_blink
_orig_error = main.error_blink
_orig_wifi_timeout = main.WIFI_CONNECT_TIMEOUT_MS

FAILURES = []


def check(name, cond, extra=""):
    if cond:
        print(f"ok   {name}")
    else:
        print(f"FAIL {name} {extra}")
        FAILURES.append(name)


def reset(reads=None, **script):
    FakeSocket.script = {"reads": list(reads or [])}
    FakeSocket.script.update(script)
    FakeSocket.instances.clear()
    FakeWLAN.script = {}
    FakeWLAN.instances.clear()
    urandom_stub.script.clear()
    FakeRTC.year = 2021
    FakeRTC.datetime_calls.clear()
    fake_time.now = 0
    fake_time.advance_per_read = 0
    FakePoll.poll_timeouts.clear()
    getaddrinfo_calls.clear()
    tls_wrap_calls.clear()
    main.WIFI_CONNECT_TIMEOUT_MS = _orig_wifi_timeout


OK_BODY = b'{"ok":true}'
OK_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n" + OK_BODY
EOF = None  # script marker: clean EOF


# ---------------------------------------------------------------------------
# R6: nonblocking TLS I/O on the real board API + exactly one POST
# ---------------------------------------------------------------------------

def test_success_flow_r6_r2_r4():
    reset(reads=[OK_RESPONSE])
    msg = "C++ & tea 100%\n🐾"
    result = main.send_telegram_message("123:ABC", "1", msg)
    check("R6/R2/R4 send succeeds on board-API fake", result is True)

    sock = FakeSocket.instances[-1]
    written = bytes(sock.written)
    check("R6 exactly one POST written", written.count(b"POST /bot") == 1,
          str(written.count(b"POST /bot")))
    check("R6 exactly one connection opened", len(FakeSocket.instances) == 1)
    check("R6 raw socket set nonblocking", sock.nonblocking is True)
    check("R6 raw socket settimeout never needed", sock.settimeout_calls == 0)
    check("R6 deferred handshake requested",
          tls_wrap_calls and tls_wrap_calls[0]["do_handshake_on_connect"] is False)
    check("R6 TLS stream has no settimeout (fake guard)",
          not hasattr(FakeTLSSocket, "settimeout"))

    check("R2 getaddrinfo called with hostname",
          getaddrinfo_calls == [("api.telegram.org", 443)], str(getaddrinfo_calls))
    check("R2 connect used numeric address",
          sock.connected_to == ("93.184.216.34", 443), str(sock.connected_to))
    check("R2 TLS server_hostname kept as hostname",
          tls_wrap_calls and tls_wrap_calls[0]["server_hostname"] == "api.telegram.org")
    check("R2 certificate verification required",
          tls_wrap_calls and tls_wrap_calls[0]["verify_mode"] == 2)
    check("R2 CA file loaded", tls_wrap_calls and tls_wrap_calls[0]["ca"] == b"DUMMY-CA-DER")

    head, _, body = written.partition(b"\r\n\r\n")
    cl = None
    for line in head.decode().split("\r\n"):
        if line.lower().startswith("content-length:"):
            cl = int(line.split(":", 1)[1].strip())
    check("R4 Content-Length == UTF-8 bytes sent", cl == len(body),
          f"declared={cl} actual={len(body)}")
    check("R4 Host header kept as hostname", b"Host: api.telegram.org" in head)
    payload = real_json.loads(body.decode("utf-8"))
    check("R4 UTF-8 round-trip preserves message", payload.get("text") == msg, repr(payload))
    check("R4 non-ASCII sent as raw UTF-8", "🐾".encode("utf-8") in body)


def test_r6_deferred_handshake():
    # The first I/O attempts report EAGAIN while the handshake progresses.
    reset(reads=[OK_RESPONSE], handshake_eagain=3)
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("R6 deferred handshake succeeds within deadline", result is True)
    check("R6 handshake retries stayed within budget", fake_time.now < 30000,
          str(fake_time.now))
    sock = FakeSocket.instances[-1]
    check("R6 still exactly one POST after handshake retries",
          bytes(sock.written).count(b"POST /bot") == 1)


def test_r6_partial_writes():
    reset(reads=[OK_RESPONSE], write_chunk=7, write_eagain=2)
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("R6 partial/EAGAIN writes still deliver complete request", result is True)
    sock = FakeSocket.instances[-1]
    written = bytes(sock.written)
    head, _, body = written.partition(b"\r\n\r\n")
    cl = None
    for line in head.decode().split("\r\n"):
        if line.lower().startswith("content-length:"):
            cl = int(line.split(":", 1)[1].strip())
    check("R6 partial writes: Content-Length still matches body", cl == len(body))


# ---------------------------------------------------------------------------
# R5: HTTP framing (round 2 retained + round 3 cases)
# ---------------------------------------------------------------------------

def test_r5_premature_eof():
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: 120\r\n\r\n" + OK_BODY, EOF])
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("R5 premature EOF is not success", result is False)
    check("R5 socket closed after failure", FakeSocket.instances[-1].closed is True)


def test_r5_chunked():
    resp = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"b\r\n" + OK_BODY + b"\r\n0\r\n\r\n")
    reset(reads=[resp])
    check("R5 chunked 200 ok:true succeeds",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


def test_r5_chunked_fragmented():
    resp = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"b\r\n" + OK_BODY + b"\r\n0\r\n\r\n")
    reset(reads=[bytes([b]) for b in resp])
    check("R5 fragmented chunked response succeeds",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


def test_r5_conflicting_content_length():
    # R5 round 3: two Content-Length fields, 120 then 11 — must be rejected.
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: 120\r\nContent-Length: 11\r\n\r\n" + OK_BODY])
    check("R5-r3 conflicting Content-Length rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)


def test_r5_identical_duplicate_content_length():
    # RFC 9112 permits identical duplicates; they must still work.
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Length: 11\r\n\r\n" + OK_BODY])
    check("R5-r3 identical duplicate Content-Length accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


def test_r5_te_and_cl_both_present():
    reset(reads=[b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 11\r\n\r\n"
                 b"b\r\n" + OK_BODY + b"\r\n0\r\n\r\n"])
    check("R5-r3 Transfer-Encoding + Content-Length rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)


def test_r5_exact_cap_close_delimited():
    # R5 round 3: close-delimited body of EXACTLY 4096 bytes must be accepted.
    body = OK_BODY + b" " * (4096 - len(OK_BODY))
    assert len(body) == 4096
    reset(reads=[b"HTTP/1.1 200 OK\r\n\r\n" + body, EOF])
    check("R5-r3 exactly-4096 close-delimited body accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


def test_r5_over_cap_close_delimited():
    body = OK_BODY + b" " * (4097 - len(OK_BODY))
    reset(reads=[b"HTTP/1.1 200 OK\r\n\r\n" + body, EOF])
    check("R5-r3 4097-byte close-delimited body still rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)


def test_r5_cap_content_length_and_chunked():
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n"])
    check("R5 oversized Content-Length rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                 b"1001\r\n" + b"y" * 4097 + b"\r\n0\r\n\r\n"])
    check("R5 chunked over cap rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)


def test_r5_non_2xx_and_ok_false():
    reset(reads=[b"HTTP/1.1 400 Bad Request\r\nContent-Length: 12\r\n\r\n" + b'{"ok":false}'])
    check("R5 HTTP 400 is failure",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n" + b'{"ok":false}'])
    check("R5 ok:false is failure",
          main.send_telegram_message("123:ABC", "1", "hi") is False)


# ---------------------------------------------------------------------------
# A5: strict JSON ok validation + HTTP framing strictness (MicroPython)
# ---------------------------------------------------------------------------

def _resp_with_body(body, status=b"200 OK", extra_headers=b""):
    return (b"HTTP/1.1 " + status + b"\r\n" + extra_headers +
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def test_a5_json_duplicate_and_escaped_ok():
    # The reviewer's reproduced case: ujson.loads keeps the LAST
    # duplicate key, so this was accepted as ok:true.
    reset(reads=[_resp_with_body(b'{"ok":true,"o\\u006b":false}')])
    check("A5 escaped-duplicate ok rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[_resp_with_body(b'{"o\\u006b":false,"ok":true}')])
    check("A5 escaped-duplicate ok rejected (reverse order)",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[_resp_with_body(b'{"ok":true,"ok":false}')])
    check("A5 plain duplicate ok rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[_resp_with_body(b'{"ok":true,"ok":true}')])
    check("A5 identical duplicate ok still rejected (ambiguous)",
          main.send_telegram_message("123:ABC", "1", "hi") is False)


def test_a5_json_escaped_single_ok_accepted():
    reset(reads=[_resp_with_body(b'{"o\\u006b":true}')])
    check("A5 single escaped ok key accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)
    reset(reads=[_resp_with_body(b'{"\\u006f\\u006b":true}')])
    check("A5 fully escaped ok key accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)
    reset(reads=[_resp_with_body(b'{"result":{"o\\u006b":false},"ok":true}')])
    check("A5 nested escaped ok ignored",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


def test_a5_json_superset_parser_rejected():
    # Inputs MicroPython's ujson (modjson) accepts but strict JSON
    # forbids: trailing comma, mismatched delimiter, missing colon
    # (modjson treats colons as whitespace).
    reset(reads=[_resp_with_body(b'{"ok":true,}')])
    check("A5 trailing comma rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[_resp_with_body(b'{"ok":true]')])
    check("A5 mismatched delimiter rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[_resp_with_body(b'{"ok" true}')])
    check("A5 missing colon rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[_resp_with_body(b'{"ok":true} garbage')])
    check("A5 trailing garbage rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[_resp_with_body(b'[{"ok":true}]')])
    check("A5 non-object root rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[_resp_with_body(b'{"ok":1}')])
    check("A5 non-boolean ok rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[_resp_with_body(b'{"result":{}}')])
    check("A5 missing ok rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)


def test_a5_chunk_size_strictness():
    def chunked(size_line):
        return (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
                size_line + b"\r\n" + OK_BODY + b"\r\n0\r\n\r\n")
    # int(x, 16) accepts these; strict HEXDIG-only must reject them.
    reset(reads=[chunked(b"+b")])
    check("A5 signed chunk size rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[chunked(b"-b")])
    check("A5 negative chunk size rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[chunked(b"0xb")])
    check("A5 0x-prefixed chunk size rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[chunked(b"b b")])
    check("A5 chunk size with inner space rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Extensions after ';' remain valid.
    reset(reads=[chunked(b"b;foo=bar")])
    check("A5 chunk extension accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


def test_a5_transfer_encoding_token_matching():
    def with_te(te):
        return (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: " + te + b"\r\n\r\n" +
                b"b\r\n" + OK_BODY + b"\r\n0\r\n\r\n")
    reset(reads=[with_te(b"xchunked")])
    check("A5 TE substring match rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[with_te(b"chunked, gzip")])
    check("A5 TE coding list rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[with_te(b"gzip")])
    check("A5 unsupported TE coding rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[with_te(b"Chunked")])
    check("A5 TE case-insensitive chunked accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)
    # Conflicting duplicate TE headers.
    reset(reads=[b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n"
                 b"Transfer-Encoding: chunked\r\n\r\n"
                 b"b\r\n" + OK_BODY + b"\r\n0\r\n\r\n"])
    check("A5 conflicting duplicate TE rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)


def test_a5_header_line_and_content_length_strictness():
    # Header line without a colon (partition() used to accept it).
    reset(reads=[b"HTTP/1.1 200 OK\r\nBadLine\r\nContent-Length: 11\r\n\r\n" + OK_BODY])
    check("A5 header line without colon rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Empty field name.
    reset(reads=[b"HTTP/1.1 200 OK\r\n: value\r\nContent-Length: 11\r\n\r\n" + OK_BODY])
    check("A5 empty header name rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Signed Content-Length (int() used to accept it).
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: +11\r\n\r\n" + OK_BODY])
    check("A5 signed Content-Length rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: 1.1\r\n\r\n" + OK_BODY])
    check("A5 non-integer Content-Length rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)


# ---------------------------------------------------------------------------
# A5 round 6: repeated TE fields, status-line validation, UTF-8 validation
# ---------------------------------------------------------------------------

def test_a5_r6_duplicate_te_rejected():
    def with_te_lines(*te_lines):
        head = b"HTTP/1.1 200 OK\r\n"
        for line in te_lines:
            head += b"Transfer-Encoding: " + line + b"\r\n"
        return head + b"\r\nb\r\n" + OK_BODY + b"\r\n0\r\n\r\n"
    # Identical duplicate fields (previously consolidated and accepted).
    reset(reads=[with_te_lines(b"chunked", b"chunked")])
    check("A5-r6 identical duplicate TE rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Mixed-case field names are the same field.
    reset(reads=[b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                 b"transfer-encoding: chunked\r\n\r\n"
                 b"b\r\n" + OK_BODY + b"\r\n0\r\n\r\n"])
    check("A5-r6 mixed-case duplicate TE rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Single-line duplicate form (combines as a list; chunked twice).
    reset(reads=[with_te_lines(b"chunked, chunked")])
    check("A5-r6 single-line duplicate TE rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Positive controls: a single TE field still works, and identical
    # duplicate Content-Length fields remain permitted (RFC 9112 §6.3).
    reset(reads=[with_te_lines(b"chunked")])
    check("A5-r6 single TE field still accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Length: 11\r\n\r\n" + OK_BODY])
    check("A5-r6 identical duplicate CL still accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


def test_a5_r6_status_line_validation():
    def with_status_line(line):
        return line + b"\r\nContent-Length: 11\r\n\r\n" + OK_BODY
    reset(reads=[with_status_line(b"NOTHTTP 200 OK")])
    check("A5-r6 non-HTTP version rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[with_status_line(b"HTTP/2.0 200 OK")])
    check("A5-r6 unsupported version rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[with_status_line(b"HTTP/1.1 +200 OK")])
    check("A5-r6 signed status code rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[with_status_line(b"HTTP/1.1 0200 OK")])
    check("A5-r6 four-digit status code rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[with_status_line(b"HTTP/1.1 99 OK")])
    check("A5-r6 two-digit status code rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    reset(reads=[with_status_line(b"HTTP/1.1 600 OK")])
    check("A5-r6 out-of-range status code rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Positive controls.
    reset(reads=[with_status_line(b"HTTP/1.0 200 OK")])
    check("A5-r6 HTTP/1.0 accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)
    reset(reads=[with_status_line(b"HTTP/1.1 200")])
    check("A5-r6 status line without reason phrase accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


def test_a5_r6_utf8_validation():
    # Raw invalid UTF-8 byte inside a string value, ok:true present.
    reset(reads=[_resp_with_body(b'{"ok":true,"result":{"text":"abc\xff"}}')])
    check("A5-r6 invalid UTF-8 in string value rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Invalid UTF-8 inside a key.
    reset(reads=[_resp_with_body(b'{"ok":true,"\xffkey":1}')])
    check("A5-r6 invalid UTF-8 in key rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Truncated multibyte sequence.
    reset(reads=[_resp_with_body(b'{"ok":true,"s":"\xe2\x82"}')])
    check("A5-r6 truncated multibyte sequence rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Positive controls: valid 2-, 3- and 4-byte UTF-8 sequences.
    body = '{"ok":true,"result":{"text":"héllo € 🐾"}}'.encode("utf-8")
    reset(reads=[_resp_with_body(body)])
    check("A5-r6 valid multibyte UTF-8 accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


def test_a5_r7_utf8_validator_direct():
    # Direct tests of _valid_utf8 against the RFC 3629 §4 table.
    # These bypass CPython's stricter decoder, which would otherwise
    # conceal the gap with MicroPython v1.29.0's unicode_encoding_check
    # (py/unicode.c) that only counts continuation bytes.
    v = main._valid_utf8

    # --- Invalid: overlong forms ---
    check("A5-r7 C0 80 overlong rejected", not v(b"\xc0\x80"))
    check("A5-r7 C1 BF overlong rejected", not v(b"\xc1\xbf"))
    check("A5-r7 E0 80 80 overlong rejected", not v(b"\xe0\x80\x80"))
    check("A5-r7 E0 9F BF overlong rejected", not v(b"\xe0\x9f\xbf"))
    check("A5-r7 F0 80 80 80 overlong rejected", not v(b"\xf0\x80\x80\x80"))
    check("A5-r7 F0 8F BF BF overlong rejected", not v(b"\xf0\x8f\xbf\xbf"))

    # --- Invalid: surrogates (ED A0-BF second byte) ---
    check("A5-r7 ED A0 80 surrogate rejected", not v(b"\xed\xa0\x80"))
    check("A5-r7 ED BF BF surrogate rejected", not v(b"\xed\xbf\xbf"))

    # --- Invalid: above U+10FFFF ---
    check("A5-r7 F4 90 80 80 above U+10FFFF rejected", not v(b"\xf4\x90\x80\x80"))
    check("A5-r7 F4 BF BF BF above U+10FFFF rejected", not v(b"\xf4\xbf\xbf\xbf"))

    # --- Invalid: F5-FF lead bytes ---
    check("A5-r7 F5 80 80 80 rejected", not v(b"\xf5\x80\x80\x80"))
    check("A5-r7 F7 BF BF BF rejected", not v(b"\xf7\xbf\xbf\xbf"))
    check("A5-r7 F8 rejected", not v(b"\xf8"))
    check("A5-r7 FF rejected", not v(b"\xff"))

    # --- Invalid: stray continuation bytes ---
    check("A5-r7 stray 80 rejected", not v(b"\x80"))
    check("A5-r7 stray BF rejected", not v(b"\xbf"))
    check("A5-r7 ASCII then stray continuation", not v(b"a\x80"))

    # --- Invalid: truncated sequences ---
    check("A5-r7 truncated C2 rejected", not v(b"\xc2"))
    check("A5-r7 truncated E2 82 rejected", not v(b"\xe2\x82"))
    check("A5-r7 truncated F0 9F 92 rejected", not v(b"\xf0\x9f\x92"))
    check("A5-r7 lead then ASCII (bad continuation)", not v(b"\xc2A"))
    check("A5-r7 E2 then ASCII then tail", not v(b"\xe2A\x82"))

    # --- Valid: boundary cases ---
    check("A5-r7 empty valid", v(b""))
    check("A5-r7 ASCII valid", v(b"hello"))
    check("A5-r7 7F valid", v(b"\x7f"))
    check("A5-r7 C2 80 (U+0080) lower 2-byte boundary", v(b"\xc2\x80"))
    check("A5-r7 DF BF (U+07FF) upper 2-byte boundary", v(b"\xdf\xbf"))
    check("A5-r7 E0 A0 80 (U+0800) lower 3-byte boundary", v(b"\xe0\xa0\x80"))
    check("A5-r7 ED 9F BF (U+D7FF) pre-surrogate boundary", v(b"\xed\x9f\xbf"))
    check("A5-r7 EE 80 80 (U+E000) post-surrogate boundary", v(b"\xee\x80\x80"))
    check("A5-r7 EF BF BF (U+FFFF) upper 3-byte boundary", v(b"\xef\xbf\xbf"))
    check("A5-r7 F0 90 80 80 (U+10000) lower 4-byte boundary", v(b"\xf0\x90\x80\x80"))
    check("A5-r7 F4 8F BF BF (U+10FFFF) upper boundary", v(b"\xf4\x8f\xbf\xbf"))

    # --- Valid: multilingual text and emoji ---
    check("A5-r7 multilingual valid",
          v("héllo wörld € 🐾 日本語 한국어 Привет".encode("utf-8")))
    check("A5-r7 mixed ASCII and multibyte valid",
          v(b"{\"ok\":true,\"text\":\"" + "héllo € 🐾".encode("utf-8") + b"\"}"))


def test_a5_r7_utf8_send_path():
    # Send-path tests: malformed UTF-8 inside JSON keys and values
    # alongside an otherwise successful ok:true response. These exercise
    # _strict_ok → _valid_utf8 through the full response-processing path.
    # On CPython the old decode()-based check would also reject these,
    # but on MicroPython v1.29.0 the runtime decoder accepts them — the
    # direct validator tests above are the ones that catch the gap.

    # Overlong C0 80 inside a string value.
    reset(reads=[_resp_with_body(b'{"ok":true,"s":"a\xc0\x80b"}')])
    check("A5-r7 send path C0 80 in value rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)

    # Overlong E0 80 80 inside a key.
    reset(reads=[_resp_with_body(b'{"ok":true,"k\xe0\x80\x80y":1}')])
    check("A5-r7 send path E0 80 80 in key rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)

    # Surrogate ED A0 80 inside a value.
    reset(reads=[_resp_with_body(b'{"ok":true,"s":"\xed\xa0\x80"}')])
    check("A5-r7 send path ED A0 80 surrogate rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)

    # Above U+10FFFF: F4 90 80 80 inside a value.
    reset(reads=[_resp_with_body(b'{"ok":true,"s":"\xf4\x90\x80\x80"}')])
    check("A5-r7 send path F4 90 80 80 rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)

    # F5 lead byte inside a key.
    reset(reads=[_resp_with_body(b'{"ok":true,"\xf5\x80\x80\x80k":1}')])
    check("A5-r7 send path F5 lead in key rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)

    # Truncated sequence at end of value.
    reset(reads=[_resp_with_body(b'{"ok":true,"s":"\xf0\x9f\x92"}')])
    check("A5-r7 send path truncated 4-byte rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)

    # Stray continuation byte inside a value.
    reset(reads=[_resp_with_body(b'{"ok":true,"s":"a\x80b"}')])
    check("A5-r7 send path stray continuation rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)

    # Positive control: valid boundary F4 8F BF BF (U+10FFFF) accepted.
    reset(reads=[_resp_with_body(b'{"ok":true,"s":"\xf4\x8f\xbf\xbf"}')])
    check("A5-r7 send path U+10FFFF accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)

    # Positive control: valid multilingual body accepted.
    body = '{"ok":true,"result":{"text":"héllo € 🐾 日本語"}}'.encode("utf-8")
    reset(reads=[_resp_with_body(body)])
    check("A5-r7 send path multilingual accepted",
          main.send_telegram_message("123:ABC", "1", "hi") is True)


# ---------------------------------------------------------------------------
# H2 round 3: enforceable deadline with elapsed-time assertions
# ---------------------------------------------------------------------------

def test_h2_late_final_read_rejected():
    # Headers arrive at 29s; the final body read completes at 31s — past the
    # 30s budget. The response must NOT be accepted.
    def slow_headers(sock):
        fake_time.now += 29000
        return b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n"

    def late_body(sock):
        fake_time.now += 2000
        return OK_BODY

    reset(reads=[slow_headers, late_body])
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r3 late final read is rejected", result is False)
    check("H2-r3 elapsed time exceeds budget", fake_time.now >= 30000, str(fake_time.now))


def test_h2_slow_dns_documented_phase():
    # lwIP getaddrinfo blocks; the DNS phase is documented as uninterruptible.
    # The deadline is checked immediately after DNS returns, so a 60s DNS
    # lookup fails rather than being accepted late.
    reset(reads=[OK_RESPONSE], dns_delay_ms=60000)
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r3 slow DNS never accepted late", result is False)
    check("H2-r3 DNS phase elapsed time visible", fake_time.now == 60000, str(fake_time.now))


def test_h2_stalled_peer():
    # Peer stays open but sends nothing: EAGAIN forever. The bounded retry
    # loop must give up at the deadline.
    reset(reads=[])  # nonblocking read with no data -> EAGAIN
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r3 stalled peer fails at deadline", result is False)
    check("H2-r3 stalled peer elapsed == budget", fake_time.now >= 30000, str(fake_time.now))


def test_h2_connect_never_completes():
    reset(reads=[OK_RESPONSE], connect_never_ready=True)
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r3 connect wait bounded by deadline", result is False)
    check("H2-r3 connect wait elapsed == budget", fake_time.now >= 30000, str(fake_time.now))


def test_h2_slow_peer_within_perop_timeout():
    # Peer sends 1 byte per 10s — each individual wait is short, but the
    # total exchange exceeds the budget.
    def slow_byte(sock):
        fake_time.now += 10000
        return b"x"

    reset(reads=[slow_byte] * 10)
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r3 overall deadline bounds slow peer", result is False)
    check("H2-r3 slow peer elapsed >= budget", fake_time.now >= 30000, str(fake_time.now))


def test_h2_fast_exchange_within_deadline():
    reset(reads=[OK_RESPONSE])
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r3 fast exchange succeeds", result is True)
    check("H2-r3 fast exchange well within budget", fake_time.now < 30000, str(fake_time.now))


def test_h2_r4_poll_timeout_never_nonpositive():
    # Models real time passing between successive clock reads: every
    # ticks_ms() call advances the mocked clock by 8s after returning.
    # The round-3 _wait_connect read the clock TWICE (deadline check, then
    # timeout computation); with this advance the second read crosses the
    # 30s deadline and a NEGATIVE timeout reached poll() — an indefinite
    # wait on some ports. The round-4 code computes the remaining budget
    # once and rejects nonpositive values before polling, so this test
    # fails on the round-3 code and passes on the fix.
    reset(reads=[OK_RESPONSE])
    fake_time.advance_per_read = 8000
    try:
        main.send_telegram_message("123:ABC", "1", "hi")
    finally:
        fake_time.advance_per_read = 0
    check("H2-r4 poll() never receives a nonpositive timeout",
          len(FakePoll.poll_timeouts) > 0
          and all(t is not None and t > 0 for t in FakePoll.poll_timeouts),
          str(FakePoll.poll_timeouts))


def test_h2_r4_connect_completes_after_deadline_rejected():
    # The connect wait is handed a positive timeout (the full remaining
    # budget), but the mocked clock advances 35s during the poll — across
    # the 30s deadline. The connect "completes", yet the next deadline
    # check (first TLS write) must reject the exchange: nothing is accepted
    # after the deadline.
    reset(reads=[OK_RESPONSE], connect_delay_ms=35000)
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r4 late connect completion rejected", result is False)
    check("H2-r4 poll timeout was positive",
          len(FakePoll.poll_timeouts) > 0
          and all(t is not None and t > 0 for t in FakePoll.poll_timeouts),
          str(FakePoll.poll_timeouts))
    check("H2-r4 clock crossed the deadline", fake_time.now >= 30000, str(fake_time.now))


# ---------------------------------------------------------------------------
# M5 round 3: recheck after sleeping, bounded sleep
# ---------------------------------------------------------------------------

def test_m5_link_ready_during_sleep():
    # Link comes up at 1000ms, during the first 2s sleep: exactly ONE join.
    reset()
    FakeWLAN.script = {"isconnected": lambda w: fake_time.now >= 1000}
    result = main.connect_wifi("TestNet", "password123")
    check("M5-r3 link ready during sleep succeeds", result is True)
    times = FakeWLAN.instances[0].connect_times
    check("M5-r3 no unnecessary reconnect after sleep", times == [0], str(times))


def test_m5_budget_shorter_than_retry_interval():
    # 1500ms budget with a 2s retry delay: sleep is bounded, no post-expiry
    # reconnect — exactly ONE join attempt.
    reset()
    main.WIFI_CONNECT_TIMEOUT_MS = 1500
    FakeWLAN.script = {"isconnected": False}
    result = main.connect_wifi("TestNet", "password123")
    check("M5-r3 short budget fails", result is False)
    times = FakeWLAN.instances[0].connect_times
    check("M5-r3 no reconnect after deadline expiry", times == [0], str(times))
    check("M5-r3 sleep bounded by budget", fake_time.now <= 1500, str(fake_time.now))


def test_m5_connect_spacing():
    reset()
    FakeWLAN.script = {"isconnected": False}
    result = main.connect_wifi("TestNet", "password123")
    check("M5 unreachable network fails", result is False)
    times = FakeWLAN.instances[0].connect_times
    gaps = [b - a for a, b in zip(times, times[1:])]
    check("M5 connect calls spaced by retry interval",
          len(times) >= 2 and all(g >= 2000 for g in gaps), str(times))


def test_m5_success_at_deadline():
    reset()
    FakeWLAN.script = {"isconnected": lambda w: fake_time.now >= 30000}
    result = main.connect_wifi("TestNet", "password123")
    check("M5 final status check at deadline succeeds", result is True)


def test_m5_immediate_success():
    reset()
    FakeWLAN.script = {"isconnected": True}
    result = main.connect_wifi("TestNet", "password123")
    check("M5 immediate success", result is True)
    check("M5 single connect call on success",
          len(FakeWLAN.instances[0].connect_times) == 1)


def test_m5_construction_error():
    reset()
    FakeWLAN.script = {"init_error": OSError("no wlan")}
    result = main.connect_wifi("TestNet", "password123")
    check("M5-r2 constructor OSError contained", result is False)
    check("M5-r2 no cleanup without a WLAN object", len(FakeWLAN.instances) == 0)


def test_m5_activation_error():
    reset()
    FakeWLAN.script = {"active_error": OSError("active failed")}
    result = main.connect_wifi("TestNet", "password123")
    check("M5-r2 activation OSError contained", result is False)
    check("M5-r2 cleanup attempted when WLAN exists",
          FakeWLAN.instances and FakeWLAN.instances[0].disconnect_called is True)


# ---------------------------------------------------------------------------
# A1: validated SNTP client (MicroPython) + C2 sync requirement
# ---------------------------------------------------------------------------

NTP_ADDR = ("93.184.216.34", 123)  # matches fake_getaddrinfo
NTP_EPOCH_OFFSET = 2208988800
UNIX_2026 = 1767225600  # 2026-01-01T00:00:00Z


def sntp_reply(unix_seconds, first=0x24, stratum=2, source=NTP_ADDR,
               fraction=0, originate=DEFAULT_NONCE):
    """Wire-correct SNTP server reply (mirrors the Rust test fixtures):
    LI/VN/mode byte, stratum, originate echo, transmit timestamp as two
    big-endian u32 words (seconds, fraction)."""
    pkt = bytearray(48)
    pkt[0] = first
    pkt[1] = stratum
    pkt[24:32] = originate
    ntp_seconds = unix_seconds + NTP_EPOCH_OFFSET
    pkt[40:44] = (ntp_seconds & 0xFFFFFFFF).to_bytes(4, "big")
    pkt[44:48] = fraction.to_bytes(4, "big")
    return (bytes(pkt), source)


def test_a1_civil_from_unix_known_answers():
    check("A1 civil 1970-01-01 (Thursday)",
          main._civil_from_unix(0) == (1970, 1, 1, 0, 0, 0, 3))
    check("A1 civil 2024-01-01 (Monday)",
          main._civil_from_unix(1704067200) == (2024, 1, 1, 0, 0, 0, 0))
    check("A1 civil 2026-01-01 (Thursday)",
          main._civil_from_unix(1767225600) == (2026, 1, 1, 0, 0, 0, 3))
    check("A1 civil 2036-02-07 06:28:16 (rollover instant)",
          main._civil_from_unix(2085978496) == (2036, 2, 7, 6, 28, 16, 3))
    check("A1 civil 2040-01-01 (Sunday, era 1)",
          main._civil_from_unix(2208988800) == (2040, 1, 1, 0, 0, 0, 6))
    check("A1 civil 2100-01-01 (Friday, window edge)",
          main._civil_from_unix(4102444800) == (2100, 1, 1, 0, 0, 0, 4))


def test_a1_valid_reply_sets_rtc():
    reset(udp_reads=[sntp_reply(UNIX_2026)])
    check("A1 valid SNTP reply synchronizes", main.sync_clock_via_sntp() is True)
    check("A1 RTC set from validated sample", FakeRTC.year == 2026)
    sock = FakeSocket.instances[-1]
    check("A1 exactly one query sent", len(sock.sent_datagrams) == 1)
    query, qaddr = sock.sent_datagrams[0]
    check("A1 query addressed to the server", qaddr == NTP_ADDR, str(qaddr))
    check("A1 query is 48 bytes, VN4/mode3",
          len(query) == 48 and query[0] == 0x23)
    check("A1 query carries the random nonce", query[40:48] == DEFAULT_NONCE)
    check("A1 query rest is zero", all(b == 0 for b in query[1:40]))


def test_a1_wrong_source_ignored_then_valid():
    reset(udp_reads=[
        sntp_reply(UNIX_2026, source=("203.0.113.9", 123)),  # off-path attacker
        sntp_reply(UNIX_2026),
    ])
    check("A1 off-path datagram ignored, real reply accepted",
          main.sync_clock_via_sntp() is True)
    check("A1 RTC set by the real server only", FakeRTC.year == 2026)


def test_a1_only_wrong_source_fails():
    reset(udp_reads=[sntp_reply(UNIX_2026, source=("203.0.113.9", 123))])
    check("A1 wrong-source-only sync fails", main.sync_clock_via_sntp() is False)
    check("A1 wrong-source-only leaves RTC unset", FakeRTC.datetime_calls == [])


def test_a1_originate_mismatch_rejected():
    reset(udp_reads=[sntp_reply(UNIX_2026,
                                originate=b"\xde\xad\xbe\xef\x00\x11\x22\x33")])
    check("A1 originate mismatch fails sync", main.sync_clock_via_sntp() is False)
    check("A1 originate mismatch leaves RTC unset", FakeRTC.datetime_calls == [])


def test_a1_broadcast_mode_rejected():
    reset(udp_reads=[sntp_reply(UNIX_2026, first=0x25)])  # mode 5 (broadcast)
    check("A1 broadcast mode 5 rejected", main.sync_clock_via_sntp() is False)
    check("A1 broadcast reply leaves RTC unset", FakeRTC.datetime_calls == [])


def test_a1_leap_alarm_rejected():
    reset(udp_reads=[sntp_reply(UNIX_2026, first=0xE4)])  # LI = 3
    check("A1 LI=3 alarm rejected", main.sync_clock_via_sntp() is False)


def test_a1_bad_version_rejected():
    reset(udp_reads=[sntp_reply(UNIX_2026, first=0x2C)])  # VN = 5
    check("A1 version 5 rejected", main.sync_clock_via_sntp() is False)
    reset(udp_reads=[sntp_reply(UNIX_2026, first=0x1C)])  # VN = 3, mode 4
    check("A1 version 3 accepted", main.sync_clock_via_sntp() is True)


def test_a1_bad_stratum_rejected():
    reset(udp_reads=[sntp_reply(UNIX_2026, stratum=0)])  # kiss-o'-death
    check("A1 stratum 0 rejected", main.sync_clock_via_sntp() is False)
    reset(udp_reads=[sntp_reply(UNIX_2026, stratum=16)])
    check("A1 stratum 16 rejected", main.sync_clock_via_sntp() is False)


def test_a1_zero_transmit_rejected():
    pkt = bytearray(48)
    pkt[0] = 0x24
    pkt[1] = 2
    pkt[24:32] = DEFAULT_NONCE
    # bytes 40..48 stay zero: the unset transmit-timestamp sentinel
    reset(udp_reads=[(bytes(pkt), NTP_ADDR)])
    check("A1 zero transmit timestamp rejected", main.sync_clock_via_sntp() is False)


def test_a1_short_packet_rejected():
    reset(udp_reads=[(b"\x24" * 47, NTP_ADDR)])
    check("A1 short packet rejected", main.sync_clock_via_sntp() is False)


def test_a1_implausible_time_rejected():
    # 1995-01-01: outside the 2024..2100 window in every era.
    reset(udp_reads=[sntp_reply(788918400)])
    check("A1 implausible (1995) timestamp rejected",
          main.sync_clock_via_sntp() is False)


def test_a1_era_rollover_2040():
    # 2040-01-01T00:00:00Z = Unix 2208988800; NTP seconds 4417977600 wrap
    # past 2^32 into era 1 (seconds field 123010304).
    reset(udp_reads=[sntp_reply(2208988800)])
    check("A1 post-2036 era rollover resolved", main.sync_clock_via_sntp() is True)
    check("A1 RTC year 2040 after rollover", FakeRTC.year == 2040)


def test_a1_nonzero_fraction_accepted():
    reset(udp_reads=[sntp_reply(UNIX_2026, fraction=0x80000000)])
    check("A1 nonzero fraction truncates to whole seconds",
          main.sync_clock_via_sntp() is True and FakeRTC.year == 2026)


def test_a1_bounded_when_server_silent():
    reset()  # no datagrams ever arrive
    start = fake_time.now
    check("A1 silent server fails", main.sync_clock_via_sntp() is False)
    elapsed = fake_time.now - start
    check("A1 silent server bounded by overall budget",
          0 < elapsed <= 30000, str(elapsed))


def test_a1_retry_recovers():
    # First attempt gets a forged reply (bad originate), second a valid one.
    reset(udp_reads=[
        sntp_reply(UNIX_2026, originate=b"\x00" * 8),
        sntp_reply(UNIX_2026),
    ])
    check("A1 sync recovers on a later attempt", main.sync_clock_via_sntp() is True)
    check("A1 two queries sent across attempts",
          sum(len(s.sent_datagrams) for s in FakeSocket.instances) == 2)


class _StopMain(Exception):
    pass


def run_main():
    sent = []

    def fake_send(*a):
        sent.append(a)
        return True

    def stop(*a, **k):
        raise _StopMain()

    main.send_telegram_message = fake_send
    main.success_blink = stop
    main.error_blink = stop
    try:
        main.main()
    except _StopMain:
        pass
    finally:
        main.send_telegram_message = _orig_send
        main.success_blink = _orig_success
        main.error_blink = _orig_error
    return sent


def test_c2_ntp_fail_cold_boot():
    reset()  # silent "server": no validated reply ever arrives
    FakeWLAN.script = {"isconnected": True}
    FakeRTC.year = 2021
    sent = run_main()
    check("C2-r3 cold boot without NTP refuses to send", sent == [])


def test_c2_ntp_fail_plausible_rtc_year():
    # A plausible RTC year alone must NOT be enough.
    reset()
    FakeWLAN.script = {"isconnected": True}
    FakeRTC.year = 2026  # plausible-looking but never synchronized this boot
    sent = run_main()
    check("C2-r3 plausible RTC year without NTP still refuses", sent == [])


def test_c2_forged_ntp_reply_refuses_send():
    reset(udp_reads=[sntp_reply(UNIX_2026, originate=b"\x01" * 8)])
    FakeWLAN.script = {"isconnected": True}
    sent = run_main()
    check("C2 forged SNTP reply never enables sending", sent == [])
    check("C2 forged SNTP reply leaves RTC unset", FakeRTC.datetime_calls == [])


def test_c2_ntp_success():
    reset(udp_reads=[sntp_reply(UNIX_2026)])
    FakeWLAN.script = {"isconnected": True}
    sent = run_main()
    check("C2-r3 validated NTP success sends", len(sent) == 1)
    check("C2-r3 NTP synchronized the clock", FakeRTC.year == 2026)


def test_c2_wifi_failure_skips_send():
    reset()
    FakeWLAN.script = {"isconnected": False}
    sent = run_main()
    check("C2 WiFi failure never reaches send", sent == [])


# ---------------------------------------------------------------------------
# Run all
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_success_flow_r6_r2_r4()
    test_r6_deferred_handshake()
    test_r6_partial_writes()
    test_r5_premature_eof()
    test_r5_chunked()
    test_r5_chunked_fragmented()
    test_r5_conflicting_content_length()
    test_r5_identical_duplicate_content_length()
    test_r5_te_and_cl_both_present()
    test_r5_exact_cap_close_delimited()
    test_r5_over_cap_close_delimited()
    test_r5_cap_content_length_and_chunked()
    test_r5_non_2xx_and_ok_false()
    test_a5_json_duplicate_and_escaped_ok()
    test_a5_json_escaped_single_ok_accepted()
    test_a5_json_superset_parser_rejected()
    test_a5_chunk_size_strictness()
    test_a5_transfer_encoding_token_matching()
    test_a5_header_line_and_content_length_strictness()
    test_a5_r6_duplicate_te_rejected()
    test_a5_r6_status_line_validation()
    test_a5_r6_utf8_validation()
    test_a5_r7_utf8_validator_direct()
    test_a5_r7_utf8_send_path()
    test_h2_late_final_read_rejected()
    test_h2_slow_dns_documented_phase()
    test_h2_stalled_peer()
    test_h2_connect_never_completes()
    test_h2_slow_peer_within_perop_timeout()
    test_h2_fast_exchange_within_deadline()
    test_h2_r4_poll_timeout_never_nonpositive()
    test_h2_r4_connect_completes_after_deadline_rejected()
    test_m5_link_ready_during_sleep()
    test_m5_budget_shorter_than_retry_interval()
    test_m5_connect_spacing()
    test_m5_success_at_deadline()
    test_m5_immediate_success()
    test_m5_construction_error()
    test_m5_activation_error()
    test_a1_civil_from_unix_known_answers()
    test_a1_valid_reply_sets_rtc()
    test_a1_wrong_source_ignored_then_valid()
    test_a1_only_wrong_source_fails()
    test_a1_originate_mismatch_rejected()
    test_a1_broadcast_mode_rejected()
    test_a1_leap_alarm_rejected()
    test_a1_bad_version_rejected()
    test_a1_bad_stratum_rejected()
    test_a1_zero_transmit_rejected()
    test_a1_short_packet_rejected()
    test_a1_implausible_time_rejected()
    test_a1_era_rollover_2040()
    test_a1_nonzero_fraction_accepted()
    test_a1_bounded_when_server_silent()
    test_a1_retry_recovers()
    test_c2_ntp_fail_cold_boot()
    test_c2_ntp_fail_plausible_rtc_year()
    test_c2_forged_ntp_reply_refuses_send()
    test_c2_ntp_success()
    test_c2_wifi_failure_skips_send()

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURES: {FAILURES}")
        sys.exit(1)
    print("ALL TESTS PASSED")
