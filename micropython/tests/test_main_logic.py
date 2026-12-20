"""
Host-runnable tests for micropython/main.py (round-2 review fixes).

Stubs config/machine/network/usocket/ussl/ujson/ntptime/time so main.py can
be imported and exercised on CPython without hardware. The fake clock makes
deadline behavior deterministic; the fake socket mimics lwIP's numeric-only
connect() parser (R2).

Run: python micropython/tests/test_main_logic.py
"""

import builtins
import io
import json
import os
import sys
import time as real_time
import types

# ---------------------------------------------------------------------------
# Fake clock + time module (deterministic deadline testing)
# ---------------------------------------------------------------------------

class FakeTime(types.ModuleType):
    def __init__(self, real):
        super().__init__("time")
        self._real = real
        self.now = 0  # milliseconds

    def __getattr__(self, name):
        return getattr(self._real, name)

    def ticks_ms(self):
        return self.now

    def ticks_add(self, a, b):
        return a + b

    def ticks_diff(self, a, b):
        return a - b

    def sleep(self, s):
        self.now += int(s * 1000)

    def sleep_ms(self, ms):
        self.now += ms


fake_time = FakeTime(real_time)


def _module(name, **attrs):
    m = types.ModuleType(name)
    for k, v in attrs.items():
        setattr(m, k, v)
    sys.modules[name] = m
    return m


# ---------------------------------------------------------------------------
# Module stubs (installed before importing main)
# ---------------------------------------------------------------------------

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
    year = 2021  # set per test; 2021 = MicroPython epoch default (unset)

    def datetime(self):
        return (FakeRTC.year, 1, 1, 0, 0, 0, 0, 0)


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
    """Scripted socket. Mimics lwIP: connect() raises ValueError on a
    non-numeric host (R2 regression guard)."""

    script = {}
    instances = []

    def __init__(self):
        self.reads = list(FakeSocket.script.get("reads", []))
        self.pending = b""
        self.written = bytearray()
        self.connected_to = None
        self.timeout = None
        self.closed = False
        FakeSocket.instances.append(self)

    def settimeout(self, t):
        self.timeout = t

    def connect(self, addr):
        host, port = addr
        if not _is_numeric_ipv4(host):
            raise ValueError("non-numeric address")
        if FakeSocket.script.get("connect_error"):
            raise FakeSocket.script["connect_error"]
        self.connected_to = addr

    def write(self, data):
        self.written += data
        return len(data)

    def read(self, n):
        if self.pending:
            out, self.pending = self.pending[:n], self.pending[n:]
            return out
        if not self.reads:
            return b""
        item = self.reads.pop(0)
        if callable(item):
            item = item(self)
        if not item:
            return b""
        out, self.pending = item[:n], item[n:]
        return out

    def close(self):
        self.closed = True


getaddrinfo_calls = []


def fake_getaddrinfo(host, port):
    getaddrinfo_calls.append((host, port))
    delay = FakeSocket.script.get("dns_delay_ms", 0)
    if delay:
        fake_time.now += delay
    return [(2, 1, 6, "", ("93.184.216.34", port))]


_module("usocket", socket=FakeSocket, getaddrinfo=fake_getaddrinfo)

tls_wrap_calls = []


class FakeTLSSocket:
    def __init__(self, raw):
        self.raw = raw

    def settimeout(self, t):
        self.raw.settimeout(t)

    def write(self, data):
        return self.raw.write(data)

    def read(self, n):
        return self.raw.read(n)

    def close(self):
        self.raw.close()


class FakeSSLContext:
    def __init__(self, protocol):
        self.verify_mode = None
        self.ca = None

    def load_verify_locations(self, cadata=None, *args):
        self.ca = cadata if cadata is not None else (args[0] if args else None)

    def wrap_socket(self, sock, server_hostname=None):
        tls_wrap_calls.append({
            "server_hostname": server_hostname,
            "verify_mode": self.verify_mode,
            "ca": self.ca,
        })
        return FakeTLSSocket(sock)


_module(
    "ussl",
    SSLContext=FakeSSLContext,
    PROTOCOL_TLS_CLIENT=2,
    CERT_REQUIRED=2,
    wrap_socket=lambda sock, **kw: FakeTLSSocket(sock),
)

# ujson stub: emulate MicroPython (compact separators, UTF-8 preserved).
ujson = _module("ujson")
ujson.dumps = lambda obj: json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
ujson.loads = json.loads

ntptime = _module("ntptime")
ntptime.script = {}


def _settime():
    if ntptime.script.get("error"):
        raise ntptime.script["error"]
    FakeRTC.year = 2026


ntptime.settime = _settime

sys.modules["time"] = fake_time

# ca.der stub via a selective builtins.open patch.
_real_open = builtins.open


def fake_open(path, mode="r", *a, **k):
    if path == "ca.der":
        return io.BytesIO(b"DUMMY-CA-DER")
    return _real_open(path, mode, *a, **k)


builtins.open = fake_open

# ---------------------------------------------------------------------------
# Import main.py under test
# ---------------------------------------------------------------------------

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import main  # noqa: E402

_orig_send = main.send_telegram_message
_orig_success = main.success_blink
_orig_error = main.error_blink

# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------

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
    ntptime.script = {}
    FakeRTC.year = 2021
    fake_time.now = 0
    getaddrinfo_calls.clear()
    tls_wrap_calls.clear()


OK_BODY = b'{"ok":true}'
OK_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n" + OK_BODY


# ---------------------------------------------------------------------------
# R2 + R4: DNS resolution and UTF-8 byte-accurate request framing
# ---------------------------------------------------------------------------

def test_success_flow_r2_r4():
    reset(reads=[OK_RESPONSE])
    msg = "C++ & tea 100%\n🐾"
    result = main.send_telegram_message("123:ABC", "1", msg)
    check("R2/R4 send succeeds", result is True)

    check("R2 getaddrinfo called with hostname",
          getaddrinfo_calls == [("api.telegram.org", 443)], str(getaddrinfo_calls))
    sock = FakeSocket.instances[-1]
    check("R2 connect used numeric address",
          sock.connected_to == ("93.184.216.34", 443), str(sock.connected_to))
    check("R2 TLS server_hostname kept as hostname",
          tls_wrap_calls and tls_wrap_calls[0]["server_hostname"] == "api.telegram.org")
    check("R2 certificate verification required",
          tls_wrap_calls and tls_wrap_calls[0]["verify_mode"] == 2)
    check("R2 CA file loaded", tls_wrap_calls and tls_wrap_calls[0]["ca"] == b"DUMMY-CA-DER")

    written = bytes(sock.written)
    head, _, body = written.partition(b"\r\n\r\n")
    cl = None
    for line in head.decode().split("\r\n"):
        if line.lower().startswith("content-length:"):
            cl = int(line.split(":", 1)[1].strip())
    check("R4 Content-Length present", cl is not None)
    check("R4 Content-Length == UTF-8 bytes sent", cl == len(body),
          f"declared={cl} actual={len(body)}")
    check("R4 Host header kept as hostname", b"Host: api.telegram.org" in head)
    payload = json.loads(body.decode("utf-8"))
    check("R4 UTF-8 round-trip preserves message", payload.get("text") == msg, repr(payload))
    check("R4 non-ASCII sent as raw UTF-8", "🐾".encode("utf-8") in body)
    check("R4 chat_id round-trips", payload.get("chat_id") == "1")


# ---------------------------------------------------------------------------
# R5: bounded HTTP response reader
# ---------------------------------------------------------------------------

def test_r5_premature_eof():
    # Declares Content-Length: 120 but closes after the 11-byte body.
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: 120\r\n\r\n" + OK_BODY])
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("R5 premature EOF is not success", result is False)
    check("R5 socket closed after failure", FakeSocket.instances[-1].closed is True)


def test_r5_chunked():
    resp = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"b\r\n" + OK_BODY + b"\r\n0\r\n\r\n")
    reset(reads=[resp])
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("R5 chunked 200 ok:true succeeds", result is True)


def test_r5_chunked_fragmented():
    # Same chunked response delivered one byte at a time.
    resp = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"b\r\n" + OK_BODY + b"\r\n0\r\n\r\n")
    reset(reads=[bytes([b]) for b in resp])
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("R5 fragmented chunked response succeeds", result is True)


def test_r5_cap():
    # Content-Length over the cap: rejected upfront.
    reset(reads=[b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n"])
    check("R5 oversized Content-Length rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Close-delimited body growing past the cap.
    reset(reads=[b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 5000])
    check("R5 close-delimited over cap rejected",
          main.send_telegram_message("123:ABC", "1", "hi") is False)
    # Chunked body whose declared chunks exceed the cap.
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
# H2 round 2: one monotonic deadline across the whole exchange
# ---------------------------------------------------------------------------

def test_h2_slow_peer():
    # Peer sends 1 byte per read; each read consumes 10s of clock time —
    # within each per-operation socket timeout, but the TOTAL exchange
    # exceeds HTTPS_TIMEOUT_S (30s). The overall deadline must fire.
    def slow_byte(sock):
        fake_time.now += 10000
        return b"x"

    reset(reads=[slow_byte] * 10)
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r2 overall deadline bounds slow peer", result is False)
    check("H2-r2 deadline actually fired", fake_time.now >= 30000, str(fake_time.now))


def test_h2_slow_dns():
    reset(reads=[OK_RESPONSE], dns_delay_ms=60000)
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r2 slow DNS bounded by deadline", result is False)


def test_h2_fast_exchange_within_deadline():
    reset(reads=[OK_RESPONSE])
    fake_time.now = 0
    result = main.send_telegram_message("123:ABC", "1", "hi")
    check("H2-r2 fast exchange succeeds", result is True)
    check("H2-r2 fast exchange well within deadline", fake_time.now < 30000)


# ---------------------------------------------------------------------------
# M5 round 2: WLAN setup guard and retry spacing
# ---------------------------------------------------------------------------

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


def test_m5_connect_spacing():
    reset()
    FakeWLAN.script = {"isconnected": False}
    result = main.connect_wifi("TestNet", "password123")
    check("M5-r2 unreachable network fails", result is False)
    times = FakeWLAN.instances[0].connect_times
    gaps = [b - a for a, b in zip(times, times[1:])]
    check("M5-r2 connect calls spaced by retry interval",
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


# ---------------------------------------------------------------------------
# C2 round 2: trustworthy clock required before sending
# ---------------------------------------------------------------------------

class _StopMain(Exception):
    pass


def run_main():
    """Run main.main() with send/blink functions replaced by recorders."""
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
    reset()
    FakeWLAN.script = {"isconnected": True}
    ntptime.script = {"error": OSError("ntp failed")}
    FakeRTC.year = 2021  # unset RTC (epoch default)
    sent = run_main()
    check("C2-r2 cold boot without trustworthy clock refuses to send", sent == [])


def test_c2_ntp_fail_warm_boot():
    reset()
    FakeWLAN.script = {"isconnected": True}
    ntptime.script = {"error": OSError("ntp failed")}
    FakeRTC.year = 2026  # plausible RTC from a previous sync
    sent = run_main()
    check("C2-r2 warm boot with plausible RTC still sends", len(sent) == 1)


def test_c2_ntp_success():
    reset()
    FakeWLAN.script = {"isconnected": True}
    ntptime.script = {}
    FakeRTC.year = 2021
    sent = run_main()
    check("C2-r2 NTP success sends", len(sent) == 1)
    check("C2-r2 NTP synchronized the clock", FakeRTC.year == 2026)


def test_c2_wifi_failure_skips_send():
    reset()
    FakeWLAN.script = {"isconnected": False}
    sent = run_main()
    check("C2 WiFi failure never reaches send", sent == [])


# ---------------------------------------------------------------------------
# Run all
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_success_flow_r2_r4()
    test_r5_premature_eof()
    test_r5_chunked()
    test_r5_chunked_fragmented()
    test_r5_cap()
    test_r5_non_2xx_and_ok_false()
    test_h2_slow_peer()
    test_h2_slow_dns()
    test_h2_fast_exchange_within_deadline()
    test_m5_construction_error()
    test_m5_activation_error()
    test_m5_connect_spacing()
    test_m5_success_at_deadline()
    test_m5_immediate_success()
    test_c2_ntp_fail_cold_boot()
    test_c2_ntp_fail_warm_boot()
    test_c2_ntp_success()
    test_c2_wifi_failure_skips_send()

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURES: {FAILURES}")
        sys.exit(1)
    print("ALL TESTS PASSED")
