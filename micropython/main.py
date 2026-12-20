"""
WoofDuino MicroPython Implementation
Raspberry Pi Pico 2 W - WiFi Connected Telegram Notifier

This script:
1. Connects to WiFi (bounded deadline, explicit retries)
2. Obtains IP via DHCP
3. Syncs the RTC via NTP — a successful NTP sync is REQUIRED before
   sending (certificate date checks need a trustworthy clock; an RTC
   year alone cannot establish one)
4. Sends a Telegram message via HTTPS with full certificate verification,
   using nonblocking stream I/O with bounded waits (the Pico mbedTLS
   stream has no settimeout())
5. Uses LED blinking patterns to indicate status

Module names are imported with fallbacks so this runs on both legacy
(u-prefixed) and current MicroPython firmware.
"""

import network
import time

try:
    import socket as usocket
except ImportError:
    import usocket
try:
    import ssl as ussl
except ImportError:
    import ussl
try:
    import json as ujson
except ImportError:
    import ujson
try:
    import select as uselect
except ImportError:
    import uselect
try:
    import errno
except ImportError:
    import uerrno as errno
try:
    import urandom
except ImportError:
    import random as urandom
from machine import Pin, RTC

# Import configuration. main.py imports ALL settings from config.py — when
# copying the template, keep every line (timing constants are evaluated when
# functions are defined).
try:
    from config import *
except ImportError:
    print("ERROR: config.py not found!")
    print("Copy the COMPLETE config.template.py to config.py and fill in your credentials.")
    raise RuntimeError("config.py is required - see config.template.py")

# LED Configuration for Pico 2 W
# On Pico 2 W, the onboard LED is connected to the WiFi chip
led = Pin("LED", Pin.OUT)

# Bounded HTTP reader limits (R5).
MAX_RESPONSE_BYTES = 4096
MAX_HEADER_BYTES = 2048

# R6: wait granularity for nonblocking I/O retries (ms). Each retry is
# bounded by the remaining deadline budget.
IO_QUANTUM_MS = 10


class HttpError(Exception):
    """HTTP framing/transport failure. Delivery after a POST may be
    UNCERTAIN — never automatically repeat the POST."""


def blink_n_times(n, delay_short=DELAY_SHORT, delay_long=DELAY_LONG):
    """
    Blink the LED n times with short intervals, followed by one long blink.

    Args:
        n: Number of short blinks
        delay_short: Duration of short blinks (seconds)
        delay_long: Duration of long confirmation blink (seconds)
    """
    for _ in range(n):
        led.on()
        time.sleep(delay_short)
        led.off()
        time.sleep(delay_short)

    # Confirmation blink (long)
    led.on()
    time.sleep(delay_long)
    led.off()
    time.sleep(delay_short)


def success_blink():
    """Keep LED on solid to indicate success."""
    led.on()
    # Keep running forever
    while True:
        time.sleep(60)


def error_blink(delay=ERROR_BLINK_DELAY):
    """Rapid blinking to indicate error state (L1: dedicated fast pattern)."""
    while True:
        led.on()
        time.sleep(delay)
        led.off()
        time.sleep(delay)


def connect_wifi(ssid, password, max_retries=MAX_WIFI_RETRIES):
    """
    Connect to WiFi with a bounded overall deadline and explicit retries.

    The RP2 driver keeps trying in the background after wlan.connect(), so
    this polls status until the deadline, re-issuing at most max_retries
    connect attempts, and ALWAYS checks status one final time at the
    deadline before declaring failure (M5).

    M5 round 2: WLAN construction and activation are inside the try so a
    setup exception cannot escape connect_wifi(); cleanup only runs when a
    WLAN object exists.

    M5 round 3: the sleep is bounded by the remaining budget, and link
    status AND the deadline are rechecked after sleeping, before any
    reconnect — so a link that came up during the sleep never triggers an
    unnecessary reconnect, and no attempt is issued after expiry.

    Returns:
        True if connected successfully, False otherwise
    """
    wlan = None
    try:
        wlan = network.WLAN(network.STA_IF)
        wlan.active(True)

        print(f"Connecting to WiFi: {ssid}")
        wlan.connect(ssid, password)
        deadline = time.ticks_add(time.ticks_ms(), WIFI_CONNECT_TIMEOUT_MS)
        retries = 0

        while True:
            # Status is checked on every pass, including the final one.
            if wlan.isconnected():
                print("WiFi connected successfully!")
                print(f"IP Address: {wlan.ifconfig()[0]}")
                return True

            remaining_ms = time.ticks_diff(deadline, time.ticks_ms())
            if remaining_ms <= 0:
                break

            # M5 round 3: never sleep past the deadline.
            delay_s = WIFI_RETRY_DELAY
            if remaining_ms < delay_s * 1000:
                delay_s = remaining_ms / 1000
            time.sleep(delay_s)

            # M5 round 3: recheck link state and deadline after sleeping,
            # before issuing another connect().
            if wlan.isconnected():
                print("WiFi connected successfully!")
                print(f"IP Address: {wlan.ifconfig()[0]}")
                return True
            if time.ticks_diff(deadline, time.ticks_ms()) <= 0:
                break

            if retries < max_retries:
                retries += 1
                print(f"Connection attempt {retries}/{max_retries}...")
                wlan.connect(ssid, password)

        # M5: final status check at the deadline before declaring failure.
        if wlan.isconnected():
            print("WiFi connected successfully!")
            print(f"IP Address: {wlan.ifconfig()[0]}")
            return True
    except Exception as e:
        print(f"WiFi error: {type(e).__name__}")

    # M5: stop the ongoing background connection attempt on terminal
    # failure — but only if a WLAN object was successfully constructed.
    if wlan is not None:
        try:
            wlan.disconnect()
        except Exception:
            pass
    print(f"Failed to connect within {WIFI_CONNECT_TIMEOUT_MS // 1000}s")
    return False


def _tls_wrap(sock, host):
    """Wrap a socket in TLS with full certificate verification (C2).

    Requires ca.der (root CA, DER format) on the device filesystem and a
    trustworthy RTC (NTP) for certificate date validation.

    R6: the handshake is DEFERRED (do_handshake_on_connect=False) so it is
    driven by our bounded nonblocking I/O loop instead of blocking inside
    wrap_socket. Certificate verification (CERT_REQUIRED) and
    server_hostname are preserved. Falls back to the legacy functional API
    on older firmware.
    """
    with open("ca.der", "rb") as f:
        ca = f.read()
    try:
        ctx = ussl.SSLContext(ussl.PROTOCOL_TLS_CLIENT)
        ctx.verify_mode = ussl.CERT_REQUIRED
        try:
            ctx.load_verify_locations(cadata=ca)
        except TypeError:
            ctx.load_verify_locations(ca)
        return ctx.wrap_socket(
            sock, server_hostname=host, do_handshake_on_connect=False
        )
    except (AttributeError, TypeError):
        # Legacy functional API (older MicroPython builds)
        return ussl.wrap_socket(
            sock,
            server_hostname=host,
            cert_reqs=ussl.CERT_REQUIRED,
            cadata=ca,
            do_handshake=False,
        )


# ---------------------------------------------------------------------------
# Bounded nonblocking I/O (R6) with one monotonic deadline (H2).
# The Pico mbedTLS stream exposes setblocking() but NOT settimeout(), so all
# waits are enforced by these helpers instead of socket timeouts.
# ---------------------------------------------------------------------------

def _errno_of(e):
    """errno of an OSError across MicroPython ports (.errno or args[0])."""
    en = getattr(e, "errno", None)
    if en is None and e.args:
        en = e.args[0]
    return en


def _check_deadline(deadline):
    if time.ticks_diff(deadline, time.ticks_ms()) <= 0:
        raise HttpError("overall request deadline exceeded")


def _sleep_bounded(deadline, ms):
    """Sleep at most `ms`, never past the deadline (H2 round 3)."""
    remaining = time.ticks_diff(deadline, time.ticks_ms())
    if remaining <= 0:
        raise HttpError("overall request deadline exceeded")
    time.sleep_ms(ms if ms < remaining else remaining)


def _tls_read(s, deadline, n):
    """Bounded read from the nonblocking TLS stream (R6).

    Retries while the stream reports no data yet (EAGAIN or None — e.g.
    handshake still in progress), sleeping a bounded quantum between
    attempts. Returns the bytes read; b"" means clean EOF. Raises HttpError
    when the deadline expires. Partial reads are returned as-is; callers
    accumulate.
    """
    while True:
        _check_deadline(deadline)
        try:
            chunk = s.read(n)
        except OSError as e:
            if _errno_of(e) == errno.EAGAIN:
                chunk = None
            else:
                raise
        if chunk is None:
            _sleep_bounded(deadline, IO_QUANTUM_MS)
            continue
        return chunk


def _tls_write_all(s, deadline, data):
    """Bounded write of the complete buffer (R6: partial I/O handling).

    Retries on EAGAIN/None with a bounded quantum; loops until every byte
    is written or the deadline expires.
    """
    sent = 0
    total = len(data)
    while sent < total:
        _check_deadline(deadline)
        try:
            n = s.write(data[sent:])
        except OSError as e:
            if _errno_of(e) == errno.EAGAIN:
                n = None
            else:
                raise
        if n is None:
            _sleep_bounded(deadline, IO_QUANTUM_MS)
            continue
        sent += n


def _wait_connect(sock, deadline):
    """Bounded wait for a nonblocking connect() to complete (R6/H2).

    Polls the raw socket for writability with the remaining budget; a poll
    that returns no events has consumed the rest of the deadline.

    H2 round 4: the remaining duration is calculated ONCE per iteration and
    rejected when nonpositive BEFORE polling. The previous version checked
    the deadline and then re-read the clock to compute the poll timeout,
    leaving a race in which the computed timeout could reach zero or go
    negative between the check and the poll() call — a negative timeout can
    wait indefinitely on some ports.
    """
    poll = uselect.poll()
    poll.register(sock, uselect.POLLOUT)
    err_mask = getattr(uselect, "POLLERR", 0) | getattr(uselect, "POLLHUP", 0)
    while True:
        remaining = time.ticks_diff(deadline, time.ticks_ms())
        if remaining <= 0:
            raise HttpError("connect deadline exceeded")
        events = poll.poll(remaining)
        if events:
            if events[0][1] & err_mask:
                raise HttpError("connect failed")
            return
        raise HttpError("connect deadline exceeded")


# ---------------------------------------------------------------------------
# Validated SNTP client (A1).
# The bundled ntptime.settime() performs NO reply validation: it sends an
# all-zero query, accepts a datagram from ANY source, and reads only the
# seconds word. The client below mirrors the Rust implementation
# (src/ntp.rs, src/clock.rs): a fresh 64-bit random nonce in the transmit
# field (echoed in the originate field and compared in full), a
# source-endpoint check, LI/version/mode/stratum validation, a nonzero
# transmit timestamp, and a 2024..2100 plausibility window with 2036 era
# rollover resolution. SNTP remains unauthenticated UDP — an on-path
# attacker can still shift time within certificate validity windows; that
# documented threat model is unchanged (see CONFIG_SETUP.md).
# ---------------------------------------------------------------------------

NTP_SERVER = "pool.ntp.org"
NTP_PORT = 123
NTP_PACKET_SIZE = 48
NTP_SYNC_ATTEMPTS = 3
NTP_ATTEMPT_TIMEOUT_MS = 10000
NTP_SYNC_TIMEOUT_MS = 30000
NTP_UNIX_EPOCH_OFFSET = 2208988800  # 1900-01-01 -> 1970-01-01, in seconds
MIN_PLAUSIBLE_UNIX = 1704067200   # 2024-01-01T00:00:00Z
MAX_PLAUSIBLE_UNIX = 4102444800   # 2100-01-01T00:00:00Z


def _decode_ntp_unix_seconds(seconds_word):
    """Resolve the 2036 era rollover against the plausibility window
    (mirrors src/ntp.rs decode_unix_seconds). Returns Unix seconds, or
    None when no era candidate is plausible (or more than one is — the
    window is shorter than one era, so that cannot happen)."""
    result = None
    for era in range(4):
        ntp_seconds = era * (1 << 32) + seconds_word
        if ntp_seconds < NTP_UNIX_EPOCH_OFFSET:
            continue
        unix = ntp_seconds - NTP_UNIX_EPOCH_OFFSET
        if MIN_PLAUSIBLE_UNIX <= unix <= MAX_PLAUSIBLE_UNIX:
            if result is not None:
                return None  # ambiguous
            result = unix
    return result


def _validate_sntp_response(buf, nonce):
    """Validate one SNTP server reply (mirrors src/ntp.rs parse_response).
    Returns the Unix transmit time, or None when any check fails."""
    if len(buf) < NTP_PACKET_SIZE:
        return None
    if buf[0] >> 6 == 3:
        return None  # LI = 3: server alarm condition (unsynchronized)
    version = (buf[0] >> 3) & 0x07
    if version != 3 and version != 4:
        return None
    if buf[0] & 0x07 != 4:
        # Mode 4 (server) only. Mode 5 (broadcast) is never solicited by
        # a client query and must not be able to set the clock.
        return None
    stratum = buf[1]
    if stratum == 0 or stratum > 15:
        return None  # 0 = kiss-o'-death / unsynchronized
    if buf[24:32] != nonce:
        return None  # originate field must echo our full 64-bit nonce
    seconds = int.from_bytes(buf[40:44], "big")
    fraction = int.from_bytes(buf[44:48], "big")
    if seconds == 0 and fraction == 0:
        return None  # unset transmit-timestamp sentinel
    return _decode_ntp_unix_seconds(seconds)


def _civil_from_unix(unix):
    """Convert Unix seconds to (year, month, day, hour, minute, second,
    weekday) with weekday 0 = Monday, without time.gmtime(): on 32-bit
    MicroPython ports gmtime's argument is limited to the mp_int_t range
    and post-2038 timestamps would overflow. Civil-from-days algorithm
    (proleptic Gregorian calendar)."""
    days = unix // 86400
    secs = unix % 86400
    weekday = (days + 3) % 7  # 1970-01-01 was a Thursday (= 3)
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + (3 if mp < 10 else -9)
    if m <= 2:
        y += 1
    return (y, m, d, secs // 3600, (secs % 3600) // 60, secs % 60, weekday)


def _sntp_attempt(addr, deadline):
    """One bounded SNTP exchange. Returns True only when a fully
    validated reply from the exact queried endpoint sets the RTC."""
    nonce = bytes([urandom.getrandbits(8) for _ in range(8)])
    query = bytearray(NTP_PACKET_SIZE)
    query[0] = 0x23  # LI = 0, VN = 4, mode = 3 (client)
    query[40:48] = nonce  # transmit field carries the nonce (no own time)

    sock = usocket.socket(usocket.AF_INET, usocket.SOCK_DGRAM)
    try:
        sock.setblocking(False)
        # Bounded send (lwIP buffers can briefly report EAGAIN).
        while True:
            remaining = time.ticks_diff(deadline, time.ticks_ms())
            if remaining <= 0:
                return False
            try:
                sock.sendto(query, addr)
                break
            except OSError as e:
                if _errno_of(e) != errno.EAGAIN:
                    raise
                time.sleep_ms(remaining if remaining < IO_QUANTUM_MS else IO_QUANTUM_MS)
        # Bounded receive: same EAGAIN + quantum pattern as _tls_read.
        while True:
            remaining = time.ticks_diff(deadline, time.ticks_ms())
            if remaining <= 0:
                return False
            try:
                buf, source = sock.recvfrom(64)
            except OSError as e:
                if _errno_of(e) != errno.EAGAIN:
                    raise
                time.sleep_ms(remaining if remaining < IO_QUANTUM_MS else IO_QUANTUM_MS)
                continue
            if source != addr:
                # Not the endpoint we queried: ignore the datagram and
                # keep waiting within the attempt budget. An off-path
                # attacker can neither supply nor veto the time sample.
                continue
            unix = _validate_sntp_response(buf, nonce)
            if unix is None:
                return False  # malformed or forged reply: fail the attempt
            t = _civil_from_unix(unix)
            # rp2 RTC datetime: (year, month, day, weekday, hour, min,
            # sec, subseconds); weekday 0 = Monday, matching t[6].
            RTC().datetime((t[0], t[1], t[2], t[6], t[3], t[4], t[5], 0))
            return True
    finally:
        sock.close()


def sync_clock_via_sntp():
    """Synchronize the RTC via validated SNTP (A1). Bounded: at most
    NTP_SYNC_ATTEMPTS attempts inside one NTP_SYNC_TIMEOUT_MS budget. The
    DNS lookup is a separate, lwIP-bounded phase (same documented
    limitation as the HTTPS DNS phase); the budget is checked when it
    returns. Returns True only when a validated reply set the RTC — the
    caller refuses to send otherwise."""
    try:
        addr = usocket.getaddrinfo(NTP_SERVER, NTP_PORT)[0][-1]
    except Exception as e:
        print(f"NTP DNS lookup failed ({type(e).__name__})")
        return False
    deadline = time.ticks_add(time.ticks_ms(), NTP_SYNC_TIMEOUT_MS)
    for attempt in range(1, NTP_SYNC_ATTEMPTS + 1):
        remaining = time.ticks_diff(deadline, time.ticks_ms())
        if remaining <= 0:
            break
        budget = remaining if remaining < NTP_ATTEMPT_TIMEOUT_MS else NTP_ATTEMPT_TIMEOUT_MS
        try:
            if _sntp_attempt(addr, time.ticks_add(time.ticks_ms(), budget)):
                print("RTC synchronized via SNTP")
                return True
        except Exception as e:
            # Log only the exception type (H3: messages can echo data).
            print(f"NTP attempt {attempt} failed ({type(e).__name__})")
    print("NTP sync failed - no validated server reply")
    return False


# ---------------------------------------------------------------------------
# Bounded HTTP/1.1 response reader (R5) on top of the nonblocking I/O above.
# ---------------------------------------------------------------------------

def _read_more(s, deadline, buf, limit):
    """Append one bounded read to buf (R5 round 3).

    Reads never exceed the remaining capacity. At the cap, a one-byte probe
    within the deadline distinguishes clean EOF (accepted — a body of
    exactly `limit` bytes is valid) from additional data (rejected).
    Returns False on clean EOF, True otherwise. Raises HttpError on cap
    overflow or deadline expiry.
    """
    _check_deadline(deadline)
    remaining = limit - len(buf)
    if remaining <= 0:
        probe = _tls_read(s, deadline, 1)
        if probe:
            raise HttpError("response exceeds byte cap")
        return False
    chunk = _tls_read(s, deadline, remaining if remaining < 256 else 256)
    if not chunk:
        return False
    buf += chunk
    return True


def _read_headers(s, deadline):
    """Read response headers. Returns (status, headers_dict, rest_bytes).

    R5 round 3 + A5 (rounds 5-6): conflicting Content-Length fields are
    rejected before storing (identical duplicates consolidated per RFC 9112
    §6.3), ANY repeated Transfer-Encoding field is rejected (RFC 9110 §5.2
    list combination; RFC 9112 §6.1 forbids chunked twice), a message
    carrying both Transfer-Encoding and Content-Length is rejected, a
    header line without a colon or with an empty field name is rejected,
    and the status line must carry a supported HTTP version (1.0/1.1) and
    a three-digit status code in 100..599.
    """
    buf = bytearray()
    while True:
        data = bytes(buf)
        idx = data.find(b"\r\n\r\n")
        if idx >= 0:
            head = data[:idx]
            rest = data[idx + 4:]
            break
        if not _read_more(s, deadline, buf, MAX_HEADER_BYTES):
            raise HttpError("connection closed before headers complete")
    lines = head.decode().split("\r\n")
    # A5 round 6: validate the HTTP version and the three-digit status
    # code. The previous parser converted the second token with int(),
    # accepting "NOTHTTP 200 OK", "HTTP/1.1 +200 OK" and "HTTP/1.1 0200 OK".
    parts = lines[0].split(" ")
    if len(parts) < 2:
        raise HttpError("malformed status line")
    if parts[0] != "HTTP/1.1" and parts[0] != "HTTP/1.0":
        raise HttpError("unsupported HTTP version")
    code = parts[1]
    if len(code) != 3 or not code.isdigit():
        raise HttpError("malformed status code")
    status = int(code)
    if status < 100 or status > 599:
        raise HttpError("malformed status code")
    headers = {}
    for line in lines[1:]:
        # A5: every header line must contain a colon and a non-empty
        # field name; partition() silently accepts lines without one.
        if ":" not in line:
            raise HttpError("malformed header line")
        k, _, v = line.partition(":")
        key = k.strip().lower()
        val = v.strip()
        if not key:
            raise HttpError("malformed header line")
        if key == "content-length":
            # Conflicting duplicates are rejected; identical duplicates are
            # consolidated (RFC 9112 §6.3 explicitly permits this for
            # Content-Length only).
            if key in headers and headers[key] != val:
                raise HttpError("conflicting content-length headers")
            if key not in headers:
                headers[key] = val
        elif key == "transfer-encoding":
            # A5 round 6 (consistent with Rust A2): ANY second
            # Transfer-Encoding field is rejected — repeated field lines
            # combine as a list (RFC 9110 §5.2) and chunked may not be
            # applied twice (RFC 9112 §6.1), even when identical. The key
            # is lowercased above, so mixed-case names are caught too.
            if key in headers:
                raise HttpError("repeated transfer-encoding header")
            headers[key] = val
        else:
            headers[key] = val
    if "transfer-encoding" in headers and "content-length" in headers:
        raise HttpError("both transfer-encoding and content-length present")
    return status, headers, rest


def _read_exact(s, deadline, n, initial):
    """Read exactly n body bytes (initial already buffered). Reads are
    capped at the remaining need so the byte cap cannot be tripped by
    over-reading. Raises HttpError on premature EOF — an incomplete
    response is NEVER success (R5: delivery stays uncertain)."""
    buf = bytearray(initial)
    while len(buf) < n:
        remaining = n - len(buf)
        chunk = _tls_read(s, deadline, remaining if remaining < 256 else 256)
        if not chunk:
            raise HttpError("premature EOF: response body incomplete")
        buf += chunk
    return bytes(buf[:n])


def _read_chunked(s, deadline, initial):
    """Decode a chunked transfer body (R5). Returns the decoded body bytes.
    Raises HttpError on framing errors, premature EOF or cap overflow."""
    buf = bytearray(initial)
    body = bytearray()
    while True:
        # Chunk-size line (hex, optional extensions after ';').
        while True:
            data = bytes(buf)
            idx = data.find(b"\r\n")
            if idx >= 0:
                line = data[:idx].decode()
                buf = bytearray(data[idx + 2:])
                break
            if not _read_more(s, deadline, buf, MAX_HEADER_BYTES):
                raise HttpError("premature EOF in chunk header")
        # A5: strict unsigned hex chunk size (RFC 9112): 1+ HEXDIG
        # only, optional extensions after ';'. int(x, 16) would accept
        # signs and 0x prefixes — reject those explicitly.
        size_text = line.split(";")[0].strip()
        if not size_text or any(c not in "0123456789abcdefABCDEF" for c in size_text):
            raise HttpError("malformed chunk size")
        size = int(size_text, 16)
        if size == 0:
            # Consume optional trailers up to the terminating blank line.
            while True:
                data = bytes(buf)
                idx = data.find(b"\r\n")
                if idx >= 0:
                    line = data[:idx]
                    buf = bytearray(data[idx + 2:])
                    if line == b"":
                        return bytes(body)
                    continue
                if not _read_more(s, deadline, buf, MAX_HEADER_BYTES):
                    raise HttpError("premature EOF in chunk trailers")
        if len(body) + size > MAX_RESPONSE_BYTES:
            raise HttpError("response body exceeds byte cap")
        # Read exactly size bytes plus the CRLF terminator (never over-read).
        while len(buf) < size + 2:
            remaining = size + 2 - len(buf)
            chunk = _tls_read(s, deadline, remaining if remaining < 256 else 256)
            if not chunk:
                raise HttpError("premature EOF in chunk data")
            buf += chunk
        if bytes(buf[size:size + 2]) != b"\r\n":
            raise HttpError("malformed chunk terminator")
        body += buf[:size]
        buf = buf[size + 2:]


def _read_response(s, deadline):
    """Bounded HTTP/1.1 response reader (R5, A5). Returns (status, body_bytes).
    Handles Content-Length, chunked and close-delimited framing; rejects
    premature EOF, conflicting lengths, header lines without a colon,
    non-strict chunk sizes / Content-Length values and any
    Transfer-Encoding other than a sole "chunked" token; enforces the byte
    cap with an EOF probe at the limit. Raises HttpError on any framing
    error, cap overflow or deadline expiry.
    """
    status, headers, rest = _read_headers(s, deadline)
    # A5: exact token matching — only a sole "chunked" coding is
    # supported. Substring matches ("xchunked"), lists ("chunked, gzip")
    # and other codings are rejected instead of misparsed.
    te = headers.get("transfer-encoding")
    cl = headers.get("content-length")
    if te is not None:
        tokens = [t.strip().lower() for t in te.split(",")]
        if tokens != ["chunked"]:
            raise HttpError("unsupported transfer-encoding")
        body = _read_chunked(s, deadline, rest)
    elif cl is not None:
        # A5: strict unsigned decimal Content-Length (1+ DIGIT); int()
        # would accept signs.
        if not cl or any(c not in "0123456789" for c in cl):
            raise HttpError("malformed content-length")
        n = int(cl)
        if n > MAX_RESPONSE_BYTES:
            raise HttpError("response body exceeds byte cap")
        body = _read_exact(s, deadline, n, rest)
    else:
        # No framing information: read until close, bounded (R5). A body of
        # exactly MAX_RESPONSE_BYTES followed by clean EOF is accepted.
        buf = bytearray(rest)
        while _read_more(s, deadline, buf, MAX_RESPONSE_BYTES):
            pass
        body = bytes(buf)
    return status, body


# ---------------------------------------------------------------------------
# Strict JSON response validation (A5).
# MicroPython's ujson is a SUPERSET parser (modjson.c treats commas and
# colons as whitespace and does not verify bracket pairing) and ujson.loads
# keeps the LAST duplicate key, so {"ok":true,"o\u006b":false} would be
# accepted as ok:true. The validator below mirrors src/telegram_util.rs:
# the ENTIRE input must be valid JSON, the root must be an object, and
# EXACTLY ONE top-level key decoding to "ok" (escape sequences decoded)
# must hold a boolean. Returns True (accepted), False (explicit Telegram
# rejection) or None (malformed/ambiguous — untrustworthy).
# ---------------------------------------------------------------------------

_JSON_MAX_DEPTH = 32


def _json_key_is_ok(raw):
    """True when the JSON string token raw (including quotes) decodes to
    exactly "ok"; mirrors src/telegram_util.rs json_string_decodes_to_ok."""
    inner = raw[1:-1]
    target = b"ok"
    t = 0
    i = 0
    n = len(inner)
    while i < n:
        c = inner[i]
        if c == 0x5C:  # backslash
            i += 1
            if i >= n:
                return False
            e = inner[i]
            if e == 0x22:
                dec = 0x22
            elif e == 0x5C:
                dec = 0x5C
            elif e == 0x2F:
                dec = 0x2F
            elif e == 0x62:
                dec = 0x08
            elif e == 0x66:
                dec = 0x0C
            elif e == 0x6E:
                dec = 0x0A
            elif e == 0x72:
                dec = 0x0D
            elif e == 0x74:
                dec = 0x09
            elif e == 0x75:  # u
                if i + 4 >= n:
                    return False
                v = 0
                for k in range(1, 5):
                    h = inner[i + k]
                    if 48 <= h <= 57:
                        d = h - 48
                    elif 65 <= h <= 70:
                        d = h - 65 + 10
                    elif 97 <= h <= 102:
                        d = h - 97 + 10
                    else:
                        return False
                    v = v * 16 + d
                i += 4
                if v > 0x7F:
                    # Non-ASCII scalar (incl. surrogates) cannot be in "ok".
                    return False
                dec = v
            else:
                return False
        elif c >= 0x80:
            return False  # UTF-8 lead/continuation byte
        else:
            dec = c
        if t >= len(target) or dec != target[t]:
            return False
        t += 1
        i += 1
    return t == len(target)


class _StrictJson:
    """Strict JSON parser mirroring src/telegram_util.rs (A5). Tracks
    top-level keys decoding to "ok" while parsing the root object."""

    def __init__(self, data):
        self.b = data
        self.i = 0
        self.depth = 0
        self.ok_count = 0
        self.ok_value = None

    def peek(self):
        return self.b[self.i] if self.i < len(self.b) else -1

    def ws(self):
        while self.i < len(self.b) and self.b[self.i] in (32, 9, 13, 10):
            self.i += 1

    def expect(self, c):
        if self.peek() == c:
            self.i += 1
            return True
        return False

    def literal(self, s):
        if self.b[self.i:self.i + len(s)] == s:
            self.i += len(s)
            return True
        return False

    def parse_string(self):
        """Validate one string token; return (start, end) including the
        quotes, or None."""
        if not self.expect(0x22):  # "
            return None
        start = self.i - 1
        while self.i < len(self.b):
            c = self.b[self.i]
            if c == 0x22:  # "
                self.i += 1
                return (start, self.i)
            if c == 0x5C:  # backslash
                self.i += 1
                if self.i >= len(self.b):
                    return None
                e = self.b[self.i]
                self.i += 1
                if e in (0x22, 0x5C, 0x2F, 0x62, 0x66, 0x6E, 0x72, 0x74):
                    pass
                elif e == 0x75:  # u
                    for _ in range(4):
                        if self.i >= len(self.b):
                            return None
                        h = self.b[self.i]
                        if not (48 <= h <= 57 or 65 <= h <= 70 or 97 <= h <= 102):
                            return None
                        self.i += 1
                else:
                    return None
            elif c < 0x20:
                return None  # raw control character
            else:
                self.i += 1
        return None  # unterminated

    def parse_number(self):
        # -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
        if self.peek() == 0x2D:  # -
            self.i += 1
        c = self.peek()
        if c == 48:  # 0
            self.i += 1
        elif 49 <= c <= 57:
            self.i += 1
            while 48 <= self.peek() <= 57:
                self.i += 1
        else:
            return False
        if self.peek() == 0x2E:  # .
            self.i += 1
            if not 48 <= self.peek() <= 57:
                return False
            while 48 <= self.peek() <= 57:
                self.i += 1
        if self.peek() in (0x65, 0x45):  # e E
            self.i += 1
            if self.peek() in (0x2B, 0x2D):  # + -
                self.i += 1
            if not 48 <= self.peek() <= 57:
                return False
            while 48 <= self.peek() <= 57:
                self.i += 1
        return True

    def parse_value(self):
        """Return (kind, bool_value) or None on error. kind is one of
        "null", "bool", "num", "str", "arr", "obj"."""
        self.ws()
        c = self.peek()
        if c == 0x7B:  # {
            self.depth += 1
            if self.depth > _JSON_MAX_DEPTH:
                return None
            r = self.parse_object(False)
            self.depth -= 1
            return ("obj", None) if r else None
        if c == 0x5B:  # [
            self.depth += 1
            if self.depth > _JSON_MAX_DEPTH:
                return None
            r = self.parse_array()
            self.depth -= 1
            return ("arr", None) if r else None
        if c == 0x22:  # "
            return ("str", None) if self.parse_string() else None
        if c == 0x74:  # t
            return ("bool", True) if self.literal(b"true") else None
        if c == 0x66:  # f
            return ("bool", False) if self.literal(b"false") else None
        if c == 0x6E:  # n
            return ("null", None) if self.literal(b"null") else None
        if c == 0x2D or 48 <= c <= 57:
            return ("num", None) if self.parse_number() else None
        return None

    def parse_object(self, is_root):
        if not self.expect(0x7B):  # {
            return False
        self.ws()
        if self.peek() == 0x7D:  # }
            self.i += 1
            return True
        while True:
            self.ws()
            tok = self.parse_string()
            if tok is None:
                return False
            key = self.b[tok[0]:tok[1]]
            self.ws()
            if not self.expect(0x3A):  # :
                return False
            value = self.parse_value()
            if value is None:
                return False
            if is_root and _json_key_is_ok(key):
                self.ok_count += 1
                self.ok_value = value
            self.ws()
            c = self.peek()
            if c == 0x2C:  # ,
                self.i += 1
            elif c == 0x7D:  # }
                self.i += 1
                return True
            else:
                return False

    def parse_array(self):
        if not self.expect(0x5B):  # [
            return False
        self.ws()
        if self.peek() == 0x5D:  # ]
            self.i += 1
            return True
        while True:
            if self.parse_value() is None:
                return False
            self.ws()
            c = self.peek()
            if c == 0x2C:  # ,
                self.i += 1
            elif c == 0x5D:  # ]
                self.i += 1
                return True
            else:
                return False


def _valid_utf8(data):
    """Strict RFC 3629 §4 UTF-8 validator over the original bytes.
    Single pass, constant auxiliary memory, no decoded copy allocated.
    Returns True only when every sequence is a well-formed, shortest-form
    UTF-8 encoding of a Unicode scalar value (no surrogates, max U+10FFFF).

    A5 round 7: MicroPython v1.29.0's bytes.decode("utf-8") calls
    unicode_encoding_check (py/unicode.c), which only counts continuation
    bytes and omits the RFC 3629 §4 range restrictions — it accepts
    overlong forms (C0 80, E0 80 80, F0 80 80 80), surrogates (ED A0 80),
    values above U+10FFFF (F4 90 80 80) and F5-F7 lead bytes. CPython's
    decoder is stricter, so a host-only test of decode() masks the gap.
    This validator enforces the full RFC 3629 §4 table identically on
    CPython and the target runtime.
    """
    n = len(data)
    i = 0
    while i < n:
        c = data[i]
        if c < 0x80:
            # UTF8-1: %x00-7F
            i += 1
        elif c < 0xC2:
            # Stray continuation (80-BF) or overlong lead (C0/C1).
            return False
        elif c < 0xE0:
            # UTF8-2: %xC2-DF UTF8-tail
            if i + 1 >= n or not 0x80 <= data[i + 1] <= 0xBF:
                return False
            i += 2
        elif c < 0xF0:
            # UTF8-3: three bytes total.
            if i + 2 >= n:
                return False
            b1 = data[i + 1]
            b2 = data[i + 2]
            if c == 0xE0:
                # Overlong guard: second byte must be A0-BF.
                if not 0xA0 <= b1 <= 0xBF:
                    return False
            elif c == 0xED:
                # Surrogate guard: second byte must be 80-9F.
                if not 0x80 <= b1 <= 0x9F:
                    return False
            elif not 0x80 <= b1 <= 0xBF:
                return False
            if not 0x80 <= b2 <= 0xBF:
                return False
            i += 3
        elif c < 0xF5:
            # UTF8-4: %xF0-F4, four bytes total.
            if i + 3 >= n:
                return False
            b1 = data[i + 1]
            b2 = data[i + 2]
            b3 = data[i + 3]
            if c == 0xF0:
                # Overlong guard: second byte must be 90-BF.
                if not 0x90 <= b1 <= 0xBF:
                    return False
            elif c == 0xF4:
                # U+10FFFF cap: second byte must be 80-8F.
                if not 0x80 <= b1 <= 0x8F:
                    return False
            elif not 0x80 <= b1 <= 0xBF:
                return False
            if not 0x80 <= b2 <= 0xBF:
                return False
            if not 0x80 <= b3 <= 0xBF:
                return False
            i += 4
        else:
            # F5-FF lead bytes are not assigned in RFC 3629.
            return False
    return True


def _strict_ok(body):
    """Strict Telegram reply classification (A5). Returns True (ok:true),
    False (ok:false) or None (malformed/ambiguous)."""
    # A5 / RFC 8259 §8.1: the WHOLE body must be valid UTF-8.
    # The byte-level parser below advances over high bytes inside strings
    # without checking sequence structure, so validate up front with the
    # strict RFC 3629 §4 validator (not the target runtime's decoder).
    if not _valid_utf8(body):
        return None
    p = _StrictJson(body)
    p.ws()
    if p.peek() != 0x7B:  # root must be an object
        return None
    p.depth = 1
    if not p.parse_object(True):
        return None
    p.ws()
    if p.i != len(p.b):
        return None  # trailing garbage
    if p.ok_count != 1:
        # Missing, or duplicated (incl. escaped equivalents) ok key.
        return None
    kind, value = p.ok_value
    if kind != "bool":
        return None
    return value


def https_post_json(host, path, payload):
    """
    Minimal HTTPS POST with full certificate verification (C2), nonblocking
    bounded stream I/O (R6), UTF-8 byte-accurate request framing (R4) and a
    bounded HTTP/1.1 response reader (R5). Returns (status_code, ok_value)
    where ok_value is True (ok:true), False (ok:false) or None
    (malformed/ambiguous) from the strict validator (A5) — NOT ujson.loads,
    which is a superset parser with last-duplicate-wins keys. Raises
    HttpError/OSError on transport, TLS, framing or timeout errors. Never
    retries the POST.

    Deadline scoping (H2 round 3): the HTTPS_TIMEOUT_S budget starts when
    this function is entered. DNS is a SEPARATE phase: lwIP getaddrinfo()
    blocks until the lookup completes and cannot be interrupted, so it is
    bounded only by lwIP's internal resolver timeouts; the deadline is
    checked immediately after DNS returns, and every wait after that
    (connect, handshake, write, reads) is bounded by the remaining budget.
    A response is never accepted after the deadline (post-read check).
    """
    deadline = time.ticks_add(time.ticks_ms(), HTTPS_TIMEOUT_S * 1000)

    # R4: serialize once, count UTF-8 BYTES, and send exactly those bytes.
    body = ujson.dumps(payload).encode("utf-8")

    # --- Phase 1: DNS (separate, documented phase — see docstring) ---
    _check_deadline(deadline)
    addr = usocket.getaddrinfo(host, 443)[0][-1]  # R2: resolve before connect
    _check_deadline(deadline)

    # --- Phase 2: connect + TLS + HTTP, all bounded by the deadline ---
    sock = usocket.socket()
    try:
        # R6: nonblocking raw socket — the mbedTLS stream inherits this
        # mode through its I/O callbacks, which is what makes our bounded
        # retry loops enforceable.
        sock.setblocking(False)
        try:
            sock.connect(addr)
        except OSError as e:
            if _errno_of(e) != errno.EINPROGRESS:
                raise
        _wait_connect(sock, deadline)

        s = _tls_wrap(sock, host)  # R6: deferred handshake
        s.setblocking(False)
        try:
            head = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8")
            # The first write drives the deferred TLS handshake; both are
            # bounded by the deadline via _tls_write_all.
            _tls_write_all(s, deadline, head + body)
            status, resp_body = _read_response(s, deadline)
            # H2 round 3: never accept a response that arrived late.
            _check_deadline(deadline)
            # A5: strict validation (superset-parser and duplicate-key
            # safe) instead of ujson.loads.
            return status, _strict_ok(resp_body)
        finally:
            s.close()
    finally:
        sock.close()


def send_telegram_message(bot_token, chat_id, message):
    """
    Send a message via Telegram Bot API using verified HTTPS.

    Returns:
        True if message sent successfully, False otherwise
    """
    path = f"/bot{bot_token}/sendMessage"
    payload = {"chat_id": chat_id, "text": message}  # M3: ujson escapes properly

    try:
        print("Sending HTTPS POST request to Telegram...")
        status, data = https_post_json("api.telegram.org", path, payload)
        # H3: log the status only — never dump response bodies to the log.
        print(f"Telegram HTTP status: {status}")

        # M4 + A5: require a successful HTTP status AND exactly one
        # top-level ok:true from the strict validator.
        if status < 200 or status >= 300:
            print(f"Telegram HTTP error: {status}")
            return False
        if data is True:
            print("Telegram message accepted (ok:true)")
            return True
        print("Telegram rejected the message or returned malformed JSON")
        return False
    except HttpError:
        # R5/H2: framing failure, incomplete response or deadline expiry.
        # Delivery is UNCERTAIN — fixed log string, no exception message
        # (H3: messages can echo request data), and never auto-retry.
        print("Telegram response incomplete or request timed out - delivery uncertain")
        return False
    except Exception as e:
        # H2: timeouts/TLS failures land here. Log only the exception
        # type (H3: messages can echo request data).
        print(f"Failed to send Telegram message: {type(e).__name__}")
        return False


def main():
    """Main application logic."""
    error = False

    # Stage 1: Initialization complete
    print("Stage 1: Initialization complete")
    blink_n_times(1, DELAY_SHORT, DELAY_LONG)

    # Stage 2: Attempting WiFi connection
    print("Stage 2: Connecting to Wi-Fi...")
    blink_n_times(2, DELAY_SHORT, DELAY_LONG)

    if not connect_wifi(WIFI_SSID, WIFI_PASSWORD):
        error = True

    if not error:
        # Stage 3 means "IP acquired" in BOTH implementations (L2).
        print("Stage 3: Wi-Fi connected, IP acquired")
        blink_n_times(3, DELAY_SHORT, DELAY_LONG)

        # C2 round 3 + A1: certificate date validation needs a clock that
        # was actually SYNCHRONIZED — an RTC year alone cannot establish
        # that. The bundled ntptime.settime() validates nothing, so a
        # validated SNTP client (above) is used; without a successful
        # sync we fail safely and refuse to send.
        clock_ok = False
        try:
            clock_ok = sync_clock_via_sntp()
        except Exception as e:
            print(f"NTP sync failed ({type(e).__name__})")
        if not clock_ok:
            print("No trustworthy clock - refusing to send (TLS date checks would be unverifiable)")
            error = True
        else:
            # Stage 4: Send Telegram message
            print("Stage 4: Sending Telegram message...")
            if send_telegram_message(TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, TELEGRAM_MESSAGE):
                print("Telegram message sent!")
                blink_n_times(4, DELAY_SHORT, DELAY_LONG)
            else:
                print("Failed to send Telegram message")
                error = True

    # Final state
    if not error:
        print("Success! All stages completed.")
        success_blink()
    else:
        print("Error occurred during execution")
        error_blink()


if __name__ == "__main__":
    main()
