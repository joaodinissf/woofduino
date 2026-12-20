"""
WoofDuino MicroPython Implementation
Raspberry Pi Pico 2 W - WiFi Connected Telegram Notifier

This script:
1. Connects to WiFi (bounded deadline, explicit retries)
2. Obtains IP via DHCP
3. Syncs the RTC via NTP so TLS certificate dates can be verified
   (fails safely — refuses to send — when no trustworthy clock exists)
4. Sends a Telegram message via HTTPS with full certificate verification
5. Uses LED blinking patterns to indicate status
"""

import network
import time
import ujson
import usocket
import ussl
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

# C2 round 2: an RTC year at or above this is treated as a plausible
# (previously synchronized) clock on a warm boot. The MicroPython epoch
# default (2021) and unset RTCs fall below it.
MIN_PLAUSIBLE_RTC_YEAR = 2024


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
    WLAN object exists; and every re-connect is preceded by the configured
    retry interval so connect() calls are never back-to-back.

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

            if time.ticks_diff(deadline, time.ticks_ms()) <= 0:
                break

            # Always wait the configured interval before re-issuing
            # connect() (M5 round 2: no back-to-back connect calls).
            time.sleep(WIFI_RETRY_DELAY)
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
    correct RTC (ntptime) for certificate date validation. Tries the modern
    SSLContext API first, then the legacy functional API.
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
        return ctx.wrap_socket(sock, server_hostname=host)
    except (AttributeError, TypeError):
        # Legacy ussl API (older MicroPython builds)
        return ussl.wrap_socket(
            sock, server_hostname=host, cert_reqs=ussl.CERT_REQUIRED, ca_certs=ca
        )


# ---------------------------------------------------------------------------
# Bounded HTTP/1.1 response reader (R5) with one monotonic deadline (H2 r2).
# ---------------------------------------------------------------------------

def _remaining_s(deadline):
    """Seconds remaining until the deadline (never negative)."""
    ms = time.ticks_diff(deadline, time.ticks_ms())
    return ms / 1000 if ms > 0 else 0


def _check_deadline(deadline):
    if time.ticks_diff(deadline, time.ticks_ms()) <= 0:
        raise HttpError("overall request deadline exceeded")


def _read_more(s, deadline, buf, limit):
    """Append one bounded read to buf. Enforces the byte cap BEFORE
    accepting the read and again after appending (R5), and bounds the
    operation by the remaining deadline (H2 round 2). Returns False on
    clean EOF, True otherwise. Raises HttpError on cap/deadline violations.
    """
    _check_deadline(deadline)
    if len(buf) >= limit:
        raise HttpError("response exceeds byte cap")
    s.settimeout(_remaining_s(deadline))
    chunk = s.read(256)
    if not chunk:
        return False
    buf += chunk
    if len(buf) > limit:
        raise HttpError("response exceeds byte cap")
    return True


def _read_headers(s, deadline):
    """Read response headers. Returns (status, headers_dict, rest_bytes)."""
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
    parts = lines[0].split(" ", 2)
    if len(parts) < 2:
        raise HttpError("malformed status line")
    try:
        status = int(parts[1])
    except ValueError:
        raise HttpError("malformed status code")
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    return status, headers, rest


def _read_exact(s, deadline, n, initial):
    """Read exactly n body bytes (initial already buffered). Reads are
    capped at the remaining need so the byte cap cannot be tripped by
    over-reading. Raises HttpError on premature EOF — an incomplete
    response is NEVER success (R5: delivery stays uncertain)."""
    buf = bytearray(initial)
    while len(buf) < n:
        _check_deadline(deadline)
        s.settimeout(_remaining_s(deadline))
        chunk = s.read(min(256, n - len(buf)))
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
        size = int(line.split(";")[0].strip(), 16)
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
            _check_deadline(deadline)
            s.settimeout(_remaining_s(deadline))
            chunk = s.read(min(256, size + 2 - len(buf)))
            if not chunk:
                raise HttpError("premature EOF in chunk data")
            buf += chunk
        if bytes(buf[size:size + 2]) != b"\r\n":
            raise HttpError("malformed chunk terminator")
        body += buf[:size]
        buf = buf[size + 2:]


def _read_response(s, deadline):
    """Bounded HTTP/1.1 response reader (R5). Returns (status, body_bytes).
    Handles Content-Length, chunked and close-delimited framing; rejects
    premature EOF; enforces the byte cap before accepting each read.
    Raises HttpError on any framing error, cap overflow or deadline expiry.
    """
    status, headers, rest = _read_headers(s, deadline)
    te = headers.get("transfer-encoding", "").lower()
    cl = headers.get("content-length")
    if "chunked" in te:
        body = _read_chunked(s, deadline, rest)
    elif cl is not None:
        try:
            n = int(cl)
        except ValueError:
            raise HttpError("malformed content-length")
        if n < 0 or n > MAX_RESPONSE_BYTES:
            raise HttpError("response body exceeds byte cap")
        body = _read_exact(s, deadline, n, rest)
    else:
        # No framing information: read until close, bounded (R5).
        buf = bytearray(rest)
        while _read_more(s, deadline, buf, MAX_RESPONSE_BYTES):
            pass
        body = bytes(buf)
    return status, body


def https_post_json(host, path, payload):
    """
    Minimal HTTPS POST with full certificate verification (C2), ONE monotonic
    deadline across DNS/connect/handshake/write/reads (H2 round 2), UTF-8
    byte-accurate request framing (R4) and a bounded HTTP/1.1 response reader
    (R5). Returns (status_code, parsed_json_or_None).
    Raises HttpError/OSError on transport, TLS, framing or timeout errors.
    """
    deadline = time.ticks_add(time.ticks_ms(), HTTPS_TIMEOUT_S * 1000)

    # R4: serialize once, count UTF-8 BYTES, and send exactly those bytes.
    body = ujson.dumps(payload).encode("utf-8")

    # R2: resolve the hostname to a numeric address before connecting —
    # lwIP's connect() only accepts numeric addresses and raises ValueError
    # on a hostname. DNS itself is not interruptible, so the deadline is
    # checked immediately after it returns and bounds everything after.
    _check_deadline(deadline)
    addr = usocket.getaddrinfo(host, 443)[0][-1]
    _check_deadline(deadline)

    sock = usocket.socket()
    try:
        sock.settimeout(_remaining_s(deadline))
        sock.connect(addr)
        _check_deadline(deadline)
        # Bound the TLS handshake by the remaining time as well.
        sock.settimeout(_remaining_s(deadline))
        s = _tls_wrap(sock, host)
        try:
            _check_deadline(deadline)
            head = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8")
            s.settimeout(_remaining_s(deadline))
            s.write(head + body)
            status, resp_body = _read_response(s, deadline)
            parsed = None
            try:
                parsed = ujson.loads(resp_body)
            except Exception:
                parsed = None
            return status, parsed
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

        # M4: require a successful HTTP status AND a top-level ok:true.
        if status < 200 or status >= 300:
            print(f"Telegram HTTP error: {status}")
            return False
        if data is not None and data.get("ok") is True:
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

        # C2 round 2: certificate date validation needs a TRUSTWORTHY clock.
        # Fail safely — refuse to send — when neither NTP nor a plausible
        # RTC time is available; sending with an unset clock would make the
        # certificate date checks meaningless.
        clock_ok = False
        try:
            import ntptime
            ntptime.settime()
            clock_ok = True
            print("RTC synchronized via NTP")
        except Exception as e:
            print(f"NTP sync failed ({type(e).__name__})")
        if not clock_ok:
            try:
                # Warm boot: the RTC may still hold a plausible time.
                clock_ok = RTC().datetime()[0] >= MIN_PLAUSIBLE_RTC_YEAR
            except Exception:
                clock_ok = False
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
