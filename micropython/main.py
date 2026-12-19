"""
WoofDuino MicroPython Implementation
Raspberry Pi Pico 2 W - WiFi Connected Telegram Notifier

This script:
1. Connects to WiFi (bounded deadline, explicit retries)
2. Obtains IP via DHCP
3. Syncs the RTC via NTP so TLS certificate dates can be verified
4. Sends a Telegram message via HTTPS with full certificate verification
5. Uses LED blinking patterns to indicate status
"""

import network
import time
import ujson
import usocket
import ussl
from machine import Pin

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

    Returns:
        True if connected successfully, False otherwise
    """
    wlan = network.WLAN(network.STA_IF)
    wlan.active(True)

    print(f"Connecting to WiFi: {ssid}")
    try:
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

            if retries < max_retries:
                retries += 1
                print(f"Connection attempt {retries}/{max_retries}...")
                wlan.connect(ssid, password)

            time.sleep(WIFI_RETRY_DELAY)

        # M5: final status check at the deadline before declaring failure.
        if wlan.isconnected():
            print("WiFi connected successfully!")
            print(f"IP Address: {wlan.ifconfig()[0]}")
            return True
    except Exception as e:
        print(f"WiFi error: {type(e).__name__}")

    # M5: stop the ongoing background connection attempt on terminal failure.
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


def https_post_json(host, path, payload):
    """
    Minimal HTTPS POST with full certificate verification (C2) and bounded
    reads (H2/M7). Returns (status_code, parsed_json_or_None).
    Raises on transport/TLS/timeout errors.
    """
    body = ujson.dumps(payload)  # M3: proper JSON escaping
    sock = usocket.socket()
    try:
        sock.settimeout(HTTPS_TIMEOUT_S)  # H2: bounded wait
        sock.connect((host, 443))
        s = _tls_wrap(sock, host)
        try:
            req = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
                f"{body}"
            )
            s.write(req)

            # Read response headers (bounded).
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = s.read(256)
                if not chunk:
                    break
                resp += chunk
                if len(resp) > 4096:
                    raise RuntimeError("response headers too large")
            head, _, rest = resp.partition(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            status = int(lines[0].split(b" ")[1])
            content_length = None
            for line in lines[1:]:
                if line.lower().startswith(b"content-length:"):
                    content_length = int(line.split(b":", 1)[1].strip())

            # Read body (bounded, M7).
            data = rest
            while content_length is None or len(data) < content_length:
                if len(data) > 4096:
                    raise RuntimeError("response body too large")
                chunk = s.read(256)
                if not chunk:
                    break
                data += chunk
            if content_length is not None:
                data = data[:content_length]

            parsed = None
            try:
                parsed = ujson.loads(data)  # M4: real JSON parsing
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
    except Exception as e:
        # H2: timeouts/TLS failures land here. Delivery after a POST timeout
        # is uncertain — we never auto-retry the POST. Log only the exception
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

        # C2: certificate date validation needs a correct RTC.
        try:
            import ntptime
            ntptime.settime()
            print("RTC synchronized via NTP")
        except Exception as e:
            print(f"NTP sync failed ({type(e).__name__}) - TLS date checks may fail")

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
