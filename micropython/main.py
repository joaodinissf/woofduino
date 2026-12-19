"""
WoofDuino MicroPython Implementation
Raspberry Pi Pico 2 W - WiFi Connected Telegram Notifier

This script:
1. Connects to WiFi
2. Obtains IP via DHCP
3. Sends a Telegram message via HTTPS
4. Uses LED blinking patterns to indicate status
"""

import network
import time
import urequests
import ssl
from machine import Pin

# Import configuration
try:
    from config import *
except ImportError:
    print("ERROR: config.py not found!")
    print("Please copy config.template.py to config.py and fill in your credentials.")
    raise RuntimeError("config.py is required - see config.template.py for template")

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


def error_blink(delay=DELAY_LONG):
    """Rapid blinking to indicate error state."""
    while True:
        led.on()
        time.sleep(delay)
        led.off()
        time.sleep(delay)


def connect_wifi(ssid, password, max_retries=MAX_WIFI_RETRIES):
    """
    Connect to WiFi network with retries.

    Args:
        ssid: WiFi network name
        password: WiFi password
        max_retries: Maximum number of connection attempts

    Returns:
        True if connected successfully, False otherwise
    """
    wlan = network.WLAN(network.STA_IF)
    wlan.active(True)

    print(f"Connecting to WiFi: {ssid}")
    wlan.connect(ssid, password)

    retry_count = 0
    while retry_count < max_retries:
        if wlan.isconnected():
            print("WiFi connected successfully!")
            print(f"IP Address: {wlan.ifconfig()[0]}")
            print(f"Netmask: {wlan.ifconfig()[1]}")
            print(f"Gateway: {wlan.ifconfig()[2]}")
            print(f"DNS: {wlan.ifconfig()[3]}")
            return True

        print(f"Connection attempt {retry_count + 1}/{max_retries}...")
        time.sleep(WIFI_RETRY_DELAY)
        retry_count += 1

    print(f"Failed to connect after {max_retries} attempts")
    return False


def send_telegram_message(bot_token, chat_id, message):
    """
    Send a message via Telegram Bot API using HTTPS.

    Args:
        bot_token: Telegram bot API token
        chat_id: Telegram chat ID to send message to
        message: Message text to send

    Returns:
        True if message sent successfully, False otherwise
    """
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    headers = {
        'Content-Type': 'application/x-www-form-urlencoded'
    }

    data = f"chat_id={chat_id}&text={message}"

    try:
        print("Sending HTTPS POST request to Telegram...")
        response = urequests.post(url, data=data, headers=headers)

        print(f"Response status: {response.status_code}")
        response_text = response.text
        print(f"Response: {response_text}")

        response.close()

        # Check if response contains "ok":true
        if '"ok":true' in response_text:
            print("Telegram message sent successfully!")
            return True
        else:
            print("Telegram API returned error")
            return False

    except Exception as e:
        print(f"Failed to send Telegram message: {e}")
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
        # Stage 3: WiFi connected successfully
        print("Stage 3: Wi-Fi connected successfully!")
        blink_n_times(3, DELAY_SHORT, DELAY_LONG)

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
        # Success - LED stays on
        print("Success! All stages completed.")
        success_blink()
    else:
        # Error - Fast blinking
        print("Error occurred during execution")
        error_blink(DELAY_LONG)


if __name__ == "__main__":
    main()
