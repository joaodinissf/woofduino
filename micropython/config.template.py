"""
Configuration template for WoofDuino MicroPython

Copy this file to config.py and fill in your credentials.
main.py imports ALL settings below from config.py — keep every line when
copying (timing constants are evaluated when functions are defined).
config.py is gitignored: never commit it.
"""

# WiFi Configuration
WIFI_SSID = "YOUR_WIFI_SSID_HERE"
WIFI_PASSWORD = "YOUR_WIFI_PASSWORD_HERE"

# Telegram Configuration
TELEGRAM_BOT_TOKEN = "YOUR_BOT_TOKEN_HERE"
TELEGRAM_CHAT_ID = "YOUR_CHAT_ID_HERE"
TELEGRAM_MESSAGE = "PicoWoof!"

# Timing Configuration
DELAY_SHORT = 0.25          # Stage blink interval (seconds)
DELAY_LONG = 1.0            # Stage confirmation blink (seconds)
ERROR_BLINK_DELAY = 0.125   # Rapid error pattern (L1: ~4Hz, distinct from stage blinks)
WIFI_RETRY_DELAY = 2.0      # Pause between connect attempts (seconds)
MAX_WIFI_RETRIES = 5        # Bounded reconnect attempts within the deadline
WIFI_CONNECT_TIMEOUT_MS = 30000  # H2: overall WiFi connect deadline (ms)
HTTPS_TIMEOUT_S = 30        # H2: HTTPS socket timeout (seconds)
