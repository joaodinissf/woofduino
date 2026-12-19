"""
Configuration template for WoofDuino MicroPython

Copy this file to config.py and fill in your credentials.
The main.py script can be modified to import from config.py instead of hardcoded values.
"""

# WiFi Configuration
WIFI_SSID = "YOUR_WIFI_SSID_HERE"
WIFI_PASSWORD = "YOUR_WIFI_PASSWORD_HERE"

# Telegram Configuration
TELEGRAM_BOT_TOKEN = "YOUR_BOT_TOKEN_HERE"
TELEGRAM_CHAT_ID = "YOUR_CHAT_ID_HERE"
TELEGRAM_MESSAGE = "PicoWoof!"

# Timing Configuration (in seconds)
DELAY_SHORT = 0.25
DELAY_LONG = 1.0
WIFI_RETRY_DELAY = 2.0
MAX_WIFI_RETRIES = 5
