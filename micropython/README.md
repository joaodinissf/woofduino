# WoofDuino - MicroPython Implementation

This is the MicroPython equivalent of the Rust WoofDuino project for the Raspberry Pi Pico 2 W.

## Features

- Connects to WiFi network
- Obtains IP address via DHCP
- Sends notification message to Telegram via HTTPS
- Visual status feedback using onboard LED:
  - 1 blink: Initialization complete
  - 2 blinks: Attempting WiFi connection
  - 3 blinks: WiFi connected and IP address acquired (same meaning in the Rust version)
  - 4 blinks: Telegram message sent
  - Solid LED: Complete success
  - Rapid blinking (~4 Hz, 125 ms per transition): Error occurred

## Hardware Requirements

- Raspberry Pi Pico 2 W (with WiFi support via CYW43439)
- USB cable for power and programming

## Software Requirements

- MicroPython firmware for Raspberry Pi Pico 2 W
  - Download from: https://micropython.org/download/RPI_PICO2_W/ (wireless build with CYW43439 support)
  - Flash the `RPI_PICO2_W-*.uf2` file to your Pico 2 W

## Configuration

Before running, copy `config.template.py` to `config.py` and fill in your credentials. **Upload the complete `config.py` to the device — it is mandatory**: `main.py` imports it at startup and aborts if missing, and timing constants are read from it when functions are defined. Keep every template line (`TELEGRAM_MESSAGE`, `DELAY_SHORT`, `DELAY_LONG`, `ERROR_BLINK_DELAY`, `WIFI_RETRY_DELAY`, `MAX_WIFI_RETRIES`, `WIFI_CONNECT_TIMEOUT_MS`, `HTTPS_TIMEOUT_S`), not just the credentials below. `config.py` is gitignored — never commit it; `main.py` imports from it. **Also upload the root CA** `../certs/telegram_root_ca.der` as `ca.der` — every Telegram send reads it for TLS certificate verification:

```python
# WiFi Configuration
WIFI_SSID = "YOUR_WIFI_SSID"
WIFI_PASSWORD = "YOUR_WIFI_PASSWORD"

# Telegram Configuration
TELEGRAM_BOT_TOKEN = "YOUR_BOT_TOKEN"
TELEGRAM_CHAT_ID = "YOUR_CHAT_ID"
TELEGRAM_MESSAGE = "Your custom message"
```

### Getting Telegram Credentials

1. **Create a Telegram Bot:**
   - Message [@BotFather](https://t.me/BotFather) on Telegram
   - Send `/newbot` and follow the instructions
   - Copy the bot token provided

2. **Get Your Chat ID:**
   - Message [@userinfobot](https://t.me/userinfobot) on Telegram
   - Copy your chat ID

## Installation

1. **Flash MicroPython firmware:**
   - Hold the BOOTSEL button while connecting Pico 2 W to USB
   - Copy the MicroPython `.uf2` file to the RP2350 drive
   - The Pico will reboot automatically

2. **Upload all three files (all mandatory):** `config.py`, `ca.der` (the root CA from `../certs/telegram_root_ca.der`) and `main.py`
   - Use Thonny IDE, mpremote, or ampy to upload all three
   - With Thonny:
     - Open Thonny IDE
     - Select "MicroPython (Raspberry Pi Pico)" as interpreter
     - Open `config.py`, click "Save", choose "Raspberry Pi Pico", save as `config.py`
     - Upload `../certs/telegram_root_ca.der` as `ca.der` (binary — use mpremote if Thonny refuses)
     - Repeat for `main.py`, saving as `main.py`

3. **Run the script:**
   - The script will run automatically on boot if named `main.py`
   - Or run manually from Thonny/REPL: `import main` then `main.main()` (the `if __name__ == "__main__"` guard skips the entry point on plain import)

## Usage

### Using Thonny IDE

```python
# In the Thonny REPL:
import main
main.main()
```

### Using mpremote

```bash
# Upload all three files (all mandatory)
mpremote cp config.py :config.py
mpremote cp ../certs/telegram_root_ca.der :ca.der
mpremote cp main.py :main.py

# Run the script
mpremote run main.py
```

### Using ampy

```bash
# Upload all three files (all mandatory)
ampy --port COM3 put config.py
ampy --port COM3 put ../certs/telegram_root_ca.der ca.der
ampy --port COM3 put main.py

# Connect to REPL
# Press Ctrl+D to soft reset and run
```

## LED Status Codes

| Pattern | Meaning |
|---------|---------|
| 1 blink + long blink | Initialization complete |
| 2 blinks + long blink | Attempting WiFi connection |
| 3 blinks + long blink | WiFi connected, got IP address |
| 4 blinks + long blink | Telegram message sent successfully |
| Solid ON | All stages completed successfully |
| Rapid blinking (~4 Hz, 125 ms per transition) | Error occurred (WiFi or Telegram) |

## Troubleshooting

### WiFi Connection Issues
- Verify SSID and password are correct
- Ensure 2.4GHz WiFi network (Pico 2 W doesn't support 5GHz)
- Check if network is within range
- Some enterprise WiFi networks may not work

### Telegram Message Fails
- Verify bot token is correct
- Verify chat ID is correct
- Ensure bot was started (send `/start` to your bot)
- Check internet connectivity
- Try sending a test message to the bot first

### LED Not Working
- The onboard LED on Pico 2 W is connected via the WiFi chip
- Ensure WiFi is initialized (happens automatically in this script)

### Memory Issues
- MicroPython has limited heap space
- If you encounter memory errors, reduce buffer sizes or simplify code

## Differences from Rust Version

The MicroPython implementation provides the same functionality as the Rust version but with some differences:

1. **Async/Await:** Rust version uses async Embassy framework; MicroPython uses synchronous code
2. **Memory Management:** Rust has compile-time guarantees; MicroPython uses garbage collection
3. **Performance:** Rust version is faster and more efficient; MicroPython is easier to develop
4. **TLS Implementation:** Both use TLS/HTTPS but with different underlying libraries
5. **Error Handling:** Rust has compile-time error checking; MicroPython uses runtime exceptions
6. **Binary Size:** Rust produces smaller, optimized binaries; MicroPython requires full interpreter
7. **Development Cycle:** MicroPython allows live REPL testing; Rust requires compilation

## File Structure

```
micropython/
├── main.py              # Main application script (imports credentials from config.py)
├── config.template.py   # Copy to config.py and fill in your credentials
├── microphone_test.py   # MAX4466 microphone monitor test script
├── FLASHING.md          # Firmware flashing and upload guide
├── MICROPHONE_SETUP.md  # MAX4466 wiring and usage guide
└── README.md            # This file
```

## License

Same license as the parent WoofDuino project.

## References

- [MicroPython Documentation](https://docs.micropython.org/)
- [Raspberry Pi Pico Python SDK](https://datasheets.raspberrypi.com/pico/raspberry-pi-pico-python-sdk.pdf)
- [Telegram Bot API](https://core.telegram.org/bots/api)
