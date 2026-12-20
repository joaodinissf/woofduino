# Flashing MicroPython to Raspberry Pi Pico 2 W

This guide explains how to install MicroPython firmware and upload the WoofDuino script to your Raspberry Pi Pico 2 W.

## Step 1: Download MicroPython Firmware

1. Visit the official MicroPython downloads page: https://micropython.org/download/RPI_PICO2_W/
2. Download the latest stable `.uf2` firmware file for **Pico 2 W**
   - Look for files like `RPI_PICO2_W-YYYYMMDD-vX.XX.X.uf2`
   - Make sure it's for **Pico 2 W** (the wireless build with CYW43439 support — the plain Pico 2 image lacks WiFi)

## Step 2: Flash MicroPython Firmware

### Windows, macOS, and Linux:

1. **Enter bootloader mode:**
   - Disconnect the Pico 2 W from USB
   - Hold down the **BOOTSEL** button on the board
   - While holding BOOTSEL, connect the Pico to your computer via USB
   - Release the BOOTSEL button
   - The Pico will appear as a USB mass storage device named **RP2350**

2. **Copy firmware:**
   - Drag and drop the `.uf2` file onto the RP2350 drive
   - The Pico will automatically reboot after copying
   - The drive will disappear once complete

3. **Verify installation:**
   - The Pico is now running MicroPython!
   - You should see a new serial/COM port on your computer

## Step 3: Install Upload Tools

You have several options for uploading Python scripts:

### Option A: Thonny IDE (Recommended for Beginners)

**Installation:**

- **Windows:** Download from https://thonny.org/
- **macOS:** `brew install thonny` or download from website
- **Linux:** `sudo apt install thonny` (Ubuntu/Debian)

**Configuration:**
1. Open Thonny
2. Go to `Tools` > `Options` > `Interpreter`
3. Select "MicroPython (Raspberry Pi Pico)"
4. Select the correct COM/serial port
5. Click OK

### Option B: mpremote (Command Line Tool)

**Installation:**
```bash
pip install mpremote
```

**Usage** (device inspection only — file uploads are covered in Step 5, after configuration):
```bash
# List connected devices
mpremote connect list

# Access REPL
mpremote connect COM3 repl
```

*Note: Replace `COM3` with your actual port (Windows: COM3, Linux/Mac: /dev/ttyACM0)*

### Option C: ampy (Alternative Command Line Tool)

**Installation:**
```bash
pip install adafruit-ampy
```

**Usage** (device inspection only — file uploads are covered in Step 5, after configuration):
```bash
# List files on device
ampy --port COM3 ls
```

### Option D: rshell (Advanced Users)

**Installation:**
```bash
pip install rshell
```

**Usage** (device inspection only — file uploads are covered in Step 5, after configuration):
```bash
# Connect to device
rshell -p COM3

# Inside rshell:
ls /pyboard/
repl
```

## Step 4: Configure Your Credentials

**Mandatory:** `main.py` imports `config.py` at startup and aborts if it is missing. You must upload a complete `config.py` to the device before running `main.py` — copying only the abbreviated credential examples below will fail, because timing constants are also read from `config.py` when functions are defined.

1. **Create your config file from the template:**
   ```bash
   cp config.template.py config.py
   ```
2. **Fill in your credentials in `config.py` — keep every other line of the template unchanged:**
   - Update the WiFi credentials:
     ```python
     WIFI_SSID = "YourNetworkName"
     WIFI_PASSWORD = "YourPassword"
     ```
   - Update Telegram credentials:
     ```python
     TELEGRAM_BOT_TOKEN = "1234567890:ABCdefGHIjklMNOpqrsTUVwxyz"
     TELEGRAM_CHAT_ID = "123456789"
     ```
   - Preserve the remaining template settings (`TELEGRAM_MESSAGE`, `DELAY_SHORT`, `DELAY_LONG`, `ERROR_BLINK_DELAY`, `WIFI_RETRY_DELAY`, `MAX_WIFI_RETRIES`, `WIFI_CONNECT_TIMEOUT_MS`, `HTTPS_TIMEOUT_S`) — `main.py` imports all of them.
   - `config.py` is gitignored — never commit it. `main.py` imports credentials from it.

## Step 5: Upload the Script

**Three files must be uploaded before the first boot: `config.py`, `ca.der` and `main.py`** — `main.py` cannot start without `config.py`, and every Telegram send reads the root CA from `ca.der` (copy `certs/telegram_root_ca.der` from the repository root; from this directory it is `../certs/telegram_root_ca.der`). On an empty device, a missing `ca.der` makes every send fail even with valid credentials.

### Using Thonny:

1. Make sure you're connected to the Pico (bottom-right corner should show "MicroPython (Raspberry Pi Pico)")
2. Open `config.py`, click `File` > `Save as...`, choose "Raspberry Pi Pico", save as `config.py`
3. Upload the CA certificate: open `../certs/telegram_root_ca.der`, `File` > `Save as...`, "Raspberry Pi Pico", save as `ca.der` (binary file — if Thonny refuses to handle it, use the mpremote command below)
4. Repeat for `main.py`: open `main.py`, `File` > `Save as...`, "Raspberry Pi Pico", save as `main.py` (this will run automatically on boot)
5. Press the STOP button (if running) then RUN button to test
6. Or press Ctrl+D in the Shell to soft reset

### Using mpremote:

```bash
# Navigate to the micropython folder
cd micropython

# Upload all three files (all mandatory, in this order)
mpremote connect COM3 cp config.py :config.py
mpremote connect COM3 cp ../certs/telegram_root_ca.der :ca.der
mpremote connect COM3 cp main.py :main.py

# Reset the device to run
mpremote connect COM3 reset
```

### Using ampy:

```bash
# Upload all three files (all mandatory, in this order)
ampy --port COM3 put config.py
ampy --port COM3 put ../certs/telegram_root_ca.der ca.der
ampy --port COM3 put main.py

# Reset device (unplug and replug, or use REPL)
```

### Using rshell:

```bash
# From the micropython directory
rshell -p COM3

# Inside rshell — upload all three files (all mandatory, in this order)
cp config.py /pyboard/config.py
cp ../certs/telegram_root_ca.der /pyboard/ca.der
cp main.py /pyboard/main.py
ls /pyboard/
```

## Step 6: Run and Test

### Auto-run on Boot:
If you saved the file as `main.py` on the Pico, it will run automatically when powered on.

### Manual Run (via Thonny):
1. Open Thonny REPL
2. Type: `import main`
3. Press Enter
4. Then call the entry point: `main.main()`

(`import main` alone only defines the module — the `if __name__ == "__main__"` guard skips the entry point on import. Boot-time execution of an uploaded `main.py` is a separate path and runs automatically.)

### Manual Run (via mpremote):
```bash
mpremote connect COM3 run main.py
```

### Observe LED Status:
- Watch the onboard LED for status codes
- See README.md for LED pattern meanings

## Step 7: Monitor Output (Optional)

### Using Thonny:
- The Shell panel shows all `print()` output in real-time

### Using mpremote:
```bash
mpremote connect COM3 repl
```

### Using screen (Linux/macOS):
```bash
screen /dev/ttyACM0 115200
# Press Ctrl+D to soft reset and see output
# Exit with Ctrl+A then K
```

### Using PuTTY (Windows):
1. Open PuTTY
2. Select "Serial" connection type
3. Enter your COM port (e.g., COM3)
4. Set baud rate to 115200
5. Click "Open"

## Common Issues and Solutions

### Port Not Found
- **Windows:** Check Device Manager for COM port number
- **Linux:** Run `ls /dev/tty*` and look for `/dev/ttyACM0` or `/dev/ttyUSB0`
- **macOS:** Run `ls /dev/tty.*` and look for `/dev/tty.usbmodem*`
- **Permissions (Linux):** `sudo usermod -a -G dialout $USER` then log out/in

### RP2350 Drive Doesn't Appear
- Try a different USB cable (some are power-only)
- Try a different USB port
- Make sure you're holding BOOTSEL before connecting

### Script Doesn't Run on Boot
- Verify the file is named exactly `main.py` (lowercase, no extra spaces)
- Check for syntax errors: Connect via REPL and press Ctrl+D
- View errors in REPL/Thonny Shell

### Upload Fails
- Make sure no other program is using the serial port
- Close other terminal programs, Arduino IDE, etc.
- Try unplugging and reconnecting the Pico

### WiFi Doesn't Connect
- Verify your WiFi is 2.4GHz (Pico 2 W doesn't support 5GHz)
- Double-check SSID and password spelling
- Check the LED pattern (2 blinks means attempting connection)

## Finding Your COM Port

### Windows:
1. Open Device Manager
2. Expand "Ports (COM & LPT)"
3. Look for "USB Serial Device (COMx)"

### Linux:
```bash
ls /dev/ttyACM*
# or
dmesg | grep tty
```

### macOS:
```bash
ls /dev/tty.usbmodem*
```

## Quick Reference Commands

```bash
# Install tools
pip install mpremote thonny

# Flash firmware (drag .uf2 file while in BOOTSEL mode)

# Upload all three files (all mandatory)
mpremote connect COM3 cp config.py :config.py
mpremote connect COM3 cp ../certs/telegram_root_ca.der :ca.der
mpremote connect COM3 cp main.py :main.py

# View output
mpremote connect COM3 repl

# Soft reset (in REPL)
# Press Ctrl+D

# Hard reset
# Unplug and replug USB
```

## Next Steps

Once uploaded and running:
1. Watch the LED patterns to verify each stage
2. Check the serial output for detailed status
3. Verify you receive the Telegram message
4. Solid LED means success!

For troubleshooting specific errors, see the main README.md file.
