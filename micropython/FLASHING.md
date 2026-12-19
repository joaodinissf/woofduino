# Flashing MicroPython to Raspberry Pi Pico 2 W

This guide explains how to install MicroPython firmware and upload the WoofDuino script to your Raspberry Pi Pico 2 W.

## Step 1: Download MicroPython Firmware

1. Visit the official MicroPython downloads page: https://micropython.org/download/RPI_PICO2/
2. Download the latest stable `.uf2` firmware file for Pico 2
   - Look for files like `RPI_PICO2-YYYYMMDD-vX.XX.X.uf2`
   - Make sure it's for **Pico 2** (not Pico or Pico W)

## Step 2: Flash MicroPython Firmware

### Windows, macOS, and Linux:

1. **Enter bootloader mode:**
   - Disconnect the Pico 2 W from USB
   - Hold down the **BOOTSEL** button on the board
   - While holding BOOTSEL, connect the Pico to your computer via USB
   - Release the BOOTSEL button
   - The Pico will appear as a USB mass storage device named **RPI-RP2**

2. **Copy firmware:**
   - Drag and drop the `.uf2` file onto the RPI-RP2 drive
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

**Usage:**
```bash
# List connected devices
mpremote connect list

# Upload a file
mpremote connect COM3 cp main.py :main.py

# Run a script
mpremote connect COM3 run main.py

# Access REPL
mpremote connect COM3 repl
```

*Note: Replace `COM3` with your actual port (Windows: COM3, Linux/Mac: /dev/ttyACM0)*

### Option C: ampy (Alternative Command Line Tool)

**Installation:**
```bash
pip install adafruit-ampy
```

**Usage:**
```bash
# Upload a file
ampy --port COM3 put main.py

# List files on device
ampy --port COM3 ls

# Run a script (requires REPL connection)
ampy --port COM3 run main.py
```

### Option D: rshell (Advanced Users)

**Installation:**
```bash
pip install rshell
```

**Usage:**
```bash
# Connect to device
rshell -p COM3

# Inside rshell:
cp main.py /pyboard/
ls /pyboard/
repl
```

## Step 4: Configure Your Credentials

1. **Create your config file from the template:**
   ```bash
   cp config.template.py config.py
   ```
2. **Fill in your credentials in `config.py`:**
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
   - `config.py` is gitignored — never commit it. `main.py` imports credentials from it.

## Step 5: Upload the Script

### Using Thonny:

1. Open `main.py` in Thonny
2. Make sure you're connected to the Pico (bottom-right corner should show "MicroPython (Raspberry Pi Pico)")
3. Click `File` > `Save as...`
4. Choose "Raspberry Pi Pico"
5. Save as `main.py` (this will run automatically on boot)
6. Press the STOP button (if running) then RUN button to test
7. Or press Ctrl+D in the Shell to soft reset

### Using mpremote:

```bash
# Navigate to the micropython folder
cd micropython

# Upload the main script
mpremote connect COM3 cp main.py :main.py

# Optional: Upload config if you created one
mpremote connect COM3 cp config.py :config.py

# Reset the device to run
mpremote connect COM3 reset
```

### Using ampy:

```bash
# Upload the script
ampy --port COM3 put main.py

# Reset device (unplug and replug, or use REPL)
```

## Step 6: Run and Test

### Auto-run on Boot:
If you saved the file as `main.py` on the Pico, it will run automatically when powered on.

### Manual Run (via Thonny):
1. Open Thonny REPL
2. Type: `import main`
3. Press Enter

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

### RPI-RP2 Drive Doesn't Appear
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

# Upload script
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
