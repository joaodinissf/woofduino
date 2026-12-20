# MAX4466 Microphone Setup for Raspberry Pi Pico 2 W

## Hardware Connections

### Pinout

**MAX4466 Microphone → Pico 2 W:**

| MAX4466 Pin | Pico 2 W Pin | Pin Number | Description |
|-------------|--------------|------------|-------------|
| **VCC**     | **3.3V**     | Pin 36     | Power supply |
| **GND**     | **GND**      | Pin 38     | Ground |
| **OUT**     | **GPIO26**   | Pin 31     | Analog output (ADC0) |

### Physical Wiring

```
MAX4466 Breakout          Raspberry Pi Pico 2 W
┌──────────────┐          ┌────────────────────┐
│              │          │                    │
│    [MIC]     │          │                    │
│              │          │                    │
│   VCC ●──────┼──────────┼───● 3.3V (Pin 36) │
│   GND ●──────┼──────────┼───● GND  (Pin 38) │
│   OUT ●──────┼──────────┼───● GP26 (Pin 31) │
│              │          │        (ADC0)      │
└──────────────┘          └────────────────────┘
```

### Alternative ADC Pins

If GPIO26 is not available, you can use:
- **GPIO27** (ADC1) - Pin 32
- **GPIO28** (ADC2) - Pin 34

Just update the code: `mic = ADC(Pin(27))` or `mic = ADC(Pin(28))`

## MAX4466 Features

- **Microphone Type:** Electret condenser microphone
- **Frequency Range:** 20Hz - 20KHz
- **Amplifier:** MAX4466 op-amp optimized for microphone preamplification
- **Adjustable Gain:** 25x to 125x (via onboard potentiometer)
- **Supply Voltage:** 2.4V to 5.5V (3.3V is perfect)
- **Output:** Rail-to-rail analog output
- **DC Offset:** ~1.65V (VCC/2 with a 3.3V supply) - signal oscillates around this

## Adjusting Gain

The MAX4466 has a small **blue potentiometer** on the board:
- **Counterclockwise:** Lower gain (25x) - for loud environments
- **Clockwise:** Higher gain (125x) - for quiet sounds

**Recommended starting position:** Middle position (50x gain)

## Using the Test Scripts

### Quick Test (Verify Connection)

```bash
# From your computer, from the micropython directory:
# ('mpremote run' does not forward mode arguments into device sys.argv —
#  copy the file, then exec the function you want)
mpremote cp microphone_test.py :microphone_test.py
mpremote exec "import microphone_test as m; m.quick_test()"
```

Or via REPL:
```python
import microphone_test
microphone_test.quick_test()
```

**Expected results:**
- Raw values should hover around **32768** when quiet (the 1.65V VCC/2 midpoint at a 3.3V supply, on the 16-bit scale)
- Values should fluctuate when you make noise
- If stuck at 0 or 65535, check connections

Note: the exact midpoint varies with board, ADC reference and supply voltage — treat 32768 as nominal, not exact.

### Monitoring Modes

The `microphone_test.py` script includes several modes:

#### 1. Continuous Monitoring
Prints raw ADC and voltage readings (1,000 samples by default):
```python
import microphone_test
microphone_test.monitor_continuous()
```

#### 2. Threshold Detection
Triggers an alert when sound exceeds a threshold:
```python
import microphone_test
microphone_test.monitor_threshold(threshold=10000)
```

#### 3. Statistics Mode
Collects min/max/average over 10 seconds and displays the level bar:
```python
import microphone_test
microphone_test.monitor_statistics(duration_seconds=10)
```

#### 4. LED Feedback Mode
Blinks the onboard LED when loud sounds are detected:
```python
import microphone_test
microphone_test.monitor_with_led()
```

## Understanding the Values

### ADC Range
- **Bit Resolution:** 12-bit (0-4095 native)
- **MicroPython Range:** 0-65535 (scaled to 16-bit)
- **Voltage Range:** 0V - 3.3V

### Reading Interpretation

| ADC Value (16-bit) | Voltage | Meaning |
|-------------------|---------|---------|
| 0                 | 0.0V    | Minimum (problem if constant) |
| 32768             | 1.65V   | DC offset / quiet baseline (VCC/2 at 3.3V; varies by board and reference) |
| 65535             | 3.3V    | Maximum (problem if constant) |

A single midpoint reading cannot identify moderate sound — loudness is judged by peak-to-peak amplitude, not absolute values.

### Peak-to-Peak Amplitude

The scripts measure **peak-to-peak amplitude** over a sample window. Example ranges (calibrate thresholds from your own measured peak-to-peak windows — gain setting, mic placement and board variation shift these substantially):
- **Quiet room:** 500 - 2000
- **Normal speech:** 3000 - 8000
- **Loud sound/clap:** 10000 - 25000
- **Very loud:** 25000+

## Troubleshooting

### No Signal (Values Stuck at ~32768)
1. Check the gain pot - turn it clockwise to increase
2. Speak/clap loudly near the microphone
3. Verify the microphone isn't covered

### Values Always 0 or 65535
1. Check VCC connection (should be 3.3V)
2. Check GND connection
3. Check OUT connection to GPIO26
4. Verify MAX4466 is not damaged

### Noisy/Erratic Readings
1. Ensure good ground connection
2. Keep wires short
3. Move away from sources of electromagnetic interference
4. Reduce gain if it's too high

### Values Don't Change Much
1. Increase the gain using the potentiometer
2. Make sure you're making noise close to the mic
3. Check that the mic element isn't blocked

## Sample Code Snippets

### Basic Reading
```python
from machine import Pin, ADC
import time

mic = ADC(Pin(26))

while True:
    level = mic.read_u16()
    voltage = (level / 65535) * 3.3
    print(f"ADC: {level:5d}  Voltage: {voltage:.2f}V")
    time.sleep(0.1)
```

### Sound Detection
```python
from machine import Pin, ADC
import time

mic = ADC(Pin(26))
THRESHOLD = 10000

def read_sound_level():
    start = time.ticks_ms()
    signal_max = 0
    signal_min = 65535

    # Measure peak-to-peak over 50ms
    while time.ticks_diff(time.ticks_ms(), start) < 50:
        sample = mic.read_u16()
        if sample > signal_max:
            signal_max = sample
        if sample < signal_min:
            signal_min = sample

    return signal_max - signal_min

while True:
    level = read_sound_level()
    if level > THRESHOLD:
        print(f"Sound detected! Level: {level}")
    time.sleep(0.1)
```

### Average Level
```python
from machine import Pin, ADC
import time

mic = ADC(Pin(26))

def read_average(samples=100):
    total = 0
    for _ in range(samples):
        total += mic.read_u16()
        time.sleep_ms(1)
    return total // samples

while True:
    avg = read_average()
    print(f"Average level: {avg}")
    time.sleep(0.5)
```

## Advanced: Sound-Activated Telegram Alert

Integrate with the main WoofDuino script to send Telegram alerts on loud sounds:

```python
from machine import Pin, ADC
import time

mic = ADC(Pin(26))
SOUND_THRESHOLD = 15000

def detect_loud_sound():
    start = time.ticks_ms()
    signal_max = 0
    signal_min = 65535

    while time.ticks_diff(time.ticks_ms(), start) < 50:
        sample = mic.read_u16()
        if sample > signal_max:
            signal_max = sample
        if sample < signal_min:
            signal_min = sample

    return (signal_max - signal_min) > SOUND_THRESHOLD

# In your main loop:
if detect_loud_sound():
    send_telegram_message(TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, "Loud sound detected!")
    time.sleep(5)  # Debounce
```

## Technical Details

### Sampling
- The Pico's ADC can sample at up to 500kS/s (500,000 samples per second)
- The scripts read samples **as fast as possible** for a fixed 50 ms window (`SAMPLE_WINDOW`) — there is no fixed sample rate
- The separate averaging helper (`read_average_level`) takes 100 samples (`AVERAGING_SAMPLES`) at 1 ms intervals

### DC Offset
The MAX4466 outputs a DC-biased signal:
- **DC offset:** ~1.65V (VCC/2 with a 3.3V supply; exact value varies with board, ADC reference and supply)
- **Signal:** Oscillates above and below this offset
- **Range:** Typically 0.5V - 2.0V for normal sounds, but depends on gain and loudness

This is why we measure **peak-to-peak amplitude** rather than absolute values.

### Power Consumption
- **MAX4466:** ~24µA supply current (very low power!)
- **Microphone:** ~0.5mA
- **Total:** < 1mA

Perfect for battery-powered projects!

## Next Steps

1. **Connect the hardware** using the pinout above
2. **Run the quick test** to verify the connection
3. **Adjust the gain** to get good readings
4. **Choose a monitoring mode** that fits your needs
5. **Integrate** with your WoofDuino project!

## References

- [MAX4466 Datasheet](https://cdn-shop.adafruit.com/datasheets/MAX4465-MAX4469.pdf)
- [Adafruit MAX4466 Guide](https://learn.adafruit.com/adafruit-microphone-amplifier-breakout)
- [Pico ADC Documentation](https://docs.micropython.org/en/latest/library/machine.ADC.html)
