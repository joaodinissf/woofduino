"""
MAX4466 Microphone Monitor for Raspberry Pi Pico 2 W

Connections:
- MAX4466 VCC  -> Pico 3.3V (pin 36)
- MAX4466 GND  -> Pico GND (pin 38)
- MAX4466 OUT  -> Pico GPIO26/ADC0 (pin 31)

Run modes from the REPL (see main() help), e.g.:
    import microphone_test as m
    m.quick_test()
Or from a host with mpremote:
    mpremote cp microphone_test.py :microphone_test.py
    mpremote exec "import microphone_test as m; m.quick_test()"
"""

from machine import Pin, ADC
import time

# Setup ADC on GPIO26 (ADC0)
mic = ADC(Pin(26))

# Configuration
SAMPLE_WINDOW = 50  # Peak-to-peak sample window width in ms (samples read as fast as possible)
AVERAGING_SAMPLES = 100  # Number of samples for the separate averaging helper (L10: renamed)


def update_extrema(sample, lo, hi):
    """
    Update (min, max) extrema with one sample (H7).

    Both extrema initialize from the FIRST sample (None sentinel) and update
    independently — a new maximum no longer prevents the minimum from being
    set. Full-scale readings (65535) are valid samples and are included.

    Args:
        sample: ADC reading (0-65535)
        lo: Current minimum, or None if no sample seen yet
        hi: Current maximum, or None if no sample seen yet

    Returns:
        (lo, hi) tuple
    """
    if lo is None or sample < lo:
        lo = sample
    if hi is None or sample > hi:
        hi = sample
    return lo, hi


def read_sound_level():
    """
    Read sound level by measuring peak-to-peak amplitude over a sample window.
    Samples are read as fast as possible for SAMPLE_WINDOW ms (no fixed rate).
    Returns the amplitude value (0-65535 range), or 0 if no sample was read.
    """
    start_time = time.ticks_ms()
    lo = None
    hi = None

    # Collect data for the sample window
    while time.ticks_diff(time.ticks_ms(), start_time) < SAMPLE_WINDOW:
        lo, hi = update_extrema(mic.read_u16(), lo, hi)

    if lo is None:
        return 0
    return hi - lo


def read_average_level():
    """
    Read average sound level over multiple samples.
    Returns the average ADC reading.
    """
    total = 0
    for _ in range(AVERAGING_SAMPLES):
        total += mic.read_u16()
        time.sleep_ms(1)

    return total // AVERAGING_SAMPLES


def bar_ratio(level, max_value):
    """Clamped display ratio in [0.0, 1.0] (L8: bars can never exceed their
    configured width or 100%, whatever the raw reading)."""
    if max_value <= 0:
        return 0.0
    ratio = level / max_value
    if ratio < 0.0:
        return 0.0
    if ratio > 1.0:
        return 1.0
    return ratio


def display_level_bar(level, max_value=65535, bar_width=50):
    """
    Display a visual bar graph of the sound level.

    Args:
        level: Current sound level
        max_value: Value shown as 100% (ratio is clamped to [0, 1], L8)
        bar_width: Width of the bar in characters
    """
    ratio = bar_ratio(level, max_value)
    filled = int(ratio * bar_width)
    bar = '█' * filled + '░' * (bar_width - filled)
    percentage = ratio * 100
    return f"[{bar}] {percentage:.1f}% ({level})"


def calibrate_microphone(duration_ms=3000):
    """
    Calibrate the microphone by reading the baseline (quiet) level.

    Args:
        duration_ms: Duration of calibration in milliseconds (must be > 0, L9)

    Returns:
        Baseline DC offset value
    """
    if duration_ms <= 0:
        raise ValueError("duration_ms must be positive")

    print(f"Calibrating microphone for {duration_ms}ms...")
    print("Please keep quiet during calibration...")

    start_time = time.ticks_ms()
    total = 0
    count = 0

    while time.ticks_diff(time.ticks_ms(), start_time) < duration_ms:
        total += mic.read_u16()
        count += 1
        time.sleep_ms(10)

    if count == 0:
        raise ValueError("no samples collected during calibration")  # L9

    baseline = total // count
    print(f"Calibration complete. Baseline: {baseline}")
    return baseline


# Mode 1: Simple continuous monitoring
def monitor_continuous(samples=1000):
    """
    Monitor sound levels continuously and display raw readings.

    Args:
        samples: Number of samples to read (default 1000)
    """
    print(f"\n=== Continuous Sound Level Monitor ({samples} samples) ===\n")

    for i in range(samples):
        raw = mic.read_u16()
        voltage = (raw / 65535) * 3.3
        print(f"Sample {i+1:4d}: Raw={raw:5d}  Voltage={voltage:.3f}V")
        time.sleep_ms(100)

    print(f"\n{samples} samples complete")


# Mode 2: Threshold detection
def monitor_threshold(threshold=10000):
    """
    Monitor sound levels and trigger when threshold is exceeded.

    Args:
        threshold: Amplitude threshold for triggering
    """
    print(f"\n=== Threshold Monitor (Threshold: {threshold}) ===")
    print("Press Ctrl+C to stop\n")

    # L10: no unused 3s DC-baseline calibration here — thresholds are
    # peak-to-peak and should be calibrated from measured windows (M9).
    try:
        while True:
            level = read_sound_level()

            if level > threshold:
                print(f"SOUND DETECTED! Level: {level}")
                time.sleep(0.5)  # Debounce
            else:
                print(f"Monitoring... Current: {level}", end='\r')

            time.sleep_ms(50)
    except KeyboardInterrupt:
        print("\n\nMonitoring stopped")


# Mode 3: Statistics mode
def monitor_statistics(duration_seconds=10):
    """
    Collect statistics over a period of time.

    Args:
        duration_seconds: How long to collect data (must be > 0, L9)
    """
    if duration_seconds <= 0:
        raise ValueError("duration_seconds must be positive")  # L9

    print(f"\n=== Statistics Mode ({duration_seconds}s) ===\n")

    baseline = calibrate_microphone()

    start_time = time.ticks_ms()
    min_level = 65535
    max_level = 0
    total_level = 0
    count = 0

    print("\nCollecting data...")

    while time.ticks_diff(time.ticks_ms(), start_time) < (duration_seconds * 1000):
        level = read_sound_level()

        if level < min_level:
            min_level = level
        if level > max_level:
            max_level = level

        total_level += level
        count += 1

        # Display progress (L8: full ADC range, ratio clamped to [0, 1])
        elapsed = time.ticks_diff(time.ticks_ms(), start_time) // 1000
        bar = display_level_bar(level, max_value=65535, bar_width=30)
        print(f"[{elapsed}/{duration_seconds}s] {bar}", end='\r')

        time.sleep_ms(100)

    if count == 0:
        raise ValueError("no samples collected")  # L9: never divide by zero

    avg_level = total_level // count

    print("\n\n=== Results ===")
    print(f"Baseline:    {baseline}")
    print(f"Minimum:     {min_level}")
    print(f"Maximum:     {max_level}")
    print(f"Average:     {avg_level}")
    print(f"Range:       {max_level - min_level}")
    print(f"Samples:     {count}")


# Mode 4: Peak detector with LED feedback
def monitor_with_led():
    """Monitor sound and blink LED on loud sounds."""
    print("\n=== LED Feedback Mode ===")
    print("LED will light up on loud sounds")
    print("Press Ctrl+C to stop\n")

    # Use onboard LED
    led = Pin("LED", Pin.OUT)
    threshold = 10000

    # L10: no unused DC-baseline calibration in this mode either.
    try:
        while True:
            level = read_sound_level()

            if level > threshold:
                led.on()
                print(f"LOUD! {level}", end='\r')
            else:
                led.off()
                print(f"Quiet... {level}", end='\r')

            time.sleep_ms(50)
    except KeyboardInterrupt:
        led.off()
        print("\n\nMonitoring stopped")


# Quick test function
def quick_test():
    """Quick test to verify microphone connection."""
    print("\n=== Quick Test ===")
    print("Reading 20 samples...\n")

    for i in range(20):
        raw = mic.read_u16()
        voltage = (raw / 65535) * 3.3
        print(f"Sample {i+1:2d}: Raw={raw:5d}  Voltage={voltage:.3f}V")
        time.sleep(0.2)

    print("\nIf all values are 0 or 65535, check your connections!")
    # M9: at a 3.3V supply the MAX4466 biases at VCC/2 = 1.65V, which is
    # ~32768 on the 16-bit scale (board/reference variation applies).
    print("If values hover around 32768 (1.65V midpoint at 3.3V), the microphone is working!")


# Main function with argument support
def main(mode=None):
    """
    Main function to run microphone monitoring.

    Args:
        mode: Mode to run (test, continuous, threshold, stats, led)
              If None, displays help
    """
    import sys

    # Get mode from command line args if provided
    if mode is None and len(sys.argv) > 1:
        mode = sys.argv[1].lower()

    if mode == "test":
        quick_test()
    elif mode == "continuous":
        monitor_continuous()
    elif mode == "threshold":
        threshold = 10000
        if len(sys.argv) > 2:
            try:
                threshold = int(sys.argv[2])
            except ValueError:
                print(f"Invalid threshold value: {sys.argv[2]}, using default: 10000")
        monitor_threshold(threshold=threshold)
    elif mode == "stats":
        duration = 10
        if len(sys.argv) > 2:
            try:
                duration = int(sys.argv[2])
            except ValueError:
                print(f"Invalid duration value: {sys.argv[2]}, using default: 10")
        monitor_statistics(duration_seconds=duration)
    elif mode == "led":
        monitor_with_led()
    else:
        print("\n" + "="*50)
        print("   MAX4466 Microphone Monitor for Pico 2 W")
        print("="*50)
        print("\nUsage from the REPL:")
        print("  import microphone_test as m")
        print("  m.quick_test()")
        print("  m.monitor_continuous()")
        print("  m.monitor_threshold(10000)")
        print("  m.monitor_statistics(10)")
        print("  m.monitor_with_led()")
        print("\nOr via mpremote (L7: 'mpremote run' does not forward mode")
        print("arguments into device sys.argv — copy, then exec instead):")
        print("  mpremote cp microphone_test.py :microphone_test.py")
        print("  mpremote exec \"import microphone_test as m; m.quick_test()\"")
        print("  mpremote exec \"import microphone_test as m; m.monitor_statistics(10)\"")
        print("\nAvailable modes:")
        print("  test       - Quick test (20 raw readings)")
        print("  continuous - Raw readings (default 1000 samples)")
        print("  threshold  - Trigger on loud sounds (optional: threshold value)")
        print("  stats      - Collect statistics (optional: duration in seconds)")
        print("  led        - LED feedback on loud sounds")
        print("\n")


if __name__ == "__main__":
    main()
