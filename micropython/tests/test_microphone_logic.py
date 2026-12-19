"""
Host-side regression tests for the pure logic in microphone_test.py.

Run from the repo root with CPython (no MicroPython or hardware needed):
    python micropython/tests/test_microphone_logic.py

The `machine` and `time` modules are stubbed so microphone_test.py imports
on CPython. Only pure logic is tested here (extrema tracking, bar clamping,
duration validation) — ADC sampling itself needs hardware.
"""

import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

# --- Stub `machine` (Pin/ADC) -------------------------------------------
machine = types.ModuleType("machine")


class Pin:
    OUT = 1

    def __init__(self, *args, **kwargs):
        pass

    def on(self):
        pass

    def off(self):
        pass


class ADC:
    def __init__(self, pin):
        pass

    def read_u16(self):
        return 0


machine.Pin = Pin
machine.ADC = ADC
sys.modules["machine"] = machine

# --- Stub `time` (MicroPython ticks API) ---------------------------------
time_mod = types.ModuleType("time")
_now = [0]


def ticks_ms():
    return _now[0]


def ticks_add(a, b):
    return a + b


def ticks_diff(a, b):
    return a - b


def sleep_ms(ms):
    _now[0] += ms


def sleep(s):
    _now[0] += int(s * 1000)


time_mod.ticks_ms = ticks_ms
time_mod.ticks_add = ticks_add
time_mod.ticks_diff = ticks_diff
time_mod.sleep_ms = sleep_ms
time_mod.sleep = sleep
sys.modules["time"] = time_mod

import microphone_test as mt  # noqa: E402

FAILURES = []


def check(name, actual, expected):
    if actual != expected:
        FAILURES.append(f"{name}: expected {expected!r}, got {actual!r}")
        print(f"FAIL {name}: expected {expected!r}, got {actual!r}")
    else:
        print(f"ok   {name}")


def p2p_of(samples):
    """Drive the pure extrema helper over a sample sequence (H7)."""
    lo = hi = None
    for s in samples:
        lo, hi = mt.update_extrema(s, lo, hi)
    return 0 if lo is None else hi - lo


# H7: reviewer's regression table for peak-to-peak extrema tracking.
check("p2p [100]", p2p_of([100]), 0)
check("p2p [100, 200, 300]", p2p_of([100, 200, 300]), 200)
check("p2p [300, 200, 100]", p2p_of([300, 200, 100]), 200)
check("p2p [100, 300, 200]", p2p_of([100, 300, 200]), 200)
check("p2p [100, 100]", p2p_of([100, 100]), 0)
check("p2p [0, 65535]", p2p_of([0, 65535]), 65535)
check("p2p [65535, 65535]", p2p_of([65535, 65535]), 0)
check("p2p [0, 0]", p2p_of([0, 0]), 0)
check("p2p [] (empty)", p2p_of([]), 0)
check("p2p first-sample-is-max", p2p_of([500, 100, 200]), 400)
check("p2p first-sample-is-min", p2p_of([100, 900, 500]), 800)

# L8: bar ratio is clamped to [0, 1] whatever the raw reading.
check("bar_ratio 0", mt.bar_ratio(0, 30000), 0.0)
check("bar_ratio half", mt.bar_ratio(15000, 30000), 0.5)
check("bar_ratio 30000/30000", mt.bar_ratio(30000, 30000), 1.0)
check("bar_ratio 65535/30000 clamps", mt.bar_ratio(65535, 30000), 1.0)
check("bar_ratio negative clamps", mt.bar_ratio(-5, 30000), 0.0)
check("bar_ratio zero max", mt.bar_ratio(100, 0), 0.0)
bar = mt.display_level_bar(65535, max_value=30000, bar_width=30)
check("bar string width <= 30", len(bar.split("]")[0]) - 1 <= 30, True)
check("bar percentage <= 100", "%" in bar and "100.0%" in bar, True)

# L9: non-positive durations are rejected at the function boundary.
for fn, args in ((mt.monitor_statistics, (0,)), (mt.monitor_statistics, (-1,)),
                 (mt.calibrate_microphone, (0,)), (mt.calibrate_microphone, (-100,))):
    try:
        fn(*args)
        check(f"{fn.__name__}{args} raises", "no exception", "ValueError")
    except ValueError:
        check(f"{fn.__name__}{args} raises", "ValueError", "ValueError")
    except Exception as e:  # noqa: BLE001
        check(f"{fn.__name__}{args} raises", type(e).__name__, "ValueError")

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURE(S)")
    sys.exit(1)
print("ALL TESTS PASSED")
