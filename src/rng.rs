//! `embassy-crypto` RNG driver served by the RP2350 hardware TRNG.
//!
//! The upstream embedded-tls draws all key-generation randomness through
//! `embassy_crypto::rng_fill_bytes`, resolved at link time to the driver
//! registered here (unitrait linker symbol). Every call draws fresh hardware
//! entropy, so every TLS connection — including connections following failed
//! handshakes — gets independent key material (preserves and strengthens
//! the C1 finding; no reused seed).
//!
//! We register our own driver instead of using embassy-rp's
//! `embassy-crypto-rng` feature because that feature only exists on the
//! embassy git master, and moving embassy-rp to git would fork the HAL away
//! from cyw43-pio 0.10.0's crates.io dependency (duplicate incompatible
//! peripheral types). See ADR-TLS-ARCHITECTURE.md section 2.
//!
//! # Safety
//!
//! The TRNG is stored in a static and accessed only through this driver.
//! The firmware accesses it single-tasked: `init` runs in `main()` before
//! any task can trigger a handshake or clock sync, no interrupt handler
//! touches the TRNG, and the executor runs the application as one task.
//! Concurrent access would require aliasing `&mut`, which this usage
//! excludes.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;

use embassy_rp::peripherals::TRNG;
use embassy_rp::trng::Trng;

struct SharedTrng(UnsafeCell<MaybeUninit<Trng<'static, TRNG>>>);

// SAFETY: see the module-level safety argument — single-tasked access only.
unsafe impl Sync for SharedTrng {}

static SHARED_TRNG: SharedTrng = SharedTrng(UnsafeCell::new(MaybeUninit::uninit()));

/// Store the TRNG for the driver. Call exactly once at startup, before any
/// TLS or clock-sync activity.
pub fn init(trng: Trng<'static, TRNG>) {
    // SAFETY: single-tasked init before any concurrent access exists.
    unsafe { (*SHARED_TRNG.0.get()).write(trng) };
}

/// Fill `buf` with hardware random bytes. Also used for the network stack
/// seed in `main()`.
pub fn fill_bytes(buf: &mut [u8]) {
    // SAFETY: single-tasked access, initialized in main() before any caller
    // can run (see module docs).
    let cell: *mut MaybeUninit<Trng<'static, TRNG>> = SHARED_TRNG.0.get();
    let trng: &mut Trng<'static, TRNG> = unsafe { &mut *(*cell).as_mut_ptr() };
    trng.blocking_fill_bytes(buf);
}

/// Draw a `u64` from the hardware TRNG (network stack seed).
pub fn next_u64() -> u64 {
    let mut bytes = [0u8; 8];
    fill_bytes(&mut bytes);
    u64::from_be_bytes(bytes)
}

struct Driver;

impl embassy_crypto::driver::Rng for Driver {
    fn fill_bytes(buf: &mut [u8]) {
        fill_bytes(buf);
    }
}

embassy_crypto::rng_impl!(Driver);
