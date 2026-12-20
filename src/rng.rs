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
//! # Sharing model (A3)
//!
//! The TRNG peripheral is owned by a small explicit state machine
//! ([`crate::rng_state::RngState`]) held inside a
//! `critical_section::Mutex<RefCell<..>>`. Each use checks the peripheral out
//! (`take`) under a short critical section, generates randomness *outside*
//! the critical section, then returns it (`give_back`) under a fresh one.
//! This replaces the previous raw-pointer `UnsafeCell` access, which could
//! not detect use-before-init or reentrant use and could create aliasing
//! `&mut` references.
//!
//! Invariant violations (use before init, double init, reentrant use) are
//! rejected with [`RngError`] and never fall back to weaker randomness. The
//! `embassy-crypto` driver trait has no error channel, so the driver panics
//! on a violation: reaching that path is a firmware programming error, and
//! failing closed is preferable to emitting predictable key material.

use core::cell::RefCell;

use critical_section::Mutex;
use embassy_rp::peripherals::TRNG;
use embassy_rp::trng::Trng;

pub use crate::rng_state::RngError;
use crate::rng_state::RngState;

/// Ownership state of the shared TRNG. `Uninitialized` until [`init`] runs.
static TRNG_STATE: Mutex<RefCell<RngState<Trng<'static, TRNG>>>> =
    Mutex::new(RefCell::new(RngState::new()));

/// Install the TRNG. Call exactly once at startup, before any TLS or
/// clock-sync activity. A second call is rejected with
/// [`RngError::AlreadyInitialized`].
pub fn init(trng: Trng<'static, TRNG>) -> Result<(), RngError> {
    critical_section::with(|cs| TRNG_STATE.borrow_ref_mut(cs).init(trng))
}

/// Fill `buf` with hardware random bytes.
///
/// The peripheral is checked out and returned under short critical sections;
/// the (blocking) generation itself runs outside any critical section so no
/// interrupt latency is added. Errors are returned to the caller; no
/// fallback randomness is ever substituted.
pub fn fill_bytes(buf: &mut [u8]) -> Result<(), RngError> {
    let mut trng = critical_section::with(|cs| TRNG_STATE.borrow_ref_mut(cs).take())?;
    trng.blocking_fill_bytes(buf);
    critical_section::with(|cs| TRNG_STATE.borrow_ref_mut(cs).give_back(trng))
}

/// Draw a `u64` from the hardware TRNG (network stack seed).
pub fn next_u64() -> Result<u64, RngError> {
    let mut bytes = [0u8; 8];
    fill_bytes(&mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

struct Driver;

impl embassy_crypto::driver::Rng for Driver {
    fn fill_bytes(buf: &mut [u8]) {
        // The driver trait has no error channel. A violation here means the
        // firmware used the TRNG before init or reentrantly — a programming
        // error. Panic (fail closed) rather than emit fallback randomness.
        // Panic messages use core formatting, which panic-probe prints via
        // Display2Format in defmt builds and ignores otherwise.
        if let Err(e) = fill_bytes(buf) {
            panic!("TRNG invariant violated: {:?}", e);
        }
    }
}

embassy_crypto::rng_impl!(Driver);
