//! Optional diagnostic logging.
//!
//! The firmware builds with logging **disabled by default**: plain
//! `cargo build` / `cargo build --release` produce firmware with no defmt
//! code and no logging dependencies in the active dependency graph.
//! Diagnostic logging is opt-in via the top-level `defmt` cargo feature
//! (`cargo build --features defmt`), which also enables the defmt features
//! of the Embassy/reqwless/embedded-tls dependencies and the defmt RTT
//! transport. See CONFIG_SETUP.md.
//!
//! # How call sites get the macros
//!
//! `main.rs` declares `#[macro_use] mod logging;` **before** every module
//! that logs (keep it at the top of the module list). In a disabled build
//! that brings the no-op macros defined at the bottom of this file into
//! textual scope for the whole crate — `main.rs` itself and every module
//! declared after it (e.g. `tls.rs`). In an enabled build these macro
//! definitions are compiled out and each logging module instead adds:
//!
//! ```ignore
//! #[cfg(feature = "defmt")]
//! use defmt::*;
//! ```
//!
//! (a glob import — an explicit `use defmt::warn;` is ambiguous with the
//! builtin `#[warn]` attribute and does not compile). Either way the call
//! sites themselves are identical in both configurations: bare
//! `info!(...)` / `warn!(...)` / `unwrap!(...)` invocations.
//!
//! # Disabled-build semantics
//!
//! The disabled macros capture their arguments as raw token trees and
//! **discard** them: arguments are never evaluated, never formatted, never
//! resolved and generate no code. This is also why expressions that
//! reference `defmt::` paths (such as `defmt::Debug2Format(&e)`) may appear
//! inside log calls in BOTH configurations — in a disabled build those
//! tokens never reach name resolution.
//!
//! Consequences for call sites:
//!
//! - A variable used *only* inside log arguments is unused in a disabled
//!   build; bind it with an underscore prefix (e.g. `Ok(Err(_e))`) so
//!   neither configuration warns. The underscore binding remains usable in
//!   the enabled build.
//! - Types logged with `{:?}` derive defmt's `Format` only when logging is
//!   compiled in: `#[cfg_attr(feature = "defmt", derive(defmt::Format))]`.
//! - No essential side effect may live inside a log argument: in a
//!   disabled build the argument is never evaluated.
//!
//! # `unwrap!`
//!
//! With the feature, `unwrap!` is defmt's (panics with a defmt-formatted
//! message). Without it, the macro below keeps the same control flow — the
//! value passes through on `Ok`, an `Err` panics — but panics with a static
//! message instead of formatting the error, so no `Format` implementation
//! is required. It currently supports `Result` (the only use in this
//! crate).

// Disabled-build macros. Defined at module root (not inside a submodule)
// so that `#[macro_use] mod logging;` picks them up textually. An explicit
// re-export (`pub(crate) use warn;`) does not compile: `warn` is ambiguous
// with the builtin `#[warn]` attribute (E0659).
#[cfg(not(feature = "defmt"))]
macro_rules! info {
    ($($t:tt)*) => {{}};
}

#[cfg(not(feature = "defmt"))]
macro_rules! warn {
    ($($t:tt)*) => {{}};
}

/// Disabled-build `unwrap!`: identical control flow to defmt's, but the
/// error is never formatted (see the module documentation).
#[cfg(not(feature = "defmt"))]
macro_rules! unwrap {
    ($e:expr) => {
        match $e {
            ::core::result::Result::Ok(v) => v,
            ::core::result::Result::Err(_) => {
                ::core::panic!("unwrap! on Err (diagnostic logging is disabled)")
            }
        }
    };
}

#[cfg(all(test, not(feature = "defmt")))]
mod tests {
    // Textual scope: the macros defined above are visible here without
    // any import (an explicit `use super::warn;` would not compile — see
    // the module documentation).

    #[test]
    fn disabled_macros_discard_arguments_unevaluated_and_unresolved() {
        use core::sync::atomic::{AtomicBool, Ordering};
        static EVALUATED: AtomicBool = AtomicBool::new(false);

        // The first argument references the `defmt` crate, which does not
        // exist in this build: it compiles only because the disabled macros
        // discard their token trees before name resolution. The second
        // argument would set EVALUATED if it were ever evaluated — the
        // assertion below proves it is not.
        warn!(
            "join failed: {:?}",
            defmt::Debug2Format(&{
                EVALUATED.store(true, Ordering::Relaxed);
                42u8
            })
        );
        info!("stage {}", {
            EVALUATED.store(true, Ordering::Relaxed);
            7u8
        });
        assert!(
            !EVALUATED.load(Ordering::Relaxed),
            "log arguments were evaluated in a disabled build"
        );
    }

    #[test]
    fn disabled_unwrap_passes_ok_through() {
        let r: Result<u8, ()> = Ok(42);
        assert_eq!(unwrap!(r), 42);
    }

    #[test]
    #[should_panic(expected = "unwrap! on Err")]
    fn disabled_unwrap_panics_on_err() {
        let r: Result<u8, ()> = Err(());
        let _ = unwrap!(r);
    }
}
