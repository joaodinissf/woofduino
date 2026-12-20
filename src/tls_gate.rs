//! Application-level TLS precondition (C2 fail-closed gate).
//!
//! When `TlsClock::now()` returns `None` the upstream WebPKI verifier
//! degrades certificate date checking: it substitutes the presented
//! chain's latest notBefore as "now", which makes notBefore checks
//! vacuous (demonstrated by the host test suite). The application
//! therefore refuses to start a TLS connection until the clock has
//! been synchronized. This module is the single production decision
//! point for that gate: `src/tls.rs` calls it before any network I/O,
//! and the host test suite exercises this exact file (via `#[path]`
//! include) to prove the gate cannot be bypassed by an unsynchronized
//! clock even though the verifier itself would accept a not-yet-valid
//! certificate.
//!
//! Pure and dependency-free so it is host-testable with plain rustc,
//! exactly like `src/ntp.rs` and `src/telegram_util.rs`.

/// Outcome of the application-level TLS precondition check.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum TlsPrecondition {
    /// Clock synchronized: a TLS connection may be attempted.
    Permitted,
    /// No trustworthy clock: refuse before any network I/O or credentials.
    RefusedNoTrustworthyClock,
}

/// The application-level TLS precondition (C2).
///
/// `clock_synchronized` is `crate::clock::is_synchronized()` in the
/// firmware. Unsynchronized means the verifier's date checking is
/// degraded (latest-notBefore substitution), so the application
/// refuses here instead.
pub fn check_tls_precondition(clock_synchronized: bool) -> TlsPrecondition {
    if clock_synchronized {
        TlsPrecondition::Permitted
    } else {
        TlsPrecondition::RefusedNoTrustworthyClock
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsynchronized_clock_refuses_tls() {
        assert_eq!(
            check_tls_precondition(false),
            TlsPrecondition::RefusedNoTrustworthyClock
        );
    }

    #[test]
    fn synchronized_clock_permits_tls() {
        assert_eq!(check_tls_precondition(true), TlsPrecondition::Permitted);
    }
}
