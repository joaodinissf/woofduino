//! Deterministic host-side tests for the WoofDuino production TLS
//! certificate verification path — evidence for review findings R1
//! (RSA chain verification) and C2 (identity + clock trust).
//!
//! # Architecture
//!
//! These tests exercise the **actual production verifier**: the same
//! `embedded_tls::webpki::CertVerifier` type, at the same pinned
//! revision (`b976b3c`), with the same `CERT_SIZE` (2048) and the same
//! `Aes128GcmSha256` cipher suite as `src/tls.rs`, driven directly
//! through its public `TlsVerifier` trait methods
//! (`set_hostname_verification`, `verify_certificate`,
//! `verify_signature`). Chain building, SAN matching, validity-date
//! checks, EKU/basic-constraints enforcement and RSA signature
//! verification all run in the real production code (rustls-webpki
//! 0.103.x + the `rsa` crate), not in a reimplementation.
//!
//! Differences from the firmware build, all documented and justified:
//!
//! - The `defmt` feature is off (it only changes logging statements;
//!   a host binary has no defmt global logger). Verification logic is
//!   identical.
//! - The clock is `TestClock`, an injectable deterministic clock
//!   implementing the same `TlsClock` trait as production `SyncedClock`.
//!   The verifier is generic over the clock; only the time source
//!   differs.
//! - Fixtures are synthetic RSA certificates with fixed dates under
//!   RFC 2606 reserved domains (see `fixtures/README.md`).
//!
//! # Application-level fail-closed gate
//!
//! The upstream verifier degrades date checking when
//! `TlsClock::now()` returns `None`: it substitutes the latest
//! notBefore of the presented chain as "now", which makes notBefore
//! checks vacuous (demonstrated by
//! `unsynchronized_clock_substitutes_latest_not_before` below).
//! The application-level enforcement lives in `src/tls_gate.rs` — the
//! exact production file, included below via `#[path]` — and is tested
//! here together with the verifier behavior so the distinction is
//! explicit: verifier-level date degradation does NOT permit
//! application authentication.
//!
//! # Structural guarantees verified by source inspection (not executed
//! here — the integration gap)
//!
//! `src/tls.rs` cannot be compiled on the host (it depends on
//! embassy-net/embassy-time/static cells). The following are therefore
//! verified by inspection, not by these tests, and are called out as
//! such in the PR thread replies:
//!
//! - A failed handshake returns before `HttpConnection` is constructed
//!   (the `tls.open(...)` error arm returns early in
//!   `send_telegram_message`), so no HTTP request bytes are ever
//!   written on authentication failure.
//! - Credentials (bot token, chat id, message) exist only inside the
//!   POST request built after the handshake succeeds.
//! - There is exactly one `conn.send(...)` call and no retry loop, so
//!   a failed or uncertain delivery never triggers an automatic POST
//!   replay.
//!
//! # Running
//!
//! ```sh
//! cd host-tests/tls-cert-tests
//! CARGO_TARGET_DIR="$TEMP/tls-cert-tests-target" cargo test --offline
//! ```
//!
//! No network, no Telegram, no real credentials, no NTP, and no
//! dependence on the host date: all times come from `TestClock` and all
//! certificates have fixed validity dates.

use std::cell::Cell;

use embedded_tls::embassy_crypto;
use embedded_tls::webpki::CertVerifier;
use embedded_tls::{
    Aes128GcmSha256, Certificate, CertificateEntryRef, CertificateRef, CertificateVerifyRef,
    SignatureScheme, TlsClock, TlsError, TlsVerifier,
};
use rsa::pkcs8::DecodePrivateKey;

// Link the SHA-256 embassy-crypto driver (unitrait linker symbols) so
// the transcript hasher works on the host — the same mechanism the
// firmware uses in src/main.rs.
use embassy_crypto_rustcrypto as _;

// Host-link support (see Cargo.toml): on MSVC the linker pulls in
// embassy-crypto's whole driver-module object, which references every
// unitrait driver symbol. The stub crate satisfies all of them except
// sha256 (real, above) with panicking implementations that are never
// called on the certificate verification path; embassy-crypto-rand
// provides a real OS RNG for the rng symbol. Both are linked explicitly
// so their registration objects are always included.
use embassy_crypto_rand as _;
use embassy_crypto_stub as _;

// The REAL production application-level gate (src/tls_gate.rs), included
// by path so these tests exercise the exact file the firmware compiles.
#[path = "../../../src/tls_gate.rs"]
mod tls_gate;
use tls_gate::{TlsPrecondition, check_tls_precondition};

// ---------------------------------------------------------------------------
// Fixtures: compile-time embedded, so tests do no runtime file I/O.
// All are synthetic TEST-ONLY material (see fixtures/README.md).
// ---------------------------------------------------------------------------

macro_rules! der {
    ($name:literal) => {{
        let b: &'static [u8] = include_bytes!(concat!("../fixtures/", $name, ".der"));
        b
    }};
}

macro_rules! key {
    ($name:literal) => {
        include_str!(concat!("../fixtures/", $name, ".key"))
    };
}

// ---------------------------------------------------------------------------
// Deterministic injectable clock.
//
// `TlsClock::now()` takes no `self` (same shape as the production
// `SyncedClock`, which reads a global anchor), so the test clock keeps
// its state in a thread-local: every cargo-test thread gets an isolated
// clock and tests never interfere with each other.
// ---------------------------------------------------------------------------

thread_local! {
    static NOW: Cell<Option<u64>> = const { Cell::new(None) };
}

struct TestClock;

impl TlsClock for TestClock {
    fn now() -> Option<u64> {
        NOW.with(|c| c.get())
    }
}

fn set_now(unix_seconds: Option<u64>) {
    NOW.with(|c| c.set(unix_seconds));
}

// Fixed verification times (Unix seconds), matching the fixed fixture
// validity dates. Verified with `date -u -d @<n>`.
const T_LEAF_NOT_BEFORE: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z (leaf_good notBefore)
const T_BEFORE_LEAF_NOT_BEFORE: u64 = 1_767_225_599; // 2025-12-31T23:59:59Z
const T_MID_2026: u64 = 1_782_864_000; // 2026-07-01T00:00:00Z
const T_MID_2027: u64 = 1_811_808_000; // 2027-06-01T00:00:00Z
const T_EXPIRED_INT_CHECK: u64 = 1_788_220_800; // 2026-09-01T00:00:00Z
const T_LEAF_NOT_AFTER: u64 = 1_830_297_600; // 2028-01-01T00:00:00Z (leaf_good notAfter)
const T_AFTER_LEAF_NOT_AFTER: u64 = 1_830_297_601; // 2028-01-01T00:00:01Z
const T_NYV_INT_CHECK: u64 = 1_843_430_400; // 2028-06-01T00:00:00Z

/// Exact production buffer size for the leaf certificate copy
/// (src/tls.rs `CERT_SIZE`).
const CERT_SIZE: usize = 2048;

type Verifier = CertVerifier<'static, Aes128GcmSha256, TestClock, CERT_SIZE>;

/// Synthetic handshake transcript bytes hashed into the verifier's
/// transcript hasher. Fixed content => fixed transcript hash => fully
/// deterministic CertificateVerify signatures.
const HANDSHAKE_BYTES: &[u8] = b"WoofDuino host-test synthetic handshake transcript v1";

fn verifier(root: &'static [u8]) -> Verifier {
    CertVerifier::new(Certificate::X509(root))
}

/// Builds the server Certificate message content the way the handshake
/// delivers it: leaf first, then intermediates (any order).
fn chain(entries: &[&'static [u8]]) -> CertificateRef<'static> {
    let mut c = CertificateRef::with_context(b"");
    for e in entries {
        c.add(CertificateEntryRef::X509(e)).unwrap();
    }
    c
}

fn transcript() -> embassy_crypto::Sha256 {
    let mut h = embassy_crypto::Sha256::new();
    h.update(HANDSHAKE_BYTES);
    h
}

/// Runs the production verifier's chain + name verification for `host`.
fn verify_chain(
    root: &'static [u8],
    entries: &[&'static [u8]],
    host: &str,
    now: Option<u64>,
) -> Result<(), TlsError> {
    set_now(now);
    let mut v = verifier(root);
    v.set_hostname_verification(host)?;
    v.verify_certificate(&transcript(), chain(entries))
}

/// Deterministic test RNG for RSASSA-PSS salt generation (rsa's
/// `sign_with_rng`). A fixed-seed xorshift64* — NOT cryptographically
/// secure, which is irrelevant here: these are test-only signatures
/// over synthetic transcripts, and determinism makes the whole suite
/// byte-for-byte reproducible. Avoids pulling the `getrandom` crate
/// into the test graph.
struct DeterministicRng(u64);

impl DeterministicRng {
    fn new() -> Self {
        Self(0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

impl rand_core::TryRng for DeterministicRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next_u64() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let mut chunks = dst.chunks_exact_mut(8);
        for c in &mut chunks {
            c.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let b = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&b[..rem.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for DeterministicRng {}

/// Signs the TLS 1.3 CertificateVerify content exactly as the verifier
/// reconstructs it: 64 x 0x20 || context || 0x00 || transcript hash,
/// RSASSA-PSS with salt length = digest length (32 for SHA-256) — the
/// same construction and parameters the production verifier checks.
/// The deterministic RNG makes the signature byte-for-byte reproducible.
fn sign_certificate_verify(key_pem: &str, transcript: &embassy_crypto::Sha256) -> Vec<u8> {
    use rsa::sha2::Digest;
    let hash = transcript.clone().finalize();
    let mut msg = vec![0x20u8; 64];
    msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    msg.extend_from_slice(&hash);
    let digest = rsa::sha2::Sha256::digest(&msg);
    let key = rsa::RsaPrivateKey::from_pkcs8_pem(key_pem).unwrap();
    key.sign_with_rng(
        &mut DeterministicRng::new(),
        rsa::Pss::<rsa::sha2::Sha256>::new(),
        &digest,
    )
    .unwrap()
}

/// Full verifier-level handshake sequence: chain + name, then the
/// CertificateVerify signature over the same transcript.
fn verify_handshake(
    root: &'static [u8],
    entries: &[&'static [u8]],
    host: &str,
    now: Option<u64>,
    key_pem: &str,
    scheme: SignatureScheme,
) -> Result<(), TlsError> {
    set_now(now);
    let t = transcript();
    let mut v = verifier(root);
    v.set_hostname_verification(host)?;
    v.verify_certificate(&t, chain(entries))?;
    let sig = sign_certificate_verify(key_pem, &t);
    v.verify_signature(CertificateVerifyRef {
        signature_scheme: scheme,
        signature: &sig,
    })
}

const ROOT: &[u8] = der!("root");
const INTERMEDIATE: &[u8] = der!("intermediate");
const LEAF_GOOD: &[u8] = der!("leaf_good");
const LEAF_GOOD_KEY: &str = key!("leaf_good");

// ===========================================================================
// Positive cases
// ===========================================================================

#[test]
fn valid_rsa_chain_trusted_root_matching_san_valid_dates() {
    // Required positive 1: valid RSA chain, trusted root, correct
    // intermediate, matching SAN hostname, valid dates.
    assert!(matches!(
        verify_chain(
            ROOT,
            &[LEAF_GOOD, INTERMEDIATE],
            "service.test",
            Some(T_MID_2026)
        ),
        Ok(())
    ));
}

#[test]
fn matching_san_with_different_common_name_is_accepted() {
    // Required positive 2: leaf_good has CN=unrelated.example but
    // SAN DNS:service.test; the SAN wins and the CN is irrelevant.
    assert!(matches!(
        verify_chain(
            ROOT,
            &[LEAF_GOOD, INTERMEDIATE],
            "service.test",
            Some(T_MID_2026)
        ),
        Ok(())
    ));
}

#[test]
fn valid_at_representative_timestamps_within_validity() {
    // Required positive 3: representative timestamps inside the
    // 2026-01-01..2028-01-01 validity interval.
    for now in [
        T_LEAF_NOT_BEFORE,
        T_MID_2026,
        T_MID_2027,
        T_LEAF_NOT_AFTER - 1,
    ] {
        assert!(
            matches!(
                verify_chain(ROOT, &[LEAF_GOOD, INTERMEDIATE], "service.test", Some(now)),
                Ok(())
            ),
            "expected acceptance at unix time {now}"
        );
    }
}

#[test]
fn success_after_earlier_failure_with_fresh_instance() {
    // Required positive 4: production constructs a fresh CertVerifier
    // per connection (src/tls.rs, inside send_telegram_message), so a
    // failed verification never contaminates the next connection.
    // First: a failure (wrong hostname).
    assert!(verify_chain(
        ROOT,
        &[LEAF_GOOD, INTERMEDIATE],
        "wrong.test",
        Some(T_MID_2026)
    )
    .is_err());
    // Then: a fresh instance (the production pattern) succeeds.
    assert!(matches!(
        verify_chain(
            ROOT,
            &[LEAF_GOOD, INTERMEDIATE],
            "service.test",
            Some(T_MID_2026)
        ),
        Ok(())
    ));
}

#[test]
fn full_handshake_sequence_valid_certificate_verify() {
    // Chain + name + a real RSA-PSS CertificateVerify signature over
    // the transcript, verified by the production verifier.
    assert!(matches!(
        verify_handshake(
            ROOT,
            &[LEAF_GOOD, INTERMEDIATE],
            "service.test",
            Some(T_MID_2026),
            LEAF_GOOD_KEY,
            SignatureScheme::RsaPssRsaeSha256,
        ),
        Ok(())
    ));
}

// ===========================================================================
// Negative cases — chain, name, dates, usage, constraints
// ===========================================================================

#[test]
fn untrusted_root_ca_is_rejected() {
    // Required negative 1: a chain anchored at an unknown root while
    // the verifier trusts the production test root.
    assert!(matches!(
        verify_chain(
            ROOT,
            &[der!("leaf_other"), der!("intermediate_other")],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn incorrect_root_ca_is_rejected() {
    // Required negative 2: the verifier trusts the WRONG root while the
    // server presents the good chain.
    assert!(matches!(
        verify_chain(
            der!("root_other"),
            &[LEAF_GOOD, INTERMEDIATE],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn missing_intermediate_is_rejected() {
    // Required negative 3: leaf presented without its intermediate.
    assert!(matches!(
        verify_chain(ROOT, &[LEAF_GOOD], "service.test", Some(T_MID_2026)),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn tampered_certificate_signature_is_rejected() {
    // Required negative 4a: flip the last byte of the leaf DER (inside
    // its signature value) — chain signature verification must fail.
    let mut tampered = LEAF_GOOD.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    // Leak to 'static for the test lifetime (test-only, bounded).
    let tampered: &'static [u8] = Box::leak(tampered.into_boxed_slice());
    assert!(matches!(
        verify_chain(
            ROOT,
            &[tampered, INTERMEDIATE],
            "service.test",
            Some(T_MID_2026)
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn truncated_certificate_is_rejected() {
    // Required negative 14: a truncated DER leaf fails parsing.
    let truncated: &'static [u8] = &LEAF_GOOD[..LEAF_GOOD.len() / 2];
    assert!(matches!(
        verify_chain(
            ROOT,
            &[truncated, INTERMEDIATE],
            "service.test",
            Some(T_MID_2026)
        ),
        Err(TlsError::DecodeError)
    ));
}

#[test]
fn empty_certificate_message_is_rejected() {
    // No entries at all: the end-entity extraction fails.
    assert!(matches!(
        verify_chain(ROOT, &[], "service.test", Some(T_MID_2026)),
        Err(TlsError::DecodeError)
    ));
}

#[test]
fn incorrect_san_hostname_is_rejected() {
    // Required negative 5: the leaf's SAN (other.test) does not match
    // the requested hostname (service.test).
    assert!(matches!(
        verify_chain(
            ROOT,
            &[der!("leaf_wrong_san"), INTERMEDIATE],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn matching_common_name_with_mismatching_san_is_rejected() {
    // Required negative 6: leaf_wrong_san has CN=service.test (matches
    // the hostname) but SAN DNS:other.test (does not). The SAN wins;
    // the matching CN must not rescue the certificate. (Same fixture
    // and call as the previous test — it simultaneously embodies both
    // required cases.)
    assert!(matches!(
        verify_chain(
            ROOT,
            &[der!("leaf_wrong_san"), INTERMEDIATE],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn matching_common_name_with_no_san_is_rejected_no_cn_fallback() {
    // Required negative 7: CN=service.test matches the hostname but the
    // certificate has no SAN extension. RFC 9525 / rustls-webpki have
    // no CN fallback, so this must fail.
    assert!(matches!(
        verify_chain(
            ROOT,
            &[der!("leaf_cn_only"), INTERMEDIATE],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn expired_leaf_is_rejected() {
    // Required negative 8: leaf validity 2020–2021, verified in 2026.
    assert!(matches!(
        verify_chain(
            ROOT,
            &[der!("leaf_expired"), INTERMEDIATE],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn not_yet_valid_leaf_is_rejected() {
    // Required negative 9: leaf validity 2030–2032, verified in 2026.
    assert!(matches!(
        verify_chain(
            ROOT,
            &[der!("leaf_not_yet_valid"), INTERMEDIATE],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn expired_intermediate_is_rejected() {
    // Required negative 10: at 2026-09-01 the leaf (2026-01..2026-12)
    // is inside its validity window but the intermediate
    // (2025-01..2026-06) is expired.
    assert!(matches!(
        verify_chain(
            ROOT,
            &[
                der!("leaf_via_expired_intermediate"),
                der!("intermediate_expired")
            ],
            "service.test",
            Some(T_EXPIRED_INT_CHECK),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn not_yet_valid_intermediate_is_rejected() {
    // Required negative 11: at 2028-06-01 the leaf (2028..2029) is
    // inside its validity window but the intermediate (2030..2036) is
    // not yet valid. The leaf was deliberately issued with a notBefore
    // earlier than its issuer's (see fixtures/generate.sh).
    assert!(matches!(
        verify_chain(
            ROOT,
            &[der!("leaf_via_nyv_intermediate"), der!("intermediate_nyv")],
            "service.test",
            Some(T_NYV_INT_CHECK),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn client_auth_only_eku_is_rejected() {
    // Required negative 12: the leaf has EKU clientAuth only; the
    // verifier requires serverAuth (verify_for_usage KeyUsage::server_auth).
    assert!(matches!(
        verify_chain(
            ROOT,
            &[der!("leaf_client_auth"), INTERMEDIATE],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn non_ca_issuer_basic_constraints_are_rejected() {
    // Required negative 13a: the issuing certificate has
    // basicConstraints CA:FALSE yet signed the leaf, and sits in the
    // INTERMEDIATE position under the trusted root. rustls-webpki
    // refuses the chain with EndEntityUsedAsCa (mapped to
    // InvalidCertificate by embedded-tls). The fixture's keyUsage
    // includes keyCertSign so the refusal can only come from
    // basicConstraints.
    assert!(matches!(
        verify_chain(
            ROOT,
            &[der!("leaf_via_int_ca_false"), der!("int_ca_false")],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn non_ca_trust_anchor_is_not_validated_documented() {
    // Documentation case (RFC-correct behavior, not a defect): per
    // RFC 5280 path validation the trust anchor's own extensions are
    // never validated — webpki extracts only subject, SPKI and name
    // constraints from it. A CA:FALSE certificate used directly as
    // the trust anchor is therefore accepted. Production is
    // unaffected: the pinned anchor (certs/telegram_root_ca.der) is
    // a genuine CA certificate, and anchor choice is a provisioning
    // decision that a network attacker does not control.
    assert!(matches!(
        verify_chain(
            der!("ca_false"),
            &[der!("leaf_via_ca_false"), der!("ca_false")],
            "service.test",
            Some(T_MID_2026),
        ),
        Ok(())
    ));
}

#[test]
fn path_length_constraint_violation_is_rejected() {
    // Bonus basic-constraints case: intermediate_pathlen0 has
    // pathlen:0, yet a second CA (int_pathlen_lower) was issued
    // beneath it, with a leaf under that CA. rustls-webpki counts
    // the CA certificates below a pathlen-constrained certificate
    // (sub_ca_count) and refuses with PathLenConstraintViolated
    // (mapped to InvalidCertificate by embedded-tls).
    assert!(matches!(
        verify_chain(
            der!("root_pathlen0"),
            &[
                der!("leaf_pathlen_violation"),
                der!("int_pathlen_lower"),
                der!("intermediate_pathlen0"),
            ],
            "service.test",
            Some(T_MID_2026),
        ),
        Err(TlsError::InvalidCertificate)
    ));
}

#[test]
fn pathlen_semantics_documented() {
    // Documentation cases (RFC-correct acceptances, not defects),
    // both demonstrated by this one chain:
    // 1. pathlen:0 on the TRUST ANCHOR (root_pathlen0) is never
    //    validated — anchors are exempt from extension checks (see
    //    non_ca_trust_anchor_is_not_validated_documented).
    // 2. pathlen:0 on an intermediate (intermediate_pathlen0) with
    //    only a non-CA leaf below it is legitimately satisfied:
    //    zero CA certificates follow it.
    assert!(matches!(
        verify_chain(
            der!("root_pathlen0"),
            &[der!("leaf_pathlen0"), der!("intermediate_pathlen0")],
            "service.test",
            Some(T_MID_2026),
        ),
        Ok(())
    ));
}

#[test]
fn ca_certificate_presented_as_end_entity_is_rejected() {
    // Bonus basic-constraints case: a CA certificate (the intermediate)
    // presented as the end entity must not be accepted as a server cert.
    let result = verify_chain(ROOT, &[INTERMEDIATE], "service.test", Some(T_MID_2026));
    assert!(
        result.is_err(),
        "CA-as-end-entity must be refused: {result:?}"
    );
}

#[test]
fn missing_hostname_is_refused() {
    // Hostname verification is mandatory: without
    // set_hostname_verification the verifier refuses with
    // MissingServerName before looking at the chain.
    set_now(Some(T_MID_2026));
    let mut v = verifier(ROOT);
    assert!(matches!(
        v.verify_certificate(&transcript(), chain(&[LEAF_GOOD, INTERMEDIATE])),
        Err(TlsError::MissingServerName)
    ));
}

// ===========================================================================
// Validity boundary cases (verifier semantics, observed and asserted)
// ===========================================================================

#[test]
fn validity_boundary_semantics() {
    // Required negative 16: behavior exactly at notBefore/notAfter.
    // rustls-webpki treats the validity interval as inclusive at both
    // ends; one second outside either end must fail.
    assert!(
        matches!(
            verify_chain(
                ROOT,
                &[LEAF_GOOD, INTERMEDIATE],
                "service.test",
                Some(T_LEAF_NOT_BEFORE)
            ),
            Ok(())
        ),
        "notBefore itself must be accepted (inclusive lower bound)"
    );
    assert!(
        matches!(
            verify_chain(
                ROOT,
                &[LEAF_GOOD, INTERMEDIATE],
                "service.test",
                Some(T_BEFORE_LEAF_NOT_BEFORE),
            ),
            Err(TlsError::InvalidCertificate)
        ),
        "one second before notBefore must be rejected"
    );
    assert!(
        matches!(
            verify_chain(
                ROOT,
                &[LEAF_GOOD, INTERMEDIATE],
                "service.test",
                Some(T_LEAF_NOT_AFTER)
            ),
            Ok(())
        ),
        "notAfter itself must be accepted (inclusive upper bound)"
    );
    assert!(
        matches!(
            verify_chain(
                ROOT,
                &[LEAF_GOOD, INTERMEDIATE],
                "service.test",
                Some(T_AFTER_LEAF_NOT_AFTER),
            ),
            Err(TlsError::InvalidCertificate)
        ),
        "one second after notAfter must be rejected"
    );
}

// ===========================================================================
// Clock trust: verifier-level date degradation vs application-level enforcement
// ===========================================================================

#[test]
fn unsynchronized_clock_substitutes_latest_not_before() {
    // Documents the ACTUAL upstream behavior precisely (embedded-tls
    // webpki.rs, pinned b976b3c): when TlsClock::now() returns None
    // the verifier does NOT skip date checks outright — it
    // substitutes the LATEST notBefore across the presented chain
    // (leaf + intermediates; the trust anchor is not included) as
    // "now". Two consequences, both demonstrated here:
    //
    // 1. notBefore checks become vacuous (the substituted now is >=
    //    every presented notBefore by construction, and the lower
    //    bound is inclusive), so a NOT-YET-VALID leaf is accepted at
    //    verifier level. This is the security-relevant degradation
    //    that makes the application-level gate (src/tls_gate.rs)
    //    mandatory.
    assert!(
        matches!(
            verify_chain(
                ROOT,
                &[der!("leaf_not_yet_valid"), INTERMEDIATE],
                "service.test",
                None
            ),
            Ok(())
        ),
        "verifier-level: None clock accepts a not-yet-valid leaf (latest-notBefore substitution)"
    );
    // 2. notAfter checks still run against the substituted time: the
    //    expired leaf (notAfter 2021) is refused because the
    //    intermediate's notBefore (2025) is later than its expiry.
    assert!(
        matches!(
            verify_chain(
                ROOT,
                &[der!("leaf_expired"), INTERMEDIATE],
                "service.test",
                None
            ),
            Err(TlsError::InvalidCertificate)
        ),
        "verifier-level: None clock still enforces notAfter against the substituted time"
    );
}

#[test]
fn unsynchronized_clock_cannot_authenticate_at_application_level() {
    // The fail-closed distinction, exercised with the REAL production
    // gate file (src/tls_gate.rs via #[path] include): even though the
    // verifier above accepts a not-yet-valid leaf with a None clock
    // (latest-notBefore substitution makes notBefore checks vacuous),
    // the application refuses to start TLS before any network I/O or
    // credentials when the clock is unsynchronized.
    assert!(
        matches!(
            check_tls_precondition(false),
            TlsPrecondition::RefusedNoTrustworthyClock
        ),
        "application must refuse TLS with an unsynchronized clock"
    );
    assert!(
        matches!(check_tls_precondition(true), TlsPrecondition::Permitted),
        "application permits TLS only with a synchronized clock"
    );

    // And the combined picture: verifier-level date degradation
    // (Ok — the substituted latest-notBefore time falls inside the
    // chain's validity), gate refuses (RefusedNoTrustworthyClock)
    // => no authentication.
    set_now(None);
    let verifier_result = verify_chain(ROOT, &[LEAF_GOOD, INTERMEDIATE], "service.test", None);
    assert!(matches!(verifier_result, Ok(())));
    assert!(matches!(
        check_tls_precondition(false),
        TlsPrecondition::RefusedNoTrustworthyClock
    ));
}

// ===========================================================================
// CertificateVerify signature cases
// ===========================================================================

#[test]
fn tampered_certificate_verify_signature_is_rejected() {
    // Required: incorrect TLS CertificateVerify signature.
    set_now(Some(T_MID_2026));
    let t = transcript();
    let mut v = verifier(ROOT);
    v.set_hostname_verification("service.test").unwrap();
    v.verify_certificate(&t, chain(&[LEAF_GOOD, INTERMEDIATE]))
        .unwrap();
    let mut sig = sign_certificate_verify(LEAF_GOOD_KEY, &t);
    let last = sig.len() - 1;
    sig[last] ^= 0x01;
    assert!(matches!(
        v.verify_signature(CertificateVerifyRef {
            signature_scheme: SignatureScheme::RsaPssRsaeSha256,
            signature: &sig,
        }),
        Err(TlsError::InvalidSignature)
    ));
}

#[test]
fn certificate_verify_signed_by_wrong_key_is_rejected() {
    // The intermediate's key signs; the leaf's public key must not verify.
    set_now(Some(T_MID_2026));
    let t = transcript();
    let mut v = verifier(ROOT);
    v.set_hostname_verification("service.test").unwrap();
    v.verify_certificate(&t, chain(&[LEAF_GOOD, INTERMEDIATE]))
        .unwrap();
    let sig = sign_certificate_verify(key!("intermediate"), &t);
    assert!(matches!(
        v.verify_signature(CertificateVerifyRef {
            signature_scheme: SignatureScheme::RsaPssRsaeSha256,
            signature: &sig,
        }),
        Err(TlsError::InvalidSignature)
    ));
}

#[test]
fn unsupported_signature_scheme_is_rejected() {
    // Required: unsupported signature algorithms. The production build
    // enables signature-rsa only, so an ECDSA scheme must be refused
    // with InvalidSignatureScheme before the signature is even examined.
    set_now(Some(T_MID_2026));
    let t = transcript();
    let mut v = verifier(ROOT);
    v.set_hostname_verification("service.test").unwrap();
    v.verify_certificate(&t, chain(&[LEAF_GOOD, INTERMEDIATE]))
        .unwrap();
    let sig = sign_certificate_verify(LEAF_GOOD_KEY, &t);
    assert!(matches!(
        v.verify_signature(CertificateVerifyRef {
            signature_scheme: SignatureScheme::EcdsaSecp256r1Sha256,
            signature: &sig,
        }),
        Err(TlsError::InvalidSignatureScheme)
    ));
}

#[test]
fn rsa_pkcs1_certificate_verify_scheme_is_refused() {
    // RFC 9846 section 4.3.3 (documented in the verifier source):
    // rsa_pkcs1 schemes are for signatures IN certificates, never for
    // CertificateVerify — the verifier refuses the scheme outright.
    set_now(Some(T_MID_2026));
    let t = transcript();
    let mut v = verifier(ROOT);
    v.set_hostname_verification("service.test").unwrap();
    v.verify_certificate(&t, chain(&[LEAF_GOOD, INTERMEDIATE]))
        .unwrap();
    let sig = sign_certificate_verify(LEAF_GOOD_KEY, &t);
    assert!(matches!(
        v.verify_signature(CertificateVerifyRef {
            signature_scheme: SignatureScheme::RsaPkcs1Sha256,
            signature: &sig,
        }),
        Err(TlsError::InvalidSignatureScheme)
    ));
}

// ===========================================================================
// State contamination / reuse behavior (documented)
// ===========================================================================

#[test]
fn reused_instance_after_failure_behavior_is_documented() {
    // Production never reuses a verifier after a failed verification
    // (fresh CertVerifier per connection, and open() aborts on error),
    // so this test only documents the observed reuse behavior rather
    // than asserting a guarantee the firmware does not rely on.
    set_now(Some(T_MID_2026));
    let mut v = verifier(ROOT);
    v.set_hostname_verification("wrong.test").unwrap();
    let first = v.verify_certificate(&transcript(), chain(&[LEAF_GOOD, INTERMEDIATE]));
    assert!(first.is_err());
    // Same instance, correct hostname now: set_hostname_verification
    // replaces the stored name, and a fresh transcript is provided.
    v.set_hostname_verification("service.test").unwrap();
    let second = v.verify_certificate(&transcript(), chain(&[LEAF_GOOD, INTERMEDIATE]));
    // Observed behavior at the pinned revision: the second verification
    // succeeds (failure did not poison the instance). Production still
    // uses a fresh instance per connection regardless.
    assert!(matches!(second, Ok(())));
}
