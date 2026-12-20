# TLS certificate verification host tests

Deterministic host-side tests for the WoofDuino production TLS
certificate verification path — evidence for review findings R1 (RSA
certificate-chain verification) and C2 (service identity + clock
trust) on PR #2.

**This crate is TEST ONLY.** It is not part of the firmware build: the
firmware root package has no workspace section and no dependency on
this crate, so `cargo build` at the repo root never compiles it. The
production firmware trusts only `certs/telegram_root_ca.der` and never
reads `fixtures/`.

## Running

```sh
cd host-tests/tls-cert-tests
CARGO_TARGET_DIR="$TEMP/tls-cert-tests-target" cargo test --offline
```

Requirements: the pinned git dependencies must already be in the local
cargo cache (they are — they are the exact firmware pins), and the
host target must be installed. No network, no Telegram, no real
credentials, no NTP, and no dependence on the host date: all times
come from the injectable `TestClock` and all certificates have fixed
validity dates.

Expected result: **35 passed; 0 failed** (33 tests in
`tests/cert_verification.rs` plus the 2 unit tests of the production
`src/tls_gate.rs`, which is included via `#[path]`).

## Architecture

The tests exercise the **actual production verifier**: the same
`embedded_tls::webpki::CertVerifier` type at the same pinned revision
(`b976b3c`), with the same `CERT_SIZE` (2048) and the same
`Aes128GcmSha256` cipher suite as `src/tls.rs`, driven directly through
its public `TlsVerifier` trait methods (`set_hostname_verification`,
`verify_certificate`, `verify_signature`). Chain building, SAN
matching, validity-date checks, EKU/basic-constraints enforcement and
RSA signature verification all run in the real production code
(rustls-webpki 0.103.x + the `rsa` crate), not in a reimplementation.

Deliberate differences from the firmware build, all justified:

- The `defmt` feature is off (it only changes logging statements; a
  host binary has no defmt global logger). Verification logic is
  identical.
- The clock is `TestClock`, an injectable deterministic clock
  implementing the same `TlsClock` trait as production `SyncedClock`.
  The verifier is generic over the clock; only the time source
  differs. `TlsClock::now()` takes no `self` (same shape as the
  production clock), so test state lives in a thread-local.
- Fixtures are synthetic RSA certificates with fixed dates under RFC
  2606 reserved domains (see `fixtures/README.md`).
- CertificateVerify signatures are produced at test time with the
  `rsa` crate and a fixed-seed deterministic RNG, so the whole suite
  is byte-for-byte reproducible.

### Host-link support (why `embassy-crypto-stub` is here)

On MSVC the linker includes a whole codegen-unit object when any
symbol from it is needed, so embassy-crypto's driver-module object
drags in references to every unitrait driver symbol (md5, sha1, aes,
chacha, p384, ...), not just the sha256 one the tests use. The
firmware target never sees this because rust-lld `--gc-sections`
discards the unreferenced impls. The dev-dependencies therefore
register:

- `embassy-crypto-rustcrypto` with only `embassy-crypto-sha256` — the
  REAL sha256 driver, same mechanism as the firmware;
- `embassy-crypto-stub` with every other driver — dependency-free
  panicking (`unreachable!()`) implementations that are never called
  on the certificate verification path (its features are empty cfgs;
  no crypto crates are pulled, so no dalek-family crate enters this
  graph — verified with `cargo tree`);
- `embassy-crypto-rand` — a real OS RNG for the rng unitrait symbol
  (the same crate embedded-tls's own host tests use).

## Coverage

### Positive cases (real production verifier)

| Test | Scenario |
|---|---|
| `valid_rsa_chain_trusted_root_matching_san_valid_dates` | Valid RSA chain, trusted root, correct intermediate, matching SAN, valid dates |
| `matching_san_with_different_common_name_is_accepted` | Matching SAN with an unrelated CN (SAN is authoritative) |
| `valid_at_representative_timestamps_within_validity` | Representative timestamps inside the validity interval |
| `success_after_earlier_failure_with_fresh_instance` | Successful verification after an earlier failed one (no state contamination) |
| `full_handshake_sequence_valid_certificate_verify` | Full verify_certificate + verify_signature sequence with a real PSS signature |

### Negative cases (real production verifier)

| Test | Scenario | Expected |
|---|---|---|
| `untrusted_root_ca_is_rejected` | Chain under an untrusted root | `InvalidCertificate` |
| `incorrect_root_ca_is_rejected` | Wrong root CA for the chain | `InvalidCertificate` |
| `missing_intermediate_is_rejected` | Required intermediate omitted | `InvalidCertificate` |
| `tampered_certificate_signature_is_rejected` | Tampered certificate bytes | `InvalidCertificate` |
| `truncated_certificate_is_rejected` | Malformed/truncated DER | `DecodeError`/`InvalidCertificate` |
| `empty_certificate_message_is_rejected` | Empty Certificate message | error |
| `incorrect_san_hostname_is_rejected` | Wrong SAN hostname | `InvalidCertificate` |
| `matching_common_name_with_mismatching_san_is_rejected` | CN matches, SAN does not | `InvalidCertificate` |
| `matching_common_name_with_no_san_is_rejected_no_cn_fallback` | CN matches, no SAN — no CN fallback (RFC 9525) | `InvalidCertificate` |
| `expired_leaf_is_rejected` | Expired leaf | `InvalidCertificate` |
| `not_yet_valid_leaf_is_rejected` | Not-yet-valid leaf | `InvalidCertificate` |
| `expired_intermediate_is_rejected` | Expired intermediate | `InvalidCertificate` |
| `not_yet_valid_intermediate_is_rejected` | Not-yet-valid intermediate | `InvalidCertificate` |
| `client_auth_only_eku_is_rejected` | clientAuth-only EKU | `InvalidCertificate` |
| `non_ca_issuer_basic_constraints_are_rejected` | CA:FALSE issuer in intermediate position | `InvalidCertificate` |
| `path_length_constraint_violation_is_rejected` | CA issued beneath a pathlen:0 CA | `InvalidCertificate` |
| `ca_certificate_presented_as_end_entity_is_rejected` | CA cert as end entity | error |
| `missing_hostname_is_refused` | No hostname set | `MissingServerName` |
| `validity_boundary_semantics` | Inclusive notBefore/notAfter; one second outside either end fails | mixed (asserted) |

### CertificateVerify cases (real production verifier)

| Test | Scenario |
|---|---|
| `tampered_certificate_verify_signature_is_rejected` | Tampered PSS signature |
| `certificate_verify_signed_by_wrong_key_is_rejected` | Signature by a different key |
| `unsupported_signature_scheme_is_rejected` | Scheme not enabled in the build |
| `rsa_pkcs1_certificate_verify_scheme_is_refused` | RSA-PKCS1 scheme refused for TLS 1.3 CertificateVerify (RFC 9846) |

### Clock trust and the application-level gate

| Test | What it establishes |
|---|---|
| `unsynchronized_clock_substitutes_latest_not_before` | Actual upstream behavior with `TlsClock::now() == None`: the verifier substitutes the latest notBefore of the presented chain as "now" — notBefore checks become vacuous (a not-yet-valid leaf is accepted at verifier level) while notAfter is still enforced against the substituted time |
| `unsynchronized_clock_cannot_authenticate_at_application_level` | With the REAL production gate file (`src/tls_gate.rs` via `#[path]`): the application refuses to start TLS with an unsynchronized clock, so the verifier-level degradation cannot result in application authentication |
| `tls_gate::tests::*` (2) | Unit tests of the production gate itself |

### Documented behaviors (not defects)

- `non_ca_trust_anchor_is_not_validated_documented` — per RFC 5280 the
  trust anchor's own extensions are never validated; a CA:FALSE
  certificate used directly as anchor is accepted. Production is
  unaffected (the pinned anchor is a genuine CA; anchor choice is a
  provisioning decision).
- `pathlen_semantics_documented` — pathlen on the anchor is never
  validated; pathlen:0 with only a non-CA leaf below is satisfied.
- `reused_instance_after_failure_behavior_is_documented` — verifier
  instance reuse behavior after a failed verification.

## Integration gaps (NOT exercised by these tests)

`src/tls.rs` cannot be compiled on the host (it depends on
embassy-net/embassy-time/static cells). The following are verified by
source inspection only and are called out as such in the PR thread
replies:

- A failed handshake returns before `HttpConnection` is constructed,
  so no HTTP request bytes are ever written on authentication
  failure.
- Credentials (bot token, chat id, message) exist only inside the POST
  request built after the handshake succeeds.
- There is exactly one send call and no retry loop, so a failed or
  uncertain delivery never triggers an automatic POST replay.
- No full TLS handshake (key exchange, record layer) is performed
  against a live peer; the CertificateVerify path is exercised
  directly through the verifier's public trait methods with a
  synthetic transcript hash.

Runtime peak heap/stack usage during handshakes and physical
cold-boot behavior (M2) remain pending hardware validation.

## Dependencies

All dev-dependencies; the lib target is an empty placeholder. Every
dependency is either the exact production pin or already in the
firmware graph and local cargo cache — no new downloads, and no
curve25519-dalek / curve25519-dalek-derive / ed25519-dalek / x25519
crate anywhere in this graph (verified with `cargo tree --offline`).
See `Cargo.toml` for per-dependency rationale.
