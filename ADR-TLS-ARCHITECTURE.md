# ADR: TLS architecture remediation (R1 + C2)

**Software validation passed. Physical validation is pending.**
[Linux CI](https://github.com/joaodinissf/woofduino/actions/runs/50625286331)
passed the host suites and linked default debug and release firmware at
`9cac72a` with dummy settings. Earlier verification notes below describe
individual review rounds. Native Windows builds and optional diagnostic
builds remain on hold.

The hardware checklist in section 8 is tracked in
[R1, Rust TLS and memory](https://github.com/joaodinissf/woofduino/issues/3),
[C2, authentication and time checks](https://github.com/joaodinissf/woofduino/issues/4)
and [M2, radio cold starts](https://github.com/joaodinissf/woofduino/issues/5).

Date: 2026-12-20. Supersedes the reqwless-integrated TLS provider.

## 1. Selected architecture and rationale

The firmware keeps its Embassy/cyw43 network stack unchanged and takes
direct ownership of TLS connection establishment in `src/tls.rs`:

```
DNS (embassy-net DnsSocket) -> TCP (embassy-net TcpClient)
  -> embedded-tls TlsConnection (upstream git rev, WebPKI verifier,
     hardware TRNG randomness, SNTP-synchronized clock)
  -> on handshake success ONLY: reqwless HttpConnection::Plain(tls_stream)
  -> reqwless HTTP request/response processing (unchanged M7 classification)
```

- **reqwless 0.14.0 is retained for HTTP only** (`default-features = false`,
  no `embedded-tls` feature). Its public `HttpConnection::send(request,
  rx_buf)` accepts any `Read + Write` transport, so the already-authenticated
  TLS stream is wrapped in the `Plain` variant — the variant name is a label;
  the transport is encrypted and authenticated. reqwless's own
  `HttpClient::connect()` is not used, so its hardcoded `NoClock`/
  rustpki-CN-fallback provider and its `InsecureIgnoreDates` upstream
  behavior are out of the picture entirely.
- **No plaintext fallback exists**: the `HttpConnection` is constructed only
  after `TlsConnection::open()` returns `Ok(())`. Every TLS error returns
  before any HTTP byte is written, so application credentials (bot token,
  chat id, message) are never transmitted to an unauthenticated peer.
- **embedded-tls at pinned upstream rev `b976b3c`** provides the `webpki`
  verifier (rustls-webpki 0.103): chain building through intermediates,
  `KeyUsage::server_auth()`, validity dates against a caller-supplied clock,
  and `verify_is_valid_for_subject_name` — rustls-webpki matches DNS SANs
  per RFC 9525 and does **not** fall back to Common Name.
- **Randomness**: all TLS key generation draws from `embassy_crypto::
  rng_fill_bytes`, resolved at link time to a driver registered by this
  firmware (`src/rng.rs`) that serves the RP2350 hardware TRNG. Every
  connection — including connections after failed handshakes — gets fresh
  hardware entropy (preserves and strengthens C1; no reused 64-bit seed).
- **Cipher suite `Aes128GcmSha256`, key share P-256, RSA signature
  schemes**: verified live against api.telegram.org (2026-12-20) — the
  server accepts TLS_AES_128_GCM_SHA256 and P-256 (ECDH prime256v1), and
  its chain is all-RSA, so CertificateVerify negotiates RSA-PSS. Minimal
  driver set. P-256 was chosen over X25519 deliberately: the X25519 driver
  pulls in x25519-dalek/curve25519-dalek, the crate family under the open
  Kaspersky investigation (INC000018810208), while the P-256 driver uses
  the pure-Rust `p256` crate.

## 2. Alternatives considered

| Alternative | Verdict |
|---|---|
| reqwless 0.14 integrated TLS + `rsa` feature | Rejected: still `NoClock` (no date checks) and the rustpki verifier falls back to Common Name; fixes R1 only partially, leaves C2 open |
| Published embedded-tls 0.19.0 | Rejected: adds SAN handling but keeps the CN fallback; no WebPKI verifier; no clock interface |
| Move the whole Embassy stack to git rev `443643e` (upstream TRNG driver via embassy-rp `embassy-crypto-rng`) | Rejected: cyw43-pio 0.10.0 depends on **crates.io** embassy-rp 0.10.0; a git embassy-rp would fork the HAL and duplicate peripheral ownership types. Instead the firmware registers its own `embassy_crypto::driver::Rng` implementation bridging to the existing TRNG (`blocking_fill_bytes`) — no duplicate HAL versions |
| Full rustls on no_std | Rejected: requires alloc plus ring/aws-lc-rs (C toolchain, large flash cost) |
| Offer X25519 / X25519MLKEM768 key share | Rejected for now: the X25519 driver pulls x25519-dalek → curve25519-dalek, the crate family under the open Kaspersky investigation (INC000018810208). P-256 (pure-Rust `p256` crate) is used instead; the server accepts it (verified live). Revisit X25519 once the investigation closes, and ML-KEM hybrids when their driver cost is acceptable |
| Custom certificate validation | Rejected per task constraints: the maintained rustls-webpki verifier is used |

## 3. Dependency versions, revisions and features

Unchanged (crates.io): embassy-executor 0.10.0, embassy-time 0.5.2,
embassy-rp 0.10.0, embassy-net 0.9.1, cyw43 0.7.0 (no `defmt`),
cyw43-pio 0.10.0 (no `defmt`), defmt 1.2.0, static_cell 2.1.

Changed:
- `reqwless 0.14.0`: `default-features = false, features = ["defmt"]`
  (HTTP-only; the `embedded-tls` feature and with it embedded-tls 0.18
  leave the graph).
- `embedded-tls` git rev `b976b3cc59d40db5e69205a442ea007335e4f48e`,
  `default-features = false`, features `webpki`, `signature-rsa`,
  `key-share-p256`, `defmt`. No stable release provides the WebPKI
  verifier (crates.io max is 0.19.0, checked 2026-12-20), so the git pin
  is required; the rev is exact, never a floating branch.
- `embassy-crypto` git rev `443643e3291cad2b46d536b708bc2fc8fe2b17ab`
  (unpublished on crates.io — 0.0.0 placeholder) and
  `embassy-crypto-rustcrypto` at the same rev with features
  `embassy-crypto-sha256`, `embassy-crypto-hmac-sha256` (HKDF),
  `embassy-crypto-aes128-gcm`, `embassy-crypto-p256-ecdh` (P-256 key
  exchange; pure-Rust `p256` crate, no dalek family). Drivers register
  via unitrait linker symbols; a missing driver is a link error, not a
  runtime surprise.
- `embedded-alloc 0.7.0` (crates.io) — global allocator required by the
  `rsa` crate (pulled in by `signature-rsa`).
- Transitive: `rsa 0.10`, `rustls-webpki 0.103.16` (default-features =
  false: no std, no alloc, no ring), `rustls-pki-types 1.14`, `der 0.8`
  (the new embedded-tls enables der's `heapless` feature itself).
- **Removed**: the direct `der` dependency workaround — it existed for
  embedded-tls 0.18, which is no longer in the graph. Confirm with
  `cargo tree` on the first authorized build.
- `Cargo.lock` regeneration is pending the first authorized cargo
  invocation (resolution cannot be run while dependency compilation is
  paused); cargo will update it automatically on that build.

## 4. Certificate verification guarantees

Via `embedded_tls::webpki::CertVerifier<Aes128GcmSha256, SyncedClock,
2048>` (CERT_SIZE 2048; the live Telegram leaf measures 1863 bytes DER,
leaving renewal headroom):

- Chain verification against the pinned Go Daddy Root G2
  (`certs/telegram_root_ca.der`) with intermediate processing
  (rustls-webpki builds paths through up to six intermediates;
  embedded-tls accepts up to 16 chain entries).
- RSA chain signatures (PKCS#1 v1.5 SHA-256/384/512) and RSA-PSS
  CertificateVerify (SHA-256/384/512) — RFC 9846: PKCS#1 is refused for
  CertificateVerify.
- `KeyUsage::server_auth()` extended-key-usage validation.
- notBefore/notAfter checked against the synchronized clock
  (`UnixTime::since_unix_epoch`).
- DNS identity: SNI `api.telegram.org` sent; SAN matching via
  `verify_is_valid_for_subject_name` (RFC 9525; no CN fallback).
- Fail-closed: every verification error aborts the handshake; the HTTP
  layer is never reached. `TlsVerify::None`, `InsecureNoVerify`,
  `InsecureIgnoreDates`, `NoClock` and CN fallback are not used anywhere.
- No leaf-certificate pinning; the root CA pin is retained subject to
  current-chain verification (re-verify the live chain before relying on
  a rotation).

## 5. Clock trust assumptions

- After DHCP, `src/clock.rs` performs a **bounded SNTP sync** (up to 3
  attempts, 10 s each) against a DNS-resolved NTP server, then maintains
  Unix time from the Embassy monotonic clock for the rest of the boot.
- `SyncedClock` implements `TlsClock::now() -> Option<u64>`: `None` until
  synchronized. **TLS is refused before connecting when the clock is not
  synchronized** (`src/tls.rs` checks first), because when `now()` returns
  `None` the upstream WebPKI verifier degrades date checking: it
  substitutes the presented chain's latest notBefore as "now", which makes
  notBefore checks vacuous (a not-yet-valid certificate would be accepted
  at verifier level). This behavior is demonstrated empirically by the
  host test suite (`host-tests/tls-cert-tests`), which is also why the
  application-level gate (`src/tls_gate.rs`) is mandatory rather than
  optional.
- Response validation (`src/ntp.rs`, host-tested): server mode, stratum
  1..=15, originate-timestamp echo match (off-path spoof resistance),
  nonzero transmit timestamp, and plausibility bounds (year 2024..=2100).
- **Limitation**: SNTP is unauthenticated UDP. An on-path attacker can
  shift time within certificate validity windows; the plausibility bounds
  limit but do not eliminate this. Authenticated time (NTS) or provisioned
  time would be required for a stronger guarantee; for this device's threat
  model (credential theft / impersonation of Telegram) the residual risk is
  accepted and documented. This matches the MicroPython implementation,
  which also uses unauthenticated SNTP (a validated client in `main.py`,
  mirroring `src/ntp.rs`/`src/clock.rs`: full 64-bit originate nonce echo,
  source-endpoint check, mode/stratum/LI/version validation, 2024..2100
  plausibility window with 2036 era rollover) and refuses to send
  without a sync.

## 6. Heap, stack and flash implications

- Heap: `embedded-alloc` LLFF pool over a **statically reserved 32 KiB
  array** in .bss (initial experimental budget per task; size to be
  established by measurement). No linker-script changes: the array is part
  of .bss, so the existing `__sheap`/`_stack_end` boundary symbols and the
  M1 asserts remain correct automatically. Initialized at the top of
  `main()` before any allocation can occur. Allocation failure behavior:
  the `rsa` crate aborts on OOM (alloc error handler = default); treat any
  handshake-time allocation failure as a failed connection (fail-closed).
- Stack: the verifier carries an inline 2048-byte leaf-certificate buffer
  and the handshake state lives on the task stack; peak stack usage during
  handshakes must be measured on the first authorized build (pending).
- Static: TLS record buffers unchanged (2 x 16,640 bytes); HTTP rx/body
  buffers unchanged (4096 each).
- Flash: RSA + SHA-2 + X25519 + AES-GCM software drivers add an estimated
  tens of KiB; measure on the first authorized build (2 MiB flash region,
  ample headroom expected).
- Repeated connections: the verifier and connection are reconstructed per
  connection; the heap pool is fixed-size, so leaks would surface as
  allocation failures — to be checked with repeated-connection tests on
  hardware (pending).

## 7. Tests performed and actual results

Executed (host-side, deterministic — no network, credentials, NTP or
host-date dependence):

- **Deterministic TLS certificate verification suite**
  (`host-tests/tls-cert-tests`, 35/35 passing): drives the actual
  production verifier (`embedded_tls::webpki::CertVerifier` at the
  pinned revision, same `CERT_SIZE` and cipher suite as `src/tls.rs`)
  through its public `TlsVerifier` methods with synthetic RSA fixtures
  (fixed dates, RFC 2606 hostnames) and an injectable clock. Coverage:
  valid chain, SAN-over-CN, representative timestamps,
  success-after-failure; untrusted and wrong roots, missing
  intermediate, tampered and truncated certificates, wrong SAN,
  CN-match with SAN-mismatch and with no SAN (no CN fallback), expired
  and not-yet-valid leaf and intermediate, clientAuth-only EKU,
  CA:FALSE issuer, pathLen violation, CA-as-end-entity, missing
  hostname, validity boundary semantics; CertificateVerify
  tampered/wrong-key/unsupported-scheme/RSA-PKCS1 cases; and the
  clock-trust pair proving the verifier's None-clock behavior
  (latest-notBefore substitution — notBefore checks become vacuous)
  versus the application-level gate (`src/tls_gate.rs`, included via
  `#[path]`). See `host-tests/tls-cert-tests/README.md` for the full
  matrix, fixture provenance and the documented integration gaps.
- Standalone `rustc --test` suites: `src/ntp.rs` 22/22,
  `src/telegram_util.rs` 12/12, `config_validate.rs` 18/18,
  `src/tls_gate.rs` 2/2.
- MicroPython host suites: main logic 69/69, microphone 23/23.
- Live server probes (openssl s_client, 2026-12-20): cipher
  TLS_AES_128_GCM_SHA256 accepted; groups X25519 and P-256 accepted;
  default negotiation X25519MLKEM768 + TLS_AES_256_GCM_SHA384; leaf
  certificate 1863 bytes DER; chain all-RSA.
- ARM firmware builds re-verified after the gate extraction (both
  profiles, `--locked --offline`, fresh isolated target dir, Kaspersky
  enabled, no detections): debug 45.75 s, release 46.08 s, zero
  errors; release sizes identical to section 8 (text 766,764 B +
  data 56 B, BSS 105,904 B); 16 unique `_embassy_crypto_*` driver
  symbols, no duplicates; zero dalek artifacts; production trust
  anchor unchanged.
- rustfmt parse-check on all Rust sources. Note: rustfmt 1.100.1's
  default import ordering (case-insensitive) differs from the repo's
  committed ASCII ordering, so committed import blocks are preserved
  as-is; all new files are rustfmt-formatted.

## 8. Original logging-enabled builds (`a8b1ce1`) and hardware checklist

These measurements predate optional logging. See section 11 for the
current default firmware.

**Done — compile and link (both profiles, `thumbv8m.main-none-eabihf`,
`--locked --offline`, fresh isolated target dir, Kaspersky enabled,
no detections):** debug and release build with zero errors on the first
attempt and zero warnings after `a8b1ce1`. Pre-build graph audit
confirmed no dalek-family crates in the active graph and zero dalek
artifacts in the target dir. Release linker map generated and
inspected; all five embassy-crypto driver symbol families verified
linked exactly once via nm (16 unique `_embassy_crypto_*` symbols, no
duplicates, incl. the hardware-TRNG `_embassy_crypto_rng_fill_bytes`).
Static memory (release, nm/size-verified): flash consumption is
text 766,764 B + data 56 B ≈ 749 KiB of the configured 2 MiB FLASH
budget (36.6%, memory.x `FLASH LENGTH = 2048K`). Static RAM consumption
is data 56 B + BSS 105,904 B = 105,960 B ≈ 103.5 KiB of 512 KiB (20%),
which already includes the statically reserved 32 KiB allocator pool
(`HEAP_MEM`, inside BSS at 0x20000040 — not additional). Linker
boundaries: `__sdata=0x20000000`, `__ebss=0x200199f0`,
`__sheap=__euninit=_stack_end=0x20019df0`, `_stack_start=0x20080000`.
The linker reserves [_stack_end, _stack_start) = 418,320 B (408.5 KiB)
as the stack region — the remaining address space below the stack top;
the runtime stack peak must fit within it and is unmeasured. The only
heap is the static 32 KiB pool (no additional heap address space);
runtime peak heap and stack utilization remain unmeasured and require
physical hardware. cyw43 driver defmt logging confirmed absent from
the built binary (feature-gated off; remaining strings are
credential-free panic messages and file paths).

**Still pending:**

1. Peak heap and stack measurement during handshakes on hardware; heap
   sizing decision (32 KiB budget validation); repeated-connection leak
   check. (Static reservations are measured; runtime peaks are not.)
2. Hardware: full HTTPS POST to api.telegram.org; negative tests (wrong
   CA, wrong SAN, expired/not-yet-valid cert, unsynchronized clock) all
   fail closed with zero application bytes sent; two sequential sends;
   connection after a failed handshake; no automatic POST replay;
   actual SNTP sync and certificate date accept/reject behavior.
3. Deterministic certificate tests — DONE (section 7): the host-side
   suite now exercises the real production verifier across the full
   certificate matrix; the remaining certificate evidence is the
   on-hardware negative tests in item 2.
4. M2: physical cold-boot validation of the cyw43-pio single-DMA-channel
   caveat (unchanged).

## 9. Remaining risks and limitations

- **Runtime behavior unverified**: the firmware compiles and links in
  both profiles (section 8), but no code has run on hardware; all
  runtime properties (handshake success, memory peaks, timing) remain
  to be demonstrated on device.
- Git-pinned dependencies track upstream development code; re-pin
  deliberately when embedded-tls/embassy-crypto publish stable releases
  with equivalent guarantees.
- RSA-only signature schemes: if Telegram ever rotates to an ECDSA
  certificate chain, `signature-p256` (plus its driver) must be enabled.
- P-256-only key share: if Telegram ever drops P-256, add another
  key-share feature (X25519 once the dalek-family investigation closes).
- SNTP trust limitation (section 5).
- The RNG driver bridge (`src/rng.rs`) relies on single-threaded access
  to the TRNG static; safety argument documented in the module. The
  upstream embassy-rp `embassy-crypto-rng` driver remains the preferred
  long-term integration once the whole stack can move to a release that
  contains it without forking cyw43-pio's HAL dependency.
- Heap OOM behavior inside the `rsa` crate is an abort, not a recoverable
  error; sizing must be validated by measurement.

## 10. Round-4 review fixes (R7/R8/R9/H2/M7) — status

Addressed after the independent round-4 review (see PR #2 threads):

- **R7 (SNTP wire format)**: `src/ntp.rs` now decodes the transmit
  timestamp as RFC 5905 fixed-point — 32-bit seconds word (bytes 40..44)
  plus 32-bit fraction word (44..48) — instead of one 64-bit seconds
  value. The 2036 era rollover is resolved by testing era candidates
  against the 2024..=2100 plausibility window (shorter than one era, so
  at most one candidate fits; an ambiguity guard returns None anyway).
  The full 64-bit originate nonce comparison is preserved. Response
  validation gained LI=3 (server unsynchronized) and version != 3/4
  rejections. Verified by 22 standalone `rustc --test` host tests with
  independently wire-encoded fixtures (ordinary timestamps, nonzero
  fraction, both sides of the rollover, window boundaries, out-of-window
  rejections), including the reviewer's reproduction case
  (seconds=3976214400, fraction=0 -> Unix 1767225600).
- **R8 (AtomicU64 unsupported on thumbv8m.main-none-eabihf)**: clock
  storage in `src/clock.rs` replaced with
  `critical_section::Mutex<RefCell<Option<ClockAnchor>>>` (Copy anchor:
  unix seconds + monotonic ticks). `None` is the explicit unsynchronized
  state; both fields are published and copied out inside single short
  critical sections, so readers never observe a torn anchor; the
  elapsed-time arithmetic runs outside the critical section and no
  critical section is held across an await. No `core::sync::atomic`
  remains in `src/`. The critical-section impl comes from embassy-rp's
  `critical-section-impl` feature; the pinned embedded-tls revision uses
  portable-atomic for its own atomics. TLS still fails closed without a
  synchronized clock (unchanged gate in `src/tls.rs`).
- **R9 (missing embassy-net udp feature)**: `udp` added to the direct
  embassy-net dependency (required by the SNTP UdpSocket). Verified with
  `cargo tree --locked --offline --target thumbv8m.main-none-eabihf -e
  features -i embassy-net` showing `embassy-net feature "udp"`.
- **H2 (MicroPython poll-timeout race)**: `_wait_connect` now computes
  the remaining budget once per iteration and rejects nonpositive values
  BEFORE polling, eliminating the race between the deadline check and
  the timeout passed to `poll()` (a negative timeout can wait
  indefinitely on some ports). Regression test proven to fail on the
  previous code (recorded poll timeout -2000) and pass on the fix;
  full MicroPython suite 69/69.
- **M7 (chunked truncation misclassified)**: body-read errors are now
  classified through an honest table (`telegram_util.rs`,
  `classify_body_read_failure`) keyed on the framing taken from
  reqwless's public `BodyReader` enum. Fixed-length + BufferTooSmall ->
  Incomplete (capacity impossible by construction); close-delimited +
  BufferTooSmall -> Capacity (library one-byte probe); chunked +
  BufferTooSmall -> new `CapacityOrIncomplete` variant, because
  reqwless 0.14 returns the same error for a full buffer and for EOF
  mid-chunk-data and the public API cannot distinguish them. EOF in the
  chunk-size line (Network/ConnectionAborted) and in the chunk-ending
  CRLF (ConnectionAborted) classify as Incomplete. Verified by 12
  standalone host tests covering the full decision table.

Reassessment of the complete TLS/clock path after these fixes: the
fail-closed authentication flow is unchanged (clock gate, then
handshake, then HTTP over the already-authenticated stream only); the
SNTP decode fix makes certificate date validation meaningful; the
critical-section clock storage is target-safe by construction; the udp
feature enables the SNTP socket. Independently verified: all of the
above by standalone host tests, rustfmt, locked offline cargo tree, and
source inspection against the pinned revisions. Sections 8 and 11
record ARM build results. Hardware tests, including M2 cold-boot
validation, remain pending.

## 11. Optional diagnostic logging (defmt cargo feature, disabled by default)

Added after the TLS work: diagnostic logging is now an explicit opt-in.
Plain `cargo build` / `cargo build --release` produce firmware with **no
defmt code and no defmt/thiserror dependencies in the active dependency
graph** (verified with `cargo tree --locked --offline --target
thumbv8m.main-none-eabihf -e normal,build`: no defmt, defmt-macros,
defmt-parser, defmt-rtt, thiserror, thiserror-impl or dalek-family
crates). `cargo build --features defmt` compiles logging in.

- A single top-level `defmt` cargo feature consolidates all logging
  feature propagation (`dep:defmt`, `dep:defmt-rtt`,
  `panic-probe/print-defmt`, and the `defmt` features of embassy-executor,
  embassy-time (+`defmt-timestamp-uptime`), embassy-rp, embassy-net,
  reqwless and the pinned embedded-tls). The feature lists in section 3
  describe the TLS-decision-time configuration; logging features now live
  under this opt-in feature instead of being always-on.
- **H3 preserved:** the `defmt` features of cyw43 and cyw43-pio are never
  enabled — not even by `--features defmt` (verified with
  `cargo tree -e features -i cyw43` / `-i cyw43-pio` in both
  configurations: only the `default` feature is active). Driver logging
  stays compiled out; application diagnostics remain available.
- **Panic handling:** `panic-probe` is unconditional and provides the
  single panic handler in both configurations. Default build: message
  ignored, HardFault. `--features defmt`: message printed over defmt/RTT
  (`print-defmt`). `build.rs` emits `-Tdefmt.x` only when the feature is
  enabled (`CARGO_FEATURE_DEFMT`); all other linker arguments, memory.x,
  boot metadata and heap/stack boundaries are unchanged.
- **Source mechanism:** `src/logging.rs`. Disabled builds get no-op macros
  via `#[macro_use] mod logging;` textual scope (arguments are discarded
  as raw tokens — never evaluated, formatted or resolved); enabled builds
  use `#[cfg(feature = "defmt")] use defmt::*;` at the logging modules.
  Call sites are identical in both configurations; `Format` derives use
  `#[cfg_attr(feature = "defmt", derive(defmt::Format))]`; variables used
  only inside log arguments are underscore-prefixed. See the module
  documentation and CONFIG_SETUP.md ("Diagnostic Logging").
- Verification at implementation time (build hold in effect, nothing
  compiled): both dependency configurations verified with locked offline
  `cargo tree` (default: no defmt/thiserror/dalek, all essential deps
  present; `--features defmt`: defmt+defmt-rtt present, thiserror present
  only via defmt-parser, no dalek, cyw43/cyw43-pio defmt off, all
  TLS/network/crypto features intact in both); `src/logging.rs` standalone
  `rustc --test -D warnings` (3/3, proving arguments are neither evaluated
  nor resolved in disabled builds); a mock crate mirroring every real
  call-site shape compiled clean under `-D warnings` in disabled mode;
  existing standalone suites (ntp 22/22, telegram_util 12/12, tls_gate
  2/2, config_validate 18/18) and MicroPython suites re-run clean.

### Default ARM build verification

Both profiles compiled and linked for `thumbv8m.main-none-eabihf` in a
fresh target directory with `--locked --offline` and default features.
The first debug build flagged the HTTP status field as unread. The
field is retained for diagnostics with a lint expectation on that
variant only when logging is disabled. Neither final build emitted
project warnings. Cargo still reports a future compatibility issue in
`proc-macro-error2` 2.0.1.

| ELF section totals (bytes) | Debug | Release |
| --- | ---: | ---: |
| Flash (text + data) | 1,790,144 | 756,216 |
| Static RAM (data + BSS) | 104,880 | 104,880 |

Compared with the previous logging-enabled release, this saves 10,604
bytes of flash and 1,080 bytes of static RAM. The release ELF includes
the 32 KiB allocator pool in BSS. The stack region from `0x200199b0`
to `0x20080000` spans 419,408 bytes (409.6 KiB). Peak stack and heap
usage still require hardware measurements.

Both ELFs contain the pinned root certificate, one panic entry point
and 16 unique crypto driver symbols. Neither has defmt or RTT logger
symbols. The default dependency graph and build directory contain no
defmt, thiserror or Dalek packages or artifacts. Compilation with
`--features defmt` after the feature split remains pending.

## 12. Send-path sequencing (A2/A4/A6, commit 98d6905)

The order of operations for one Telegram send now lives in
`src/send_flow.rs`, which is deliberately free of embassy, reqwless and
embedded-tls types and of logging macros, so the host test suite includes
this exact file via `#[path]` and drives it with a recording mock
transport. `src/tls.rs` is the production `SendIo` adapter and owns the
TCP socket and TLS connection across the flow's steps.

Sequence: clock gate (`tls_gate`) -> DNS/TCP connect -> authenticated
TLS handshake -> absolute-deadline check -> request build -> ONE POST ->
bounded response read -> status/reply classification -> absolute-deadline
check -> success. The POST is written at most once and never retried;
delivery after the write is UNCERTAIN on several error paths.

Key decisions:

- **TcpSocket instead of TcpClient.** embassy-net 0.9's
  `TcpClient::connect` ties the returned connection's lifetime to the
  client borrow through a GAT, which cannot be stored in a struct field
  across trait methods. `TcpSocket` borrows only its buffers, so every
  lifetime in the adapter is the adapter's own parameter. TCP buffer
  sizes are unchanged (1024 RX / 1024 TX, previously a
  `TcpClientState<1, 1024, 1024>` pool).
- **Absolute deadlines (A6).** `run_send_flow` computes one absolute
  deadline and checks it immediately before the first write and before
  returning success, bounding the synchronous overruns that
  embassy-time's poll-future-first order permits (certificate
  verification, TRNG draws). Production additionally wraps the flow in
  `with_timeout(HTTPS_TIMEOUT_S)` so every await stays bounded. The DNS
  phase remains a separate lwIP-bounded phase checked on return;
  cooperative-wait limitations are unchanged.
- **Framing (A2).** `inspect_headers()` (telegram_util.rs) inspects the
  RAW response headers via reqwless's public `Response::headers()`
  before the body is consumed: conflicting Content-Length, TE+CL, and
  any Transfer-Encoding other than a sole `chunked` token are rejected
  (reqwless 0.14 keeps only the last CL and prefers FixedLength).
  `read_body_bounded()` (send_flow.rs) replaces `read_to_end`: read
  errors are never treated as EOF, completion requires the framing's own
  terminal signal (public `remaining` / `is_done()`), and the cap probe
  accepts an exactly-full valid body (the 4096-byte chunked case
  `read_to_end` misreports as BufferTooSmall) while failing closed on
  probe errors. Fixed-length buffers are sliced to the content length so
  `FixedLengthBodyReader::remaining` cannot underflow.
- **Dependencies.** `embedded-io-async 0.7` added as a direct dependency
  (already in the graph via reqwless/embassy-net/embedded-tls; Cargo.lock
  diff is one line — the root dependency list).

Verification status: all new tests WRITTEN BUT NOT EXECUTED (build hold
in effect at the time of writing). Evidence is source inspection against
the pinned dependency sources plus the host test suite
`host-tests/tls-cert-tests/tests/send_flow_integration.rs` (sequencing,
framing outcomes, real-verifier handshakes, RSA-4096 four-entry chain,
CERT_SIZE 2048/2049 boundary fixtures). First authorized compilation may
surface errors to fix; R1/C2/M2 runtime and hardware validation remain
open.

## 13. Round-6 review fixes (B1/A2/A4/A5) — status

- **B1 (critical, missing TLS flush)**: verified against all three pinned
  layers — embedded-tls `write()` buffers application bytes in the record
  write buffer and only `flush()` sends the record (default
  `FlushPolicy::Strict` also flushes the transport); embedded-io-async
  0.7 `write_all` never flushes; reqwless 0.14 `send()` explicitly
  flushed before `Response::read`. The round-5 flow omitted the flush.
  `SendIo` now has `flush()`, called by `run_send_flow` after the single
  POST write and before the first response read, inside the existing
  absolute deadline. Flush failure propagates as `FlowError::Transport`
  (uncertain delivery, no read, no replay). The host mock is now a
  buffered transport whose pending bytes become visible only on
  successful flush, so an omitted flush fails every flow test.
- **A2 (repeated Transfer-Encoding)**: any second TE field is rejected in
  `inspect_headers` (Rust) and `_read_headers` (MicroPython) — repeated
  lines combine as a list (RFC 9110 §5.2) and chunked may not apply twice
  (RFC 9112 §6.1). Identical duplicate Content-Length remains
  consolidated (RFC 9112 §6.3).
- **A4 (integration coverage)**: the mock drives the full
  CertificateVerify step with the synthetic signing fixtures (corrupted
  signature → zero HTTP bytes, no response read; valid-signature positive
  control) and verification uses the hostname forwarded through the flow
  (forwarding positive/negative tests).
- **A5 (MicroPython)**: status-line validation (HTTP/1.0|1.1 + three-digit
  code 100..599) and whole-body UTF-8 validation (RFC 8259 §8.1) added;
  negative cases with multibyte positive controls.

Commits: `90d7494` (B1+A4), `d710538` (A2), `6297032` (A5), `0a4a2d3` (doc).
All tests WRITTEN BUT NOT EXECUTED — build hold in effect; compilation
and automated testing are planned to migrate to GitHub Actions on Linux
(reviewer-owned). R1/C2/M2 remain open pending hardware validation.

## 14. Round 7 — Strict RFC 3629 UTF-8 validation (A5 follow-up)

The round-6 A5 fix used `body.decode("utf-8")` for whole-body UTF-8
validation. The reviewer identified that MicroPython v1.29.0's decoder
(`unicode_encoding_check`, py/unicode.c) only counts continuation bytes
and omits the RFC 3629 §4 range restrictions — it accepts overlong forms
(`C0 80`, `E0 80 80`, `F0 80 80 80`), surrogates (`ED A0 80`), values
above U+10FFFF (`F4 90 80 80`) and `F5`-`F7` lead bytes. CPython's
decoder is stricter, so host-only tests of `decode()` mask the gap.

Fix: `_valid_utf8(data)` in `micropython/main.py` — a bounded, single-pass,
constant-memory validator over the original bytes implementing the full
RFC 3629 §4 table (shortest-form enforcement, surrogate exclusion,
U+10FFFF cap, F5-FF rejection). `_strict_ok` now calls `_valid_utf8`
instead of `body.decode("utf-8")`. No decoded copy is allocated.

Regression tests: `test_a5_r7_utf8_validator_direct` exercises the
validator directly (bypassing CPython's stricter decoder) with all
RFC 3629 §4 boundary cases; `test_a5_r7_utf8_send_path` covers malformed
UTF-8 in JSON keys and values through the full response-processing path.

Commit: this round. Tests WRITTEN BUT NOT EXECUTED — build hold in effect.
