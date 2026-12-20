# Test fixtures — TEST ONLY, NOT TRUST ANCHORS

**None of the keys or certificates in this directory are trusted by any
production system.** The production firmware trusts only
`certs/telegram_root_ca.der` and never reads this directory. All
hostnames use RFC 2606 reserved domains (`.test`, `.example`).

## Provenance

Every certificate is synthetic, generated locally by `generate.sh`
(OpenSSL, tested with 4.1.0) — no real CA, no real hostname, no real
credentials were involved. All validity dates are FIXED
(`openssl ca -startdate/-enddate`), so test outcomes never depend on
the calendar date or the host clock.

Private keys are committed so the suite can sign TLS 1.3
CertificateVerify messages at test time. They are fictional keys for a
test-only root CA that nothing production trusts; treat them as public
test material (the same practice as rustls' committed test certs).

## Regenerating

```sh
bash host-tests/tls-cert-tests/fixtures/generate.sh
```

The script rebuilds every fixture from scratch (intermediate state in
`work/`, gitignored). Key material is randomly generated on each run,
so DER bytes differ between runs; certificate structure, subjects,
SANs, extensions and validity dates are identical, and every test
assertion is key-agnostic, so outcomes are fully deterministic.
Committed fixtures are the canonical set the tests run against.

## Fixture inventory

| File | Purpose |
|---|---|
| `root.der` / `root.key` | Test root CA (CA:TRUE pathlen:1, 2024–2035) — the trust anchor for most tests |
| `intermediate.der` / `.key` | Intermediate CA (CA:TRUE pathlen:0, 2025–2030), signed by root |
| `leaf_good.der` / `.key` | Valid leaf: SAN `service.test`, CN `unrelated.example`, serverAuth, 2026–2028 |
| `leaf_wrong_san.der` | SAN `other.test`, CN `service.test` (CN matches, SAN does not) |
| `leaf_cn_only.der` | CN `service.test`, no SAN extension (no-CN-fallback test) |
| `leaf_client_auth.der` | SAN `service.test` but EKU clientAuth only |
| `leaf_expired.der` | SAN `service.test`, validity 2020–2021 |
| `leaf_not_yet_valid.der` | SAN `service.test`, validity 2030–2032 |
| `intermediate_expired.der` + `leaf_via_expired_intermediate.der` | Intermediate valid 2025–2026-06; its leaf valid 2026-01–2026-12 (test time 2026-09: leaf valid, intermediate expired) |
| `intermediate_nyv.der` + `leaf_via_nyv_intermediate.der` | Intermediate valid 2030–2036; its leaf issued with notBefore 2028 (test time 2028-06: leaf valid, intermediate not yet valid) |
| `root_other.der`, `intermediate_other.der`, `leaf_other.der` | Fully independent PKI (untrusted-root / wrong-root tests) |
| `ca_false.der` + `leaf_via_ca_false.der` | Self-signed issuer with basicConstraints CA:FALSE that signed a leaf — used for the trust-anchor-exemption documentation test (webpki never validates the anchor's own extensions) |
| `int_ca_false.der` + `leaf_via_int_ca_false.der` | CA:FALSE certificate in the INTERMEDIATE position under the test root (keyUsage includes keyCertSign so refusal can only come from basicConstraints) + its leaf — the invalid-CA-basic-constraints negative test |
| `root_pathlen0.der`, `intermediate_pathlen0.der`, `leaf_pathlen0.der` | pathlen:0 root + pathlen:0 intermediate + leaf — documentation test: anchor pathlen is never validated, and pathlen:0 with only a non-CA leaf below is legitimately satisfied |
| `int_pathlen_lower.der` + `leaf_pathlen_violation.der` | A second CA issued beneath the pathlen:0 intermediate, with a leaf under it — the actual pathLenConstraintViolated negative test |
| `root4096.der`, `int4096_a.der`, `int4096_b.der`, `int4096_c.der`, `leaf4096chain.der` | RSA-4096 four-entry chain: root4096 → intA → intB → intC → leaf (RSA-2048, SAN `service.test`, 2026–2028); the server presents four entries (leaf + 3 intermediates) with RSA-4096 issuer signatures |
| `leaf_exact2048.der`, `leaf_exact2049.der` | Valid leaves (SAN `service.test` + padding SAN entry, signed by the test intermediate, 2026–2028) whose DER encoding is EXACTLY 2048 / 2049 bytes — the production CERT_SIZE boundary: 2048 verifies, 2049 fails closed with `TlsError::OutOfMemory`. Padding SAN length is iterated to hit the exact size deterministically |

Only `.der` and `.key` files are committed; the `.pem` copies are
regenerable generation intermediates (gitignored).
