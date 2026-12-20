#!/usr/bin/env bash
#
# Generates ALL synthetic certificate fixtures for the host-side TLS
# certificate verification test suite.
#
# *** TEST ONLY — NONE OF THESE KEYS OR CERTIFICATES ARE TRUST ANCHORS ***
# *** FOR ANY PRODUCTION SYSTEM. The production firmware trusts only ***
# *** certs/telegram_root_ca.der and never reads this directory.       ***
#
# Design notes:
# - All keys are RSA-2048, all dates are FIXED via openssl ca
#   -startdate/-enddate, so regeneration is reproducible on any calendar
#   date and test outcomes never depend on the host clock.
# - Hostnames use RFC 2606 reserved domains (.test / .example).
# - Private keys are committed so the suite can sign TLS 1.3
#   CertificateVerify messages at test time. They are fictional test
#   keys for a test-only root that no production system trusts.
# - Requires: openssl (tested with OpenSSL 4.1.0). Run from anywhere:
#       bash host-tests/tls-cert-tests/fixtures/generate.sh
# - Generated DER certificates and PEM keys land next to this script;
#   intermediate build state lives in ./work (gitignored).

set -euo pipefail
cd "$(dirname "$0")"

# Git Bash converts leading-slash arguments (e.g. -subj /CN=...) into
# Windows paths; disable that so openssl receives them verbatim.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL="*"

WORK=work
rm -rf "$WORK"
mkdir -p "$WORK/newcerts"
: > "$WORK/index.txt"
echo 1000 > "$WORK/serial"

# ---------------------------------------------------------------- config
cat > "$WORK/ca.cnf" <<'EOF'
[ ca ]
default_ca = CA_default

[ CA_default ]
dir             = ./work
database        = $dir/index.txt
new_certs_dir   = $dir/newcerts
certificate     = $dir/placeholder.pem
private_key     = $dir/placeholder.key
serial          = $dir/serial
default_md      = sha256
policy          = policy_any
x509_extensions = leaf_ext
unique_subject  = no
copy_extensions = none

[ policy_any ]
commonName = supplied

[ req ]
distinguished_name = dn
prompt = no

[ dn ]
CN = placeholder
EOF

cat > "$WORK/extensions.cnf" <<'EOF'
[root_ext]
basicConstraints = critical,CA:TRUE,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash

[intermediate_ext]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[leaf_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[leaf_wrongsan_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:other.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[leaf_cnonly_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[leaf_clientauth_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = DNS:service.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[ca_false_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
subjectKeyIdentifier = hash
EOF

# ---------------------------------------------------------------- helpers
gen_key() { # gen_key <name>
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
        -out "$1.key" 2>/dev/null
}

gen_csr() { # gen_csr <name> <CN>
    openssl req -new -key "$1.key" -out "$WORK/$1.csr" \
        -subj "/CN=$2" -config "$WORK/ca.cnf"
}

# sign <csr-name> <issuer-cert-pem> <issuer-key-pem> <ext-section> <startdate> <enddate> <out-der-name>
sign() {
    local csr=$1 issuer_crt=$2 issuer_key=$3 ext=$4 start=$5 end=$6 out=$7
    # Point the CA config at the issuer for this invocation.
    sed -e "s|^certificate[ ]*=.*|certificate = $issuer_crt|" \
        -e "s|^private_key[ ]*=.*|private_key = $issuer_key|" \
        "$WORK/ca.cnf" > "$WORK/ca_run.cnf"
    openssl ca -batch -notext -config "$WORK/ca_run.cnf" \
        -extensions "$ext" -extfile "$WORK/extensions.cnf" \
        -startdate "$start" -enddate "$end" \
        -in "$WORK/$csr.csr" -out "$WORK/$out.pem" 2>/dev/null
    openssl x509 -in "$WORK/$out.pem" -outform DER -out "$out.der"
    cp "$WORK/$out.pem" "$out.pem"
}

# self-sign <name> <CN> <ext-section> <startdate> <enddate> <out-der-name>
selfsign() {
    local name=$1 cn=$2 ext=$3 start=$4 end=$5 out=$6
    gen_csr "$name" "$cn"
    sed -e "s|^certificate[ ]*=.*|certificate = $name.pem|" \
        -e "s|^private_key[ ]*=.*|private_key = $name.key|" \
        "$WORK/ca.cnf" > "$WORK/ca_run.cnf"
    # First issue to PEM so the issuer cert file exists for -selfsign.
    openssl ca -batch -notext -selfsign -config "$WORK/ca_run.cnf" \
        -keyfile "$name.key" -extensions "$ext" -extfile "$WORK/extensions.cnf" \
        -startdate "$start" -enddate "$end" \
        -in "$WORK/$name.csr" -out "$name.pem" 2>/dev/null
    openssl x509 -in "$name.pem" -outform DER -out "$out.der"
}

# ================================================================ root CA
gen_key root
selfsign root "WoofDuino Host-Test Root CA (TEST ONLY)" root_ext \
    20240101000000Z 20350101000000Z root

# ================================================================ intermediate CA
gen_key intermediate
gen_csr intermediate "WoofDuino Host-Test Intermediate CA (TEST ONLY)"
sign intermediate root.pem root.key intermediate_ext \
    20250101000000Z 20300101000000Z intermediate

# ================================================================ leaf: good
gen_key leaf_good
gen_csr leaf_good "unrelated.example"
sign leaf_good intermediate.pem intermediate.key leaf_ext \
    20260101000000Z 20280101000000Z leaf_good
# SAN is added via a dedicated extension override for this leaf.
# (leaf_ext has no SAN; regenerate with SAN using a variant section.)
cat >> "$WORK/extensions.cnf" <<'EOF'

[leaf_good_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:service.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
sign leaf_good intermediate.pem intermediate.key leaf_good_ext \
    20260101000000Z 20280101000000Z leaf_good

# ================================================================ leaf: wrong SAN, matching CN
gen_key leaf_wrong_san
gen_csr leaf_wrong_san "service.test"
sign leaf_wrong_san intermediate.pem intermediate.key leaf_wrongsan_ext \
    20260101000000Z 20280101000000Z leaf_wrong_san

# ================================================================ leaf: CN only, no SAN
gen_key leaf_cn_only
gen_csr leaf_cn_only "service.test"
sign leaf_cn_only intermediate.pem intermediate.key leaf_cnonly_ext \
    20260101000000Z 20280101000000Z leaf_cn_only

# ================================================================ leaf: client-auth EKU only
gen_key leaf_client_auth
gen_csr leaf_client_auth "unrelated.example"
sign leaf_client_auth intermediate.pem intermediate.key leaf_clientauth_ext \
    20260101000000Z 20280101000000Z leaf_client_auth

# ================================================================ leaf: expired
gen_key leaf_expired
gen_csr leaf_expired "unrelated.example"
sign leaf_expired intermediate.pem intermediate.key leaf_good_ext \
    20200101000000Z 20210101000000Z leaf_expired

# ================================================================ leaf: not yet valid
gen_key leaf_not_yet_valid
gen_csr leaf_not_yet_valid "unrelated.example"
sign leaf_not_yet_valid intermediate.pem intermediate.key leaf_good_ext \
    20300101000000Z 20320101000000Z leaf_not_yet_valid

# ================================================================ expired intermediate + its leaf
gen_key intermediate_expired
gen_csr intermediate_expired "WoofDuino Host-Test Expired Intermediate (TEST ONLY)"
sign intermediate_expired root.pem root.key intermediate_ext \
    20250101000000Z 20260601000000Z intermediate_expired

gen_key leaf_via_expired_intermediate
gen_csr leaf_via_expired_intermediate "unrelated.example"
sign leaf_via_expired_intermediate intermediate_expired.pem intermediate_expired.key leaf_good_ext \
    20260101000000Z 20261201000000Z leaf_via_expired_intermediate

# ================================================================ not-yet-valid intermediate + its leaf
# The leaf is deliberately issued with a notBefore EARLIER than its
# issuer's notBefore so that at the test time the leaf is inside its
# validity window while the intermediate is not yet valid.
gen_key intermediate_nyv
gen_csr intermediate_nyv "WoofDuino Host-Test Not-Yet-Valid Intermediate (TEST ONLY)"
sign intermediate_nyv root.pem root.key intermediate_ext \
    20300101000000Z 20360101000000Z intermediate_nyv

gen_key leaf_via_nyv_intermediate
gen_csr leaf_via_nyv_intermediate "unrelated.example"
sign leaf_via_nyv_intermediate intermediate_nyv.pem intermediate_nyv.key leaf_good_ext \
    20280101000000Z 20290101000000Z leaf_via_nyv_intermediate

# ================================================================ independent "other" PKI (untrusted root)
gen_key root_other
selfsign root_other "WoofDuino Host-Test Other Root CA (TEST ONLY)" root_ext \
    20240101000000Z 20350101000000Z root_other

gen_key intermediate_other
gen_csr intermediate_other "WoofDuino Host-Test Other Intermediate (TEST ONLY)"
sign intermediate_other root_other.pem root_other.key intermediate_ext \
    20250101000000Z 20300101000000Z intermediate_other

gen_key leaf_other
gen_csr leaf_other "unrelated.example"
sign leaf_other intermediate_other.pem intermediate_other.key leaf_good_ext \
    20260101000000Z 20280101000000Z leaf_other

# ================================================================ CA:FALSE issuer (invalid basic constraints)
gen_key ca_false
selfsign ca_false "WoofDuino Host-Test Non-CA Issuer (TEST ONLY)" ca_false_ext \
    20240101000000Z 20350101000000Z ca_false

gen_key leaf_via_ca_false
gen_csr leaf_via_ca_false "unrelated.example"
# openssl ca does not enforce issuer basicConstraints, so this produces
# a chain whose issuer is not a CA — which webpki must refuse.
sign leaf_via_ca_false ca_false.pem ca_false.key leaf_good_ext \
    20260101000000Z 20280101000000Z leaf_via_ca_false

# ================================================================ pathlen:0 root + intermediate + leaf
gen_key root_pathlen0
cat >> "$WORK/extensions.cnf" <<'EOF'

[root_pathlen0_ext]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
selfsign root_pathlen0 "WoofDuino Host-Test Pathlen0 Root CA (TEST ONLY)" root_pathlen0_ext \
    20240101000000Z 20350101000000Z root_pathlen0

gen_key intermediate_pathlen0
gen_csr intermediate_pathlen0 "WoofDuino Host-Test Pathlen0 Intermediate (TEST ONLY)"
sign intermediate_pathlen0 root_pathlen0.pem root_pathlen0.key intermediate_ext \
    20250101000000Z 20300101000000Z intermediate_pathlen0

gen_key leaf_pathlen0
gen_csr leaf_pathlen0 "unrelated.example"
sign leaf_pathlen0 intermediate_pathlen0.pem intermediate_pathlen0.key leaf_good_ext \
    20260101000000Z 20280101000000Z leaf_pathlen0

# ================================================================ ROOT-signed CA:FALSE intermediate + its leaf
# A CA:FALSE certificate in the INTERMEDIATE position under the real
# test root. webpki must refuse this chain (EndEntityUsedAsCa). The
# self-signed ca_false pair above covers the separate trust-anchor
# exemption (webpki never validates the anchor's own extensions).
# keyUsage deliberately includes keyCertSign so the refusal can only
# come from basicConstraints (webpki ignores KeyUsage for chain
# validation anyway, but this keeps the fixture unambiguous).
cat >> "$WORK/extensions.cnf" <<'EOF'

[int_ca_false_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
gen_key int_ca_false
gen_csr int_ca_false "WoofDuino Host-Test Non-CA Intermediate (TEST ONLY)"
sign int_ca_false root.pem root.key int_ca_false_ext \
    20250101000000Z 20300101000000Z int_ca_false

gen_key leaf_via_int_ca_false
gen_csr leaf_via_int_ca_false "unrelated.example"
sign leaf_via_int_ca_false int_ca_false.pem int_ca_false.key leaf_good_ext \
    20260101000000Z 20280101000000Z leaf_via_int_ca_false

# ================================================================ pathLen violation chain
# intermediate_pathlen0 has pathlen:0. Issuing another CA beneath it
# (int_pathlen_lower) and a leaf under that CA must violate the
# constraint: webpki counts the CA certificates below the pathlen:0
# certificate (sub_ca_count) and refuses when the count exceeds it.
# (pathlen on the trust anchor itself is never validated — anchors are
# exempt — and pathlen:0 with only a non-CA leaf below is legitimately
# accepted; both documented in the test file.)
gen_key int_pathlen_lower
gen_csr int_pathlen_lower "WoofDuino Host-Test Pathlen Lower Intermediate (TEST ONLY)"
sign int_pathlen_lower intermediate_pathlen0.pem intermediate_pathlen0.key intermediate_ext \
    20250101000000Z 20300101000000Z int_pathlen_lower

gen_key leaf_pathlen_violation
gen_csr leaf_pathlen_violation "unrelated.example"
sign leaf_pathlen_violation int_pathlen_lower.pem int_pathlen_lower.key leaf_good_ext \
    20260101000000Z 20280101000000Z leaf_pathlen_violation

# ================================================================ RSA-4096 four-entry chain
# Representative deep chain with RSA-4096 issuers:
# root4096 -> int4096_a -> int4096_b -> int4096_c -> leaf4096chain
# (RSA-2048 leaf, SAN service.test). The server presents FOUR entries
# (leaf + 3 intermediates), exercising multi-entry chain handling well
# below MAX_CERTIFICATE_ENTRIES (16) with RSA-4096 issuer signatures.
cat >> "$WORK/extensions.cnf" <<'EOF'

[root4096_ext]
basicConstraints = critical,CA:TRUE,pathlen:3
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash

[int4096a_ext]
basicConstraints = critical,CA:TRUE,pathlen:2
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[int4096b_ext]
basicConstraints = critical,CA:TRUE,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

[int4096c_ext]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

gen_key4096() { # gen_key4096 <name>
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 \
        -out "$1.key" 2>/dev/null
}

gen_key4096 root4096
selfsign root4096 "WoofDuino Host-Test RSA-4096 Root CA (TEST ONLY)" root4096_ext \
    20240101000000Z 20350101000000Z root4096

gen_key4096 int4096_a
gen_csr int4096_a "WoofDuino Host-Test RSA-4096 Intermediate A (TEST ONLY)"
sign int4096_a root4096.pem root4096.key int4096a_ext \
    20250101000000Z 20300101000000Z int4096_a

gen_key4096 int4096_b
gen_csr int4096_b "WoofDuino Host-Test RSA-4096 Intermediate B (TEST ONLY)"
sign int4096_b int4096_a.pem int4096_a.key int4096b_ext \
    20250101000000Z 20300101000000Z int4096_b

gen_key4096 int4096_c
gen_csr int4096_c "WoofDuino Host-Test RSA-4096 Intermediate C (TEST ONLY)"
sign int4096_c int4096_b.pem int4096_b.key int4096c_ext \
    20250101000000Z 20300101000000Z int4096_c

gen_key leaf4096chain
gen_csr leaf4096chain "unrelated.example"
sign leaf4096chain int4096_c.pem int4096_c.key leaf_good_ext \
    20260101000000Z 20280101000000Z leaf4096chain

# ================================================================ exact-size leaves (CERT_SIZE boundary)
# leaf_exact2048 / leaf_exact2049: valid leaves (SAN service.test plus a
# padding SAN entry, signed by the test intermediate) whose DER encoding
# is EXACTLY 2048 / 2049 bytes — the production CERT_SIZE boundary
# (src/tls.rs): 2048 must verify, 2049 must fail closed with
# TlsError::OutOfMemory. The padding SAN entry length is iterated until
# the exact size is hit (1 byte per character) — fully deterministic.
gen_key leaf_exact
for target in 2048 2049; do
    found=0
    for padlen in $(seq 0 1600); do
        pad=$(head -c "$padlen" /dev/zero | tr '\0' 'a')
        cat > "$WORK/exact_ext.cnf" <<EOF
[leaf_exact_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:service.test,DNS:${pad}pad.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
        sed -e "s|^certificate[ ]*=.*|certificate = intermediate.pem|" \
            -e "s|^private_key[ ]*=.*|private_key = intermediate.key|" \
            "$WORK/ca.cnf" > "$WORK/ca_run.cnf"
        gen_csr leaf_exact "unrelated.example"
        openssl ca -batch -notext -config "$WORK/ca_run.cnf" \
            -extensions leaf_exact_ext -extfile "$WORK/exact_ext.cnf" \
            -startdate 20260101000000Z -enddate 20280101000000Z \
            -in "$WORK/leaf_exact.csr" -out "$WORK/leaf_exact_tmp.pem" 2>/dev/null
        openssl x509 -in "$WORK/leaf_exact_tmp.pem" -outform DER -out leaf_exact_tmp.der
        size=$(stat -c %s leaf_exact_tmp.der)
        if [ "$size" -eq "$target" ]; then
            mv leaf_exact_tmp.der "leaf_exact${target}.der"
            cp "$WORK/leaf_exact_tmp.pem" "leaf_exact${target}.pem"
            cp leaf_exact.key "leaf_exact${target}.key"
            found=1
            break
        fi
    done
    if [ "$found" -ne 1 ]; then
        echo "ERROR: could not hit exact DER size $target" >&2
        exit 1
    fi
done
rm -f leaf_exact_tmp.der leaf_exact.key

# ================================================================ cleanup + report
rm -rf "$WORK"
echo "Fixtures generated:"
ls -1 *.der
