#!/usr/bin/env bash
# package_dep_test.sh - checks for tools/package_dep.sh (canonical F1 packager).
#
# 1. bash -n syntax check (always runs).
# 2. Crypto roundtrip: package a fake dep, then verify the CANONICAL contract
#    with python3 - manifest carries exactly the 10 contract fields, sha256/size
#    cover the ENCRYPTED blob, the ed25519 signature verifies over the
#    sorted-compact canonical JSON, and the blob decrypts with the
#    HKDF-SHA256-derived dep key. Runs only when python3 + cryptography are
#    available; otherwise the test SKIPS with a printed note and exit 0 -
#    missing optional tooling never fails the suite.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG="$SCRIPT_DIR/package_dep.sh"

echo "[*] package_dep.sh: bash -n syntax check"
bash -n "$PKG"
echo "[+] syntax ok"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[i] SKIP: python3 not found - crypto roundtrip not run"
    exit 0
fi
if ! python3 -c "import cryptography" >/dev/null 2>&1; then
    echo "[i] SKIP: python3 'cryptography' package not installed - crypto roundtrip not run"
    exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Fake dep payload (a directory input is tar.gz-packed by the packager).
DEP_SRC="$TMP_DIR/depsrc"
mkdir -p "$DEP_SRC"
echo "deps loaded: rhai test payload" > "$DEP_SRC/payload.rhai"

MASTER_KEY="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
SIGN_SEED="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OUT="$TMP_DIR/depot"

echo "[*] packaging a test dep (aes256gcm)"
bash "$PKG" --id test-dep --version 1.0.0 --kind rhai \
    --platforms "linux,windows" --capabilities "exec" \
    --master-key-hex "$MASTER_KEY" --sign-key "$SIGN_SEED" \
    --in "$DEP_SRC" --out "$OUT" --cipher aes256gcm >/dev/null

BLOB="$OUT/test-dep-1.0.0.dep"
MANIFEST="$OUT/test-dep-1.0.0.manifest.json"
[ -s "$BLOB" ] || { echo "[-] blob missing: $BLOB"; exit 1; }
[ -s "$MANIFEST" ] || { echo "[-] manifest missing: $MANIFEST"; exit 1; }

echo "[*] verifying manifest contract + decrypting blob"
MASTER_KEY="$MASTER_KEY" SIGN_SEED="$SIGN_SEED" \
python3 - "$BLOB" "$MANIFEST" <<'EOF'
import hashlib, hmac, json, os, sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

blob_path, manifest_path = sys.argv[1], sys.argv[2]
master = bytes.fromhex(os.environ["MASTER_KEY"])
seed = bytes.fromhex(os.environ["SIGN_SEED"])
blob = open(blob_path, "rb").read()
m = json.load(open(manifest_path))

# Exactly the 10 contract fields, nothing more.
expected = {"id", "version", "sha256", "size", "platforms",
            "min_agent_abi", "min_server", "capabilities", "kind", "signature"}
if set(m.keys()) != expected:
    sys.exit("manifest fields != contract: %s" % sorted(m.keys()))
if m["id"] != "test-dep" or m["version"] != "1.0.0" or m["kind"] != "rhai":
    sys.exit("manifest identity fields wrong: %s" % m)

# sha256/size cover the ENCRYPTED blob (the F1 contract).
if m["sha256"] != hashlib.sha256(blob).hexdigest():
    sys.exit("manifest sha256 does not cover the encrypted blob")
if m["size"] != len(blob):
    sys.exit("manifest size does not cover the encrypted blob")

# Signature: ed25519 (hex) over the sorted-compact canonical JSON of the
# other fields.
canonical = json.dumps({k: v for k, v in m.items() if k != "signature"},
                       sort_keys=True, separators=(",", ":")).encode()
pub = Ed25519PrivateKey.from_private_bytes(seed).public_key()
pub.verify(bytes.fromhex(m["signature"]), canonical)  # raises on failure

# Dep key: HKDF-SHA256(master, salt = 32 zero bytes, info = b"rcm-dep"+id+"@"+version).
info = b"rcm-dep" + m["id"].encode() + b"@" + m["version"].encode()
prk = hmac.new(b"\x00" * 32, master, hashlib.sha256).digest()
dep_key = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
pt = AESGCM(dep_key).decrypt(blob[:12], blob[12:], None)
# Directory input is tar.gz-packed before encryption.
if pt[:2] != b"\x1f\x8b":
    sys.exit("decrypted payload is not the expected tar.gz")
print("[+] roundtrip ok: manifest contract + signature + decryption verified")
EOF

# xchacha20poly1305 variant, when PyNaCl is available.
if python3 -c "import nacl.bindings" >/dev/null 2>&1; then
    echo "[*] packaging a test dep (xchacha20poly1305)"
    rm -rf "$OUT"
    bash "$PKG" --id test-dep --version 1.0.0 --kind rhai \
        --platforms "linux" --capabilities "exec" \
        --master-key-hex "$MASTER_KEY" --sign-key "$SIGN_SEED" \
        --in "$DEP_SRC" --out "$OUT" --cipher xchacha20poly1305 >/dev/null
    MASTER_KEY="$MASTER_KEY" python3 - "$BLOB" <<'EOF'
import hashlib, hmac, os, sys
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt
blob = open(sys.argv[1], "rb").read()
master = bytes.fromhex(os.environ["MASTER_KEY"])
info = b"rcm-dep" + b"test-dep" + b"@" + b"1.0.0"
prk = hmac.new(b"\x00" * 32, master, hashlib.sha256).digest()
dep_key = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
pt = crypto_aead_xchacha20poly1305_ietf_decrypt(blob[24:], None, blob[:24], dep_key)
if pt[:2] != b"\x1f\x8b":
    sys.exit("xchacha20poly1305 decrypt produced wrong plaintext")
print("[+] xchacha20poly1305 roundtrip ok")
EOF
else
    echo "[i] SKIP: PyNaCl not installed - xchacha20poly1305 sub-test not run"
fi

echo "[+] package_dep_test: PASS"
