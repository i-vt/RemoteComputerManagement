#!/usr/bin/env bash
# tools/package_dep.sh
#
# Package a plaintext payload as an RCM dependency: encrypt the blob and
# sign the manifest with the framework signing key, per the dep ABI 1.0.0
# contract consumed by the agent (src/agent/deps.rs).
#
#   key    = HKDF-SHA256(master_key, info = b"rcm-dep" || id || "@" ||
#                        version, salt = empty, 32 bytes)
#   blob   = <cipher>.encrypt(dep_key, plaintext); random nonce prepended
#            (12 bytes aes256gcm, 24 bytes xchacha20poly1305)
#   manifest.sha256/size cover the ENCRYPTED blob
#   signature = ed25519 over canonical JSON of all other manifest fields
#               (sorted keys, no whitespace), hex
#
# Usage:
#   tools/package_dep.sh --id errorsink --version 1.0.0 --kind rules \
#       --platforms "*" --capabilities "errorsink" \
#       --master-key-hex <64 hex> --sign-key <seed hex | PEM/DER path> \
#       --in <plaintext file | dir> --out <output dir> \
#       [--cipher aes256gcm|xchacha20poly1305] \
#       [--min-agent-abi 1.0.0] [--min-server 0.1.0]
#
# A directory input is tar.gz-packed first. Outputs:
#   <out>/<id>-<version>.dep             encrypted blob
#   <out>/<id>-<version>.manifest.json   signed manifest
#
# Requires: python3 with the 'cryptography' package (and 'PyNaCl' only for
# --cipher xchacha20poly1305).

set -euo pipefail

ID="" VERSION="" KIND="" PLATFORMS="*" CAPABILITIES=""
MASTER_KEY_HEX="" SIGN_KEY="" IN="" OUT="" CIPHER="${RCM_DEP_CIPHER:-aes256gcm}"
MIN_AGENT_ABI="1.0.0" MIN_SERVER="0.1.0"

die() { echo "package_dep: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --id) ID="$2"; shift 2;;
        --version) VERSION="$2"; shift 2;;
        --kind) KIND="$2"; shift 2;;
        --platforms) PLATFORMS="$2"; shift 2;;
        --capabilities) CAPABILITIES="$2"; shift 2;;
        --master-key-hex) MASTER_KEY_HEX="$2"; shift 2;;
        --sign-key) SIGN_KEY="$2"; shift 2;;
        --in) IN="$2"; shift 2;;
        --out) OUT="$2"; shift 2;;
        --cipher) CIPHER="$2"; shift 2;;
        --min-agent-abi) MIN_AGENT_ABI="$2"; shift 2;;
        --min-server) MIN_SERVER="$2"; shift 2;;
        -h|--help) sed -n '1,33p' "$0"; exit 0;;
        *) die "unknown argument: $1";;
    esac
done

[ -n "$ID" ] || die "--id is required"
[ -n "$VERSION" ] || die "--version is required"
case "$KIND" in rhai|pe|shellcode|ps1|py|rules) ;; *) die "--kind must be one of rhai|pe|shellcode|ps1|py|rules";; esac
case "$CIPHER" in aes256gcm|xchacha20poly1305) ;; *) die "--cipher must be aes256gcm or xchacha20poly1305";; esac
[ -n "$MASTER_KEY_HEX" ] || die "--master-key-hex is required"
[ -n "$SIGN_KEY" ] || die "--sign-key is required"
[ -n "$IN" ] || die "--in is required"
[ -n "$OUT" ] || die "--out is required"
[ -e "$IN" ] || die "input path does not exist: $IN"
command -v python3 >/dev/null || die "python3 not found"

STAGE="$IN"
TMPD=""
if [ -d "$IN" ]; then
    TMPD="$(mktemp -d)"
    trap '[ -n "$TMPD" ] && rm -rf "$TMPD"' EXIT
    STAGE="$TMPD/payload.tar.gz"
    tar -czf "$STAGE" -C "$IN" . || die "failed to pack input directory"
fi

mkdir -p "$OUT" || die "cannot create output dir: $OUT"

ID="$ID" VERSION="$VERSION" KIND="$KIND" PLATFORMS="$PLATFORMS" \
CAPABILITIES="$CAPABILITIES" MASTER_KEY_HEX="$MASTER_KEY_HEX" \
SIGN_KEY="$SIGN_KEY" STAGE="$STAGE" OUT="$OUT" CIPHER="$CIPHER" \
MIN_AGENT_ABI="$MIN_AGENT_ABI" MIN_SERVER="$MIN_SERVER" \
python3 - <<'PYEOF'
import hashlib, hmac, json, os, sys

def die(msg):
    print(f"package_dep: {msg}", file=sys.stderr)
    sys.exit(1)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        load_pem_private_key, load_der_private_key)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    die("python3 package 'cryptography' is required (pip install cryptography)")

dep_id = os.environ["ID"]; version = os.environ["VERSION"]; kind = os.environ["KIND"]
platforms = [p for p in os.environ["PLATFORMS"].split(",") if p]
capabilities = [c for c in os.environ["CAPABILITIES"].split(",") if c]
cipher_name = os.environ["CIPHER"]
master = bytes.fromhex(os.environ["MASTER_KEY_HEX"])
if len(master) != 32:
    die("master key must be 32 bytes (64 hex chars)")

# Signing key: 64-char hex seed, or a PEM/DER private key file.
sk = os.environ["SIGN_KEY"]
if os.path.isfile(sk):
    raw = open(sk, "rb").read()
    key = None
    for loader in (load_pem_private_key, load_der_private_key):
        try:
            key = loader(raw, password=None)
            break
        except Exception:
            continue
    if key is None:
        die(f"cannot parse signing key file: {sk}")
else:
    try:
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk))
    except Exception:
        die("signing key must be a 64-char hex seed or a PEM/DER private key file")

plaintext = open(os.environ["STAGE"], "rb").read()

# HKDF-SHA256, salt = empty -> 32 zero bytes (RFC 5869 section 2.2).
info = b"rcm-dep" + dep_id.encode() + b"@" + version.encode()
prk = hmac.new(b"\x00" * 32, master, hashlib.sha256).digest()
dep_key = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()

if cipher_name == "aes256gcm":
    nonce = os.urandom(12)
    blob = nonce + AESGCM(dep_key).encrypt(nonce, plaintext, None)
elif cipher_name == "xchacha20poly1305":
    try:
        from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt
    except ImportError:
        die("python3 package 'PyNaCl' is required for xchacha20poly1305")
    nonce = os.urandom(24)
    blob = nonce + crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, None, nonce, dep_key)
else:
    die(f"unsupported cipher: {cipher_name}")

manifest = {
    "id": dep_id,
    "version": version,
    "sha256": hashlib.sha256(blob).hexdigest(),
    "size": len(blob),
    "platforms": platforms,
    "min_agent_abi": os.environ["MIN_AGENT_ABI"],
    "min_server": os.environ["MIN_SERVER"],
    "capabilities": capabilities,
    "kind": kind,
}
# Canonical JSON of all signed fields: sorted keys, no whitespace.
canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
manifest["signature"] = key.sign(canonical).hex()

out = os.environ["OUT"]
blob_path = os.path.join(out, f"{dep_id}-{version}.dep")
manifest_path = os.path.join(out, f"{dep_id}-{version}.manifest.json")
open(blob_path, "wb").write(blob)
open(manifest_path, "w").write(json.dumps(manifest, indent=2) + "\n")
print(f"[+] blob:     {blob_path} ({len(blob)} bytes, {cipher_name})")
print(f"[+] manifest: {manifest_path}")
print(f"[+] sha256:   {manifest['sha256']}")
PYEOF
