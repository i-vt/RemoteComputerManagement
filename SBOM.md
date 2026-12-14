# SBOM - Software Bill of Materials

Third-party crate dependencies of the RCM workspace. The full pinned
list lives in Cargo.lock; this file records every crate with the reason
it is in the tree. New entries must be added with name, version, date
and scope.

| Crate | Version | Date added | Reason | Scope |
|---|---|---|---|---|
| chacha20poly1305 | 0.10 | 2026-06-22 | XChaCha20-Poly1305 dep-blob cipher for the modular dependency system (RCM_DEP_CIPHER=xchacha20poly1305); AES-256-GCM (aes-gcm crate, already in tree) stays the default | src/agent/deps.rs (agent dep crypto) |

## Notes

- chacha20poly1305 0.10 shares the RustCrypto aead traits with the
  existing aes-gcm 0.10 dependency, so both ciphers sit behind one
  dispatch (DepCipher) with identical nonce-prepended wire format.
- No other new crates were introduced by the dependency-system work:
  HKDF-SHA256 is implemented over the existing hmac + sha2 crates,
  ed25519 verification uses the existing ed25519-dalek, and mlock uses
  the existing libc crate.

---

# SBOM - Dependency Depot (F2, server half)

New or changed dependencies for the modular dependency system.

## New crates

| Crate | Version | Why | Used by |
|---|---|---|---|
| chacha20poly1305 | 0.10.1 | XChaCha20-Poly1305 blob cipher option (RCM_DEP_CIPHER=xchacha20poly1305) | src/server/deps.rs |
| chacha20 | 0.9.1 | Transitive of chacha20poly1305 (coexists with chacha20 0.10.0 pulled by rand 0.10) | lock only |
| poly1305 | 0.8.0 | Transitive of chacha20poly1305 | lock only |
| multer | 2.1.0 | axum "multipart" feature (POST /api/deps upload) | axum |
| encoding_rs | 0.8.35 | Transitive of multer | lock only |
| spin | 0.9.8 | Transitive of multer (coexists with spin 0.5.2) | lock only |

## Feature changes

| Crate | Change | Why |
|---|---|---|
| axum | added "multipart" feature | multipart upload route for deps |

## Lock file notes

- aead 0.5.2 unchanged; the getrandom/rand_core flow for chacha20poly1305
  resolves through crypto-common/rand_core entries that already existed.
- cipher 0.4.4 gains the "zeroize" optional dep (enabled via chacha20 0.9's
  zeroize feature).
- rand 0.10.1's chacha20 reference is now version-qualified
  ("chacha20 0.10.0") because two chacha20 versions share the tree.
- No HKDF crate was added: HKDF-SHA256 is implemented over the existing
  hmac 0.12 + sha2 0.10 crates (RFC 5869, zero salt, single output block).

## Crypto inventory (depot)

- Master key: 32 bytes from RCM_DEP_MASTER_KEY (hex) or generated and
  persisted 0600 at ./data/dep_master.key (never inside the depot dir).
- Dep content key: HKDF-SHA256(master, info = b"rcm-dep" || id || "@" || version).
- Manifest signing: ed25519 key HKDF-derived from the master key
  (info = b"rcm-dep-sign"); signature over canonical JSON (sorted keys, no
  whitespace) of every manifest field except "signature".
- Blob ciphers: AES-256-GCM (12-byte nonce) or XChaCha20-Poly1305 (24-byte
  nonce); nonce prepended to ciphertext.
- Per-session delivery: AES-256-GCM wrap of the dep key under a random
  32-byte per-session key held in server memory (DashMap keyed by session id).

---

Component inventory for supply-chain review. Rust crate dependencies are
pinned in `Cargo.toml` / `Cargo.lock`; this file tracks tooling and
build-system components outside cargo.

## Build tooling

| Component | Version / source | Purpose | Required |
|-----------|------------------|-------------|----------|
| Rust nightly (pinned) | nightly-2026-08-22, `rust-toolchain.toml` | Agent builds (OPSEC flags) | yes |
| rust-src component | same channel | `-Zbuild-std` std rebuild | yes |
| mingw-w64 (gcc, windres, objcopy, nm) | distro package | Windows cross-builds, PE resources, PIC | Windows builds |
| osslsigncode | distro package | Authenticode signing | optional |
| openssl | distro package | Throwaway signing certs, key generation | yes |
| python3 | >= 3.6 | Dep packaging crypto + manifests | dep packaging |
| python3 `cryptography` | pip | AES-256-GCM, Ed25519 for `tools/package_dep.sh` | dep packaging |
| python3 `PyNaCl` | pip | XChaCha20-Poly1305 for `tools/package_dep.sh` | optional cipher |

## Dep packaging components (F3)

| Component | File | Purpose |
|-----------|------|---------|
| Dep packager | `tools/package_dep.sh` | Depot entry: encrypted blob + contract manifest |
| Crypto helper | `tools/dep_crypto.py` | HKDF-SHA256, AES-256-GCM / XChaCha20-Poly1305, Ed25519 sign |
| Packager test | `tools/package_dep_test.sh` | Syntax check + crypto roundtrip (skips gracefully) |
| Builder flags | `src/bin/builder.rs` | `--full`, `--deps`, `--deps-preload`, `--dep-abi` (skeleton is the default; `--skeleton` is a deprecated no-op) |
| Build codegen | `build.rs` section 6 | `dep_stamp.rs` + `embedded_deps.rs` into OUT_DIR |
| Feature groups | `Cargo.toml [features]` | `core`, `full`, `dep-ps`, `dep-injection`, `dep-media`, `dep-cred-native` (crate `default = ["full"]` is dev/CI-only; the builder ships `core`) |
| Skeleton stub layer | `src/agent/scripting/depstub.rs` | `DEP_MISSING:<dep id>` call-time stubs for gated natives |
| Env template | `.env.example` | `RCM_DEP_*` / `RCM_LOG_*` variables |
Dependency additions per feature branch. Root `Cargo.toml` and
`Cargo.lock` are the source of truth; this file records what was added,
when, and why.

## feat/a3-credcrypto

| Crate | Version | License | Purpose |
|-------|---------|---------|---------|
| `des` | 0.8.1 | MIT OR Apache-2.0 | DES/3DES (DES-EDE3-CBC) for the legacy Firefox NSS key4.db password-entry path (`pbeWithSha1AndTripleDES-CBC`). Pure Rust, RustCrypto project, builds on `cipher` 0.4 - the same version `aes` 0.8 and `cbc` 0.1 already pin, so no new transitive dependencies are introduced |

No other dependencies were added or changed on this branch. All remaining
crypto (AES-256-GCM, AES-CBC, PBKDF2, SHA-1/SHA-256, HMAC) reuses crates
already in the tree.

## feat/decoy-config

No dependency changes. The configurable sandbox decoy (`[selfdefense]`
config section, `RCM_SANDBOX_POLICY` / `RCM_DECOY_MESSAGE`, builder flags
`--sandbox-policy` / `--decoy-message`, C2Config pack version 0x03) reuses
crates already in the tree (serde, clap, std only).
