// src/server/deps.rs
//
// Dependency depot service - the server half of the modular dependency
// system (dep_abi "1.0.0"). The depot layout is FLAT, matching the F1
// packager (tools/package_dep.sh) output:
//
// index.json - signed-manifest index (atomically written)
// <id>-<version>.dep - AEAD ciphertext blob, nonce prepended
// <id>-<version>.manifest.json - signed manifest sidecar
//
// Crypto contract (canonical: src/agent/deps.rs + tools/package_dep.sh):
// - dep content key = HKDF-SHA256(master_key, salt = 32 zero bytes,
// info = b"rcm-dep" || id || "@" || version, 32 bytes out)
// - cipher from RCM_DEP_CIPHER ("aes256gcm" default | "xchacha20poly1305");
// random nonce prepended (12 / 24 bytes); no header/framing bytes
// - manifest fields exactly {"id","version","sha256","size","platforms",
// "min_agent_abi","min_server","capabilities","kind","signature"};
// sha256/size cover the ENCRYPTED blob (what the agent reassembles from
// dep_chunk messages and verifies end to end); signature = ed25519 (hex)
// over the canonical JSON of the other fields (sorted keys, compact).
// Depot at-rest manifests are signed with the HKDF-derived depot
// identity (b"rcm-dep-sign"); at push time the manifest is RE-SIGNED
// with the session per-build framework signing key, which is the key
// agents pin for manifest verification.
// - per-session delivery: the dep master key is wrapped with AES-256-GCM
// under a random per-session key held in server memory only.
//
// Master key source, in order: RCM_DEP_MASTER_KEY (64 hex chars), else a
// generated 32-byte key persisted 0600 at ./data/dep_master.key - NEVER
// inside the depot directory.
//
// Wire protocol (canonical: src/agent/deps.rs). All server -> agent dep
// messages are signed SecuredCommand strings:
// dep_session_key|<b64> 32-byte session wrap key
// dep_key|<b64 {"id","version","wrapped_key"}> dep master key wrapped
// (hex nonce||ct) under the
// session key
// dep_manifest|<b64 manifest json> signed for this build
// dep_chunk|<id>|<ver>|<idx>|<total>|<b64>|<chunk_sha256>
// dep_purge <id>|all, dep_list, dep_fetch <id>[@<version>] (plain commands)
// Agent -> server: DepEvent JSON objects {"type":"dep_event","id","version",
// "event","sha256"} on the outbound channel (TLS frame or HTTP result POST).
// A "request" event is answered by resolving the depot and pushing the dep;
// denials are ledger-recorded only (the protocol has no deny command - a
// denied auto-fetch simply times out agent-side).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use dashmap::DashMap;
use ed25519_dalek::{Signer, SigningKey, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use zeroize::Zeroize;

use crate::common::{try_send_session_command, SharedSessions};
use crate::config::{config, Config};
use crate::database::{self, DbPool};

/// Dependency ABI version this server implements.
pub const DEP_ABI: &str = "1.0.0";

pub const ENV_DEPOT_DIR: &str = "RCM_DEPOT_DIR";
pub const ENV_DEP_MASTER_KEY: &str = "RCM_DEP_MASTER_KEY";
pub const ENV_DEP_CIPHER: &str = "RCM_DEP_CIPHER";
pub const ENV_DEP_PRELOAD: &str = "RCM_DEP_PRELOAD";

pub const DEFAULT_DEPOT_DIR: &str = "/opt/rcm/depot";
/// Server data dir; holds the persisted master key (never the depot).
pub const DEFAULT_DATA_DIR: &str = "./data";
pub const MASTER_KEY_FILE: &str = "dep_master.key";

const INDEX_FILE: &str = "index.json";
/// Chunk size for blob staging over dep_chunk (1 MiB ciphertext per chunk).
const DEP_CHUNK_BYTES: usize = 1024 * 1024;

/// Allowed manifest "kind" values.
pub const DEP_KINDS: [&str; 6] = ["rhai", "pe", "shellcode", "ps1", "py", "rules"];

// ── Settings ─────────────────────────────────────────────────────────────────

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

    fn parse(value: &str, source: &str) -> Result<DepCipher, String> {
        match value {
            "aes256gcm" => Ok(DepCipher::Aes256Gcm),
            "xchacha20poly1305" => Ok(DepCipher::XChaCha20Poly1305),
            other => Err(format!(
                "{} must be \"aes256gcm\" or \"xchacha20poly1305\", got \"{}\"",
                source, other
            )),
        }
    }
}

/// Fully resolved depot settings: env vars override the [deps] TOML section.
#[derive(Debug, Clone)]
pub struct DepsSettings {
    pub depot_dir: PathBuf,
    pub cipher: DepCipher,
    pub master_key: [u8; 32],
    pub preload: Vec<String>,
}

impl Drop for DepsSettings {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

/// Validate every RCM_DEP_* and RCM_LOG_* variable that is SET, without any
/// side effects. Called at server startup; any error names the bad variable.
pub fn validate_env() -> Result<(), String> {
    if let Ok(v) = std::env::var(ENV_DEPOT_DIR) {
        if v.trim().is_empty() {
            return Err(format!("{} is set but empty", ENV_DEPOT_DIR));
        }
    }
    if let Ok(v) = std::env::var(ENV_DEP_CIPHER) {
        DepCipher::parse(v.trim(), ENV_DEP_CIPHER)?;
    }
    if let Ok(v) = std::env::var(ENV_DEP_MASTER_KEY) {
        parse_master_key(&v)?;
    }
    if let Ok(v) = std::env::var(ENV_DEP_PRELOAD) {
        for entry in v.split(',') {
            let entry = entry.trim();
            if !entry.is_empty() {
                validate_dep_component(entry.split('@').next().unwrap_or(""))
                    .map_err(|e| format!("{} entry \"{}\": {}", ENV_DEP_PRELOAD, entry, e))?;
            }
        }
    }
    // RCM_LOG_DIR / RCM_LOG_MAX_FILE_MB / RCM_LOG_MAX_TOTAL_MB
    crate::logging::LogConfig::from_env()?;
    // depot bootstrap switch (RCM_DEPOT_SRC is a plain
    // path and needs no validation).
    if let Ok(v) = std::env::var(crate::server::depot_build::ENV_DEPOT_AUTOBOOTSTRAP) {
        if !v.trim().is_empty() {
            match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" | "0" | "false" | "no" | "off" => {}
                other => {
                    return Err(format!(
                        "{}: value '{}' is not a boolean (use true/false)",
                        crate::server::depot_build::ENV_DEPOT_AUTOBOOTSTRAP,
                        other
                    ))
                }
            }
        }
    }
    Ok(())
}

fn parse_master_key(value: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(value.trim()).map_err(|_| {
        format!("{} must be 64 hex characters (32 bytes)", ENV_DEP_MASTER_KEY)
    })?;
    raw.try_into().map_err(|_| {
        format!("{} must be 64 hex characters (32 bytes)", ENV_DEP_MASTER_KEY)
    })
}

/// Load the persisted master key, or generate and persist a fresh one (0600).
fn load_or_create_master_key(data_dir: &Path) -> Result<[u8; 32], String> {
    let path = data_dir.join(MASTER_KEY_FILE);
    if path.exists() {
        let raw = std::fs::read(&path)
            .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        return raw.as_slice().try_into().map_err(|_| {
            format!("{} must contain exactly 32 bytes", path.display())
        });
    }
    let mut key = [0u8; 32];
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(&mut key);
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("cannot create data dir {}: {}", data_dir.display(), e))?;
    {
        use std::io::Write as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path)
            .map_err(|e| format!("cannot create {}: {}", path.display(), e))?;
        f.write_all(&key)
            .map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
    }
    Ok(key)
}

/// Resolve the effective depot settings: RCM_DEP_* env vars win over the
/// [deps] TOML section, which wins over the embedded defaults. The master key
/// comes from RCM_DEP_MASTER_KEY or ./data/dep_master.key (never the depot).
pub fn resolve_settings(cfg: &Config) -> Result<DepsSettings, String> {
    validate_env()?;

    let depot_dir = match std::env::var(ENV_DEPOT_DIR) {
        Ok(v) => PathBuf::from(v.trim()),
        Err(_) => PathBuf::from(&cfg.deps.depot_dir),
    };
    let cipher = match std::env::var(ENV_DEP_CIPHER) {
        Ok(v) => DepCipher::parse(v.trim(), ENV_DEP_CIPHER)?,
        Err(_) => DepCipher::parse(cfg.deps.cipher.trim(), "deps.cipher")?,
    };
    let master_key = match std::env::var(ENV_DEP_MASTER_KEY) {
        Ok(v) => parse_master_key(&v)?,
        Err(_) => load_or_create_master_key(Path::new(DEFAULT_DATA_DIR))?,
    };
    let preload = match std::env::var(ENV_DEP_PRELOAD) {
        Ok(v) => v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => cfg.deps.preload.clone(),
    };
    Ok(DepsSettings { depot_dir, cipher, master_key, preload })
}

/// Convenience: resolve from the process-wide config.
pub fn settings() -> Result<DepsSettings, String> {
    resolve_settings(config())
}

// ── Crypto primitives ────────────────────────────────────────────────────────

/// HKDF-SHA256 (RFC 5869), salt = 32 zero bytes, single 32-byte output block.
/// The canonical implementation lives with the dep ABI consumer in
/// src/agent/deps.rs; delegating keeps every packager (Depot::add,
/// depot_build, tools/package_dep.sh) and the agent on one derivation -
/// a drifted copy here once made every dep decrypt fail agent-side.
pub fn hkdf_sha256(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let okm = crate::agent::deps::hkdf_sha256(ikm, None, info, 32)
        .expect("32-byte HKDF output is within the RFC 5869 limit");
    okm.try_into().expect("HKDF output is exactly 32 bytes")
}

/// Per-dep content key: HKDF-SHA256(master, b"rcm-dep" || id || "@" || version).
pub fn dep_key(master: &[u8; 32], id: &str, version: &str) -> [u8; 32] {
    let mut info = Vec::with_capacity(7 + id.len() + 1 + version.len());
    info.extend_from_slice(b"rcm-dep");
    info.extend_from_slice(id.as_bytes());
    info.push(b'@');
    info.extend_from_slice(version.as_bytes());
    hkdf_sha256(master, &info)
}

/// The depot signing key is HKDF-derived from the master key under its own
/// info label, so the master secret alone reproduces the ed25519 identity.
pub fn signing_key_for(master: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&hkdf_sha256(master, b"rcm-dep-sign"))
}

/// Encrypt with a fresh random nonce prepended to the ciphertext.
pub fn encrypt_blob(cipher: DepCipher, key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{Aead, KeyInit};
    use rand::RngCore;
    match cipher {
        DepCipher::Aes256Gcm => {
            let c = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
            let mut nonce = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            let ct = c
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plaintext)
                .map_err(|_| "aes256gcm encrypt failed".to_string())?;
            let mut out = nonce.to_vec();
            out.extend_from_slice(&ct);
            Ok(out)
        }
        DepCipher::XChaCha20Poly1305 => {
            let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| e.to_string())?;
            let mut nonce = [0u8; 24];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            let ct = c
                .encrypt(chacha20poly1305::XNonce::from_slice(&nonce), plaintext)
                .map_err(|_| "xchacha20poly1305 encrypt failed".to_string())?;
            let mut out = nonce.to_vec();
            out.extend_from_slice(&ct);
            Ok(out)
        }
    }
}

/// Decrypt a nonce-prepended blob produced by encrypt_blob.
pub fn decrypt_blob(cipher: DepCipher, key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{Aead, KeyInit};
    let nonce_len = match cipher {
        DepCipher::Aes256Gcm => 12,
        DepCipher::XChaCha20Poly1305 => 24,
    };
    if blob.len() < nonce_len + 16 {
        return Err("blob too short (nonce + tag)".to_string());
    }
    let (nonce, ct) = blob.split_at(nonce_len);
    match cipher {
        DepCipher::Aes256Gcm => {
            let c = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
            c.decrypt(aes_gcm::Nonce::from_slice(nonce), ct)
                .map_err(|_| "aes256gcm decrypt failed (wrong key or tampered blob)".to_string())
        }
        DepCipher::XChaCha20Poly1305 => {
            let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| e.to_string())?;
            c.decrypt(chacha20poly1305::XNonce::from_slice(nonce), ct)
                .map_err(|_| {
                    "xchacha20poly1305 decrypt failed (wrong key or tampered blob)".to_string()
                })
        }
    }
}

/// Wrap a dep key under a per-session key: AES-256-GCM, nonce prepended.
pub fn wrap_dep_key(session_key: &[u8; 32], dep_key: &[u8; 32]) -> Vec<u8> {
    encrypt_blob(DepCipher::Aes256Gcm, session_key, dep_key).expect("wrap key encrypt")
}

/// Inverse of wrap_dep_key (used by tests and any in-process consumer).
pub fn unwrap_dep_key(session_key: &[u8; 32], wrapped: &[u8]) -> Result<[u8; 32], String> {
    let raw = decrypt_blob(DepCipher::Aes256Gcm, session_key, wrapped)?;
    raw.as_slice()
        .try_into()
        .map_err(|_| "wrapped key payload must be 32 bytes".to_string())
}

// ── Manifest ─────────────────────────────────────────────────────────────────

/// Dependency manifest. The signature is ed25519 (hex) over the canonical
/// JSON of every other field (keys sorted, no whitespace).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DepManifest {
    pub id: String,
    pub version: String,
    /// SHA-256 (hex) of the ENCRYPTED dep blob (canonical: F1 packager; the
    /// agent verifies the reassembled ciphertext against this).
    pub sha256: String,
    /// Ciphertext size in bytes.
    pub size: u64,
    pub platforms: Vec<String>,
    pub min_agent_abi: String,
    pub min_server: String,
    pub capabilities: Vec<String>,
    pub kind: String,
    pub signature: String,
}

/// Canonical JSON bytes of the signed manifest fields: keys sorted via
/// BTreeMap, compact serialization (serde_json adds no whitespace).
pub fn canonical_manifest_bytes(m: &DepManifest) -> Vec<u8> {
    let mut map: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    map.insert("capabilities", serde_json::json!(m.capabilities));
    map.insert("id", serde_json::json!(m.id));
    map.insert("kind", serde_json::json!(m.kind));
    map.insert("min_agent_abi", serde_json::json!(m.min_agent_abi));
    map.insert("min_server", serde_json::json!(m.min_server));
    map.insert("platforms", serde_json::json!(m.platforms));
    map.insert("sha256", serde_json::json!(m.sha256));
    map.insert("size", serde_json::json!(m.size));
    map.insert("version", serde_json::json!(m.version));
    serde_json::to_vec(&map).expect("canonical manifest serialization")
}

pub fn sign_manifest(signing: &SigningKey, m: &mut DepManifest) {
    let sig = signing.sign(&canonical_manifest_bytes(m));
    m.signature = hex::encode(sig.to_bytes());
}

/// Verify the manifest signature against the depot signing identity.
pub fn verify_manifest(verify: &ed25519_dalek::VerifyingKey, m: &DepManifest) -> bool {
    let sig_bytes = match hex::decode(&m.signature) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let sig_arr: [u8; 64] = match sig_bytes.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    verify.verify(&canonical_manifest_bytes(m), &sig).is_ok()
}

/// Parse a strict "x.y.z" version triple (canonical: src/agent/deps.rs).
pub fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    let mut it = s.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// true when `have` >= `want` (semver). Unparseable inputs never satisfy.
pub fn semver_satisfies(have: &str, want: &str) -> bool {
    match (parse_semver(have), parse_semver(want)) {
        (Some(h), Some(w)) => h >= w,
        _ => false,
    }
}

/// Validate a depot path component (id, version): strict charset so ids can
/// never escape the depot layout or break wire framing.
pub fn validate_dep_component(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 128 {
        return Err("must be 1-128 characters".to_string());
    }
    if s == "." || s == ".." {
        return Err("\".\" and \"..\" are not valid components".to_string());
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err("only [A-Za-z0-9._-] allowed".to_string());
    }
    Ok(())
}

/// Validate the operator-supplied manifest fields (everything except sha256,
/// size and signature, which the server computes).
pub fn validate_manifest_fields(
    id: &str,
    version: &str,
    platforms: &[String],
    min_agent_abi: &str,
    min_server: &str,
    kind: &str,
) -> Result<(), String> {
    validate_dep_component(id).map_err(|e| format!("id: {}", e))?;
    validate_dep_component(version).map_err(|e| format!("version: {}", e))?;
    if parse_semver(version).is_none() {
        return Err(format!("version \"{}\" is not semver (x.y.z)", version));
    }
    if !DEP_KINDS.contains(&kind) {
        return Err(format!("kind must be one of {:?}", DEP_KINDS));
    }
    if parse_semver(min_agent_abi).is_none() {
        return Err(format!("min_agent_abi \"{}\" is not semver", min_agent_abi));
    }
    if parse_semver(min_server).is_none() {
        return Err(format!("min_server \"{}\" is not semver", min_server));
    }
    if platforms.is_empty() {
        return Err("platforms must not be empty (use \"any\")".to_string());
    }
    for p in platforms {
        validate_dep_component(p).map_err(|e| format!("platform \"{}\": {}", p, e))?;
    }
    Ok(())
}

// ── Depot index ─────────────────────────────────────────────────────────────

/// One indexed depot entry: signed manifest plus server-side bookkeeping.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepEntry {
    pub manifest: DepManifest,
    pub deprecated: bool,
    pub added_at: String,
    pub added_by: String,
    pub cipher: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DepotIndex {
    #[serde(default = "default_index_version")]
    version: u32,
    #[serde(default)]
    deps: Vec<DepEntry>,
}

fn default_index_version() -> u32 {
    1
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)
            .map_err(|e| format!("cannot create {}: {}", tmp.display(), e))?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("cannot write {}: {}", tmp.display(), e))?;
    }
    std::fs::rename(&tmp, path)
        .map_err(|e| format!("cannot rename {} -> {}: {}", tmp.display(), path.display(), e))
}

// ── Depot service ────────────────────────────────────────────────────────────

pub struct Depot {
    dir: PathBuf,
    cipher: DepCipher,
    master_key: [u8; 32],
    signing: SigningKey,
    preload: Vec<String>,
    index: Mutex<DepotIndex>,
}

impl Drop for Depot {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl Depot {
    /// Open (or create) a depot. The index is loaded and every manifest
    /// signature is verified; entries that fail verification are dropped and
    /// error-logged rather than silently trusted.
    pub fn open(settings: &DepsSettings) -> Result<Arc<Depot>, String> {
        std::fs::create_dir_all(&settings.depot_dir)
            .map_err(|e| format!("cannot create depot {}: {}", settings.depot_dir.display(), e))?;

        let index_path = settings.depot_dir.join(INDEX_FILE);
        let mut index: DepotIndex = match std::fs::read(&index_path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                format!("depot index {} is corrupt: {}", index_path.display(), e)
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => DepotIndex {
                version: default_index_version(),
                deps: Vec::new(),
            },
            Err(e) => return Err(format!("cannot read {}: {}", index_path.display(), e)),
        };

        let signing = signing_key_for(&settings.master_key);
        let verifying = signing.verifying_key();
        let before = index.deps.len();
        index.deps.retain(|e| {
            let ok = verify_manifest(&verifying, &e.manifest)
                && settings
                    .depot_dir
                    .join(format!("{}-{}.dep", e.manifest.id, e.manifest.version))
                    .is_file();
            if !ok {
                crate::logging::log(crate::logging::Level::Error,
                    "deps", None,
                    "dropping depot entry with bad signature or missing blob",
                    serde_json::json!({
                        "id": e.manifest.id,
                        "version": e.manifest.version,
                    }),
                );
            }
            ok
        });
        if index.deps.len() != before {
            warn!(
                dropped = before - index.deps.len(),
                "Depot entries failed verification and were dropped"
            );
        }

        Ok(Arc::new(Depot {
            dir: settings.depot_dir.clone(),
            cipher: settings.cipher,
            master_key: settings.master_key,
            signing,
            preload: settings.preload.clone(),
            index: Mutex::new(index),
        }))
    }

    /// Flat F1-packager layout: <depot>/<id>-<version>.dep
    fn blob_path(&self, id: &str, version: &str) -> PathBuf {
        self.dir.join(format!("{}-{}.dep", id, version))
    }

    /// Flat F1-packager layout: <depot>/<id>-<version>.manifest.json
    fn manifest_path(&self, id: &str, version: &str) -> PathBuf {
        self.dir.join(format!("{}-{}.manifest.json", id, version))
    }

    fn save_index(&self, index: &DepotIndex) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(index).map_err(|e| e.to_string())?;
        atomic_write(&self.dir.join(INDEX_FILE), &bytes)
    }

    /// Depot at-rest signing identity (HKDF-derived). NOTE: agents do NOT
    /// pin this key; wire manifests are re-signed per build at push time.
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing.verifying_key()
    }

    /// Hex of the depot at-rest verifying key.
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    pub fn cipher(&self) -> DepCipher {
        self.cipher
    }

    pub fn preload_list(&self) -> &[String] {
        &self.preload
    }

    /// Add a dep from plaintext bytes: hash, encrypt, sign, store, index.
    /// An existing id+version pair is replaced (re-upload = re-issue).
    pub fn add(
        &self,
        id: &str,
        version: &str,
        kind: &str,
        platforms: Vec<String>,
        capabilities: Vec<String>,
        min_agent_abi: &str,
        min_server: &str,
        plaintext: &[u8],
        added_by: &str,
    ) -> Result<DepManifest, String> {
        validate_manifest_fields(id, version, &platforms, min_agent_abi, min_server, kind)?;
        if plaintext.is_empty() {
            return Err("dep payload must not be empty".to_string());
        }

        let key = dep_key(&self.master_key, id, version);
        let blob = encrypt_blob(self.cipher, &key, plaintext)?;
        // sha256/size cover the ENCRYPTED blob: that is what the agent
        // reassembles from dep_chunk messages and verifies end to end
        // (canonical contract: tools/package_dep.sh).
        let sha256 = hex::encode(Sha256::digest(&blob));
        let size = blob.len() as u64;

        atomic_write(&self.blob_path(id, version), &blob)?;

        let mut manifest = DepManifest {
            id: id.to_string(),
            version: version.to_string(),
            sha256,
            size,
            platforms,
            min_agent_abi: min_agent_abi.to_string(),
            min_server: min_server.to_string(),
            capabilities,
            kind: kind.to_string(),
            signature: String::new(),
        };
        sign_manifest(&self.signing, &mut manifest);
        // Sidecar manifest next to the blob (flat F1-packager layout), so a
        // depot directory is inspectable/copyable without the index.
        let sidecar = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
        atomic_write(&self.manifest_path(id, version), &sidecar)?;

        let entry = DepEntry {
            manifest: manifest.clone(),
            deprecated: false,
            added_at: Utc::now().to_rfc3339(),
            added_by: added_by.to_string(),
            cipher: self.cipher.as_str().to_string(),
        };

        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        index
            .deps
            .retain(|e| !(e.manifest.id == id && e.manifest.version == version));
        index.deps.push(entry);
        if let Err(e) = self.save_index(&index) {
            crate::logging::log(crate::logging::Level::Error,
                "deps", None,
                "depot index save failed after dep add",
                serde_json::json!({"id": id, "version": version, "error": e}),
            );
            return Err(e);
        }
        info!(dep_id = id, version, "Depot dep added");
        Ok(manifest)
    }

    pub fn get(&self, id: &str, version: &str) -> Option<DepEntry> {
        let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        index
            .deps
            .iter()
            .find(|e| e.manifest.id == id && e.manifest.version == version)
            .cloned()
    }

    pub fn list(&self) -> Vec<DepEntry> {
        let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        index.deps.clone()
    }

    /// Tombstone one version: it stays in the index (audit trail) but is
    /// excluded from resolution and delivery.
    pub fn deprecate(&self, id: &str, version: &str) -> Result<(), String> {
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        let entry = index
            .deps
            .iter_mut()
            .find(|e| e.manifest.id == id && e.manifest.version == version)
            .ok_or_else(|| format!("dep {}@{} not found", id, version))?;
        entry.deprecated = true;
        let result = self.save_index(&index);
        if let Err(ref e) = result {
            crate::logging::log(crate::logging::Level::Error,
                "deps", None,
                "depot index save failed after deprecate",
                serde_json::json!({"id": id, "version": version, "error": e}),
            );
        }
        result
    }

    /// Compatibility check against an agent's reported dep_abi and platform.
    /// Err carries an operator/agent-readable reason.
    pub fn compatible(
        entry: &DepEntry,
        agent_abi: &str,
        platform: &str,
    ) -> Result<(), String> {
        if entry.deprecated {
            return Err("dep is deprecated".to_string());
        }
        if agent_abi.is_empty() {
            return Err("agent reports no dep ABI".to_string());
        }
        if !semver_satisfies(agent_abi, &entry.manifest.min_agent_abi) {
            return Err(format!(
                "agent abi {} < min_agent_abi {}",
                agent_abi, entry.manifest.min_agent_abi
            ));
        }
        if !semver_satisfies(env!("CARGO_PKG_VERSION"), &entry.manifest.min_server) {
            return Err(format!(
                "server {} < min_server {}",
                env!("CARGO_PKG_VERSION"),
                entry.manifest.min_server
            ));
        }
        let platforms = &entry.manifest.platforms;
        // Sessions report "os-arch" (e.g. "windows-x86_64"); manifests may
        // target the bare OS name ("windows") or the full string. Match both.
        let os_name = platform.split('-').next().unwrap_or(platform);
        if !platforms.iter().any(|p| p == "any" || p == "*")
            && (platform.is_empty()
                || !platforms.iter().any(|p| p == platform || p == os_name))
        {
            return Err(format!(
                "platform \"{}\" not in {:?}",
                platform, platforms
            ));
        }
        Ok(())
    }

    /// Resolve a capability to the newest compatible, non-deprecated dep.
    pub fn resolve(
        &self,
        capability: &str,
        agent_abi: &str,
        platform: &str,
    ) -> Option<DepEntry> {
        let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        index
            .deps
            .iter()
            .filter(|e| {
                e.manifest.capabilities.iter().any(|c| c == capability)
                    && Self::compatible(e, agent_abi, platform).is_ok()
            })
            .max_by_key(|e| parse_semver(&e.manifest.version).unwrap_or((0, 0, 0)))
            .cloned()
    }

    /// Resolve an explicit dep id (pinned version or newest compatible).
    pub fn resolve_id(
        &self,
        id: &str,
        version: Option<&str>,
        agent_abi: &str,
        platform: &str,
    ) -> Result<DepEntry, String> {
        let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        match version {
            Some(v) => {
                let entry = index
                    .deps
                    .iter()
                    .find(|e| e.manifest.id == id && e.manifest.version == v)
                    .ok_or_else(|| format!("dep {}@{} not found", id, v))?;
                Self::compatible(entry, agent_abi, platform)?;
                Ok(entry.clone())
            }
            None => index
                .deps
                .iter()
                .filter(|e| {
                    e.manifest.id == id
                        && Self::compatible(e, agent_abi, platform).is_ok()
                })
                .max_by_key(|e| parse_semver(&e.manifest.version).unwrap_or((0, 0, 0)))
                .cloned()
                .ok_or_else(|| format!("no compatible version of dep {}", id)),
        }
    }

    /// Read the ciphertext blob for an indexed entry.
    pub fn read_blob(&self, entry: &DepEntry) -> Result<Vec<u8>, String> {
        std::fs::read(self.blob_path(&entry.manifest.id, &entry.manifest.version))
            .map_err(|e| format!("cannot read blob {}@{}: {}", entry.manifest.id, entry.manifest.version, e))
    }

    /// Decrypt an entry's blob back to plaintext (tests and self-checks).
    pub fn decrypt_entry(&self, entry: &DepEntry) -> Result<Vec<u8>, String> {
        let blob = self.read_blob(entry)?;
        // Manifest sha256 covers the ciphertext; verify before decrypting.
        if hex::encode(Sha256::digest(&blob)) != entry.manifest.sha256 {
            return Err("blob sha256 mismatch with manifest".to_string());
        }
        let key = dep_key(&self.master_key, &entry.manifest.id, &entry.manifest.version);
        decrypt_blob(self.cipher, &key, &blob)
    }

    pub fn stats(&self) -> DepotStats {
        let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        let mut deprecated = 0usize;
        let mut total_bytes = 0u64;
        for e in &index.deps {
            *kinds.entry(e.manifest.kind.clone()).or_insert(0) += 1;
            if e.deprecated {
                deprecated += 1;
            }
            total_bytes += self
                .blob_path(&e.manifest.id, &e.manifest.version)
                .metadata()
                .map(|m| m.len())
                .unwrap_or(0);
        }
        DepotStats {
            total: index.deps.len(),
            deprecated,
            total_blob_bytes: total_bytes,
            kinds,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DepotStats {
    pub total: usize,
    pub deprecated: usize,
    pub total_blob_bytes: u64,
    pub kinds: BTreeMap<String, usize>,
}

// ── Process-wide depot handle ────────────────────────────────────────────────

static GLOBAL_DEPOT: OnceLock<Arc<Depot>> = OnceLock::new();

/// Initialize the process-wide depot. Repeated calls return the existing
/// instance (settings are resolved once, at startup).
pub fn init_global(settings: &DepsSettings) -> Result<Arc<Depot>, String> {
    if let Some(d) = GLOBAL_DEPOT.get() {
        return Ok(d.clone());
    }
    let depot = Depot::open(settings)?;
    Ok(GLOBAL_DEPOT.get_or_init(|| depot).clone())
}

pub fn global() -> Option<Arc<Depot>> {
    GLOBAL_DEPOT.get().cloned()
}

// ── Per-session wrap keys ────────────────────────────────────────────────────

/// Per-session AES-256-GCM wrap keys, held in server memory only and keyed
/// by session id. Dropped when the session closes.
pub struct SessionKeyRing {
    keys: DashMap<u32, [u8; 32]>,
}

impl SessionKeyRing {
    fn new() -> Self {
        SessionKeyRing { keys: DashMap::new() }
    }

    /// Get or create the wrap key for a session.
    pub fn key_for(&self, session_id: u32) -> [u8; 32] {
        if let Some(k) = self.keys.get(&session_id) {
            return *k;
        }
        let mut key = [0u8; 32];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut key);
        *self.keys.entry(session_id).or_insert(key)
    }

    pub fn drop(&self, session_id: u32) {
        self.keys.remove(&session_id);
    }
}

static KEYRING: OnceLock<SessionKeyRing> = OnceLock::new();

pub fn session_keyring() -> &'static SessionKeyRing {
    KEYRING.get_or_init(SessionKeyRing::new)
}

// ── Tasking integration ─────────────────────────────────────────────────────

/// Max chunks staged for one blob push (queue-depth guard).
const MAX_DEP_BLOB_CHUNKS: usize = 128;

impl Depot {
    /// Build the ordered F1-protocol command list delivering one dep to a
    /// session (canonical wire format: src/agent/deps.rs header):
    /// dep_session_key, dep_key, dep_manifest, then dep_chunk x N. The
    /// manifest is re-signed with the session per-build framework signing
    /// key - agents pin that key for manifest verification, while the depot
    /// at-rest signature uses the HKDF-derived depot identity.
    pub fn stage_commands(
        &self,
        sess_id: u32,
        entry: &DepEntry,
        signing: &SigningKey,
    ) -> Result<Vec<String>, String> {
        let blob = self.read_blob(entry)?;
        let n = blob.len().div_ceil(DEP_CHUNK_BYTES).max(1);
        if n > MAX_DEP_BLOB_CHUNKS {
            return Err(format!(
                "blob {}@{} too large to stage ({} chunks > {})",
                entry.manifest.id, entry.manifest.version, n, MAX_DEP_BLOB_CHUNKS
            ));
        }
        let session_key = session_keyring().key_for(sess_id);
        // Wire contract (dep ABI 1.0.0, src/agent/deps.rs): dep_key
        // transports the dep MASTER key wrapped under the session key and
        // the agent derives the content key itself via
        // HKDF-SHA256(master, "rcm-dep"+id+"@"+version). Wrapping the
        // already-derived content key here made the agent derive a second
        // time, so every blob decrypt failed with aead::Error.
        let wrapped = wrap_dep_key(&session_key, &self.master_key);

        // Re-sign for the receiving build so agent-side verification (which
        // pins the build framework key) succeeds.
        let mut wire_manifest = entry.manifest.clone();
        wire_manifest.signature = String::new();
        sign_manifest(signing, &mut wire_manifest);
        let manifest_json = serde_json::to_vec(&wire_manifest)
            .map_err(|e| format!("manifest serialize: {}", e))?;

        let mut cmds = Vec::with_capacity(n + 3);
        cmds.push(format!("dep_session_key|{}", BASE64.encode(session_key)));
        let key_msg = serde_json::json!({
            "id": entry.manifest.id,
            "version": entry.manifest.version,
            "wrapped_key": hex::encode(wrapped),
        });
        cmds.push(format!(
            "dep_key|{}",
            BASE64.encode(serde_json::to_vec(&key_msg).map_err(|e| e.to_string())?)
        ));
        cmds.push(format!("dep_manifest|{}", BASE64.encode(manifest_json)));
        for (i, chunk) in blob.chunks(DEP_CHUNK_BYTES).enumerate() {
            cmds.push(format!(
                "dep_chunk|{}|{}|{}|{}|{}|{}",
                entry.manifest.id,
                entry.manifest.version,
                i,
                n,
                BASE64.encode(chunk),
                hex::encode(Sha256::digest(chunk)),
            ));
        }
        Ok(cmds)
    }
}

/// Record one agent-emitted dep_event (F1 wire object {"type":"dep_event",
/// "id","version","event","sha256"}) into the session dep ledger. Returns a
/// short operator-visible status string.
pub fn handle_dep_event(db: &DbPool, sess_id: u32, ev: &crate::common::DepEvent) -> String {
    if ev.r#type != "dep_event" {
        return "dep_event rejected (bad type)".to_string();
    }
    if validate_dep_component(&ev.id).is_err()
        || (!ev.version.is_empty() && validate_dep_component(&ev.version).is_err())
        || ev.event.is_empty()
        || ev.event.len() > 64
    {
        return "dep_event rejected (bad fields)".to_string();
    }
    let conn = match db.get() {
        Ok(c) => c,
        Err(e) => return format!("dep_event dropped (db): {}", e),
    };
    let sha = if ev.sha256.is_empty() { None } else { Some(ev.sha256.as_str()) };
    match database::record_dep_event(&conn, sess_id, &ev.id, &ev.version, sha, &ev.event) {
        Ok(_) => format!(
            "dep_event recorded: {}@{} {}",
            ev.id, ev.version, ev.event
        ),
        Err(e) => format!("dep_event dropped (db): {}", e),
    }
}

/// Full inbound processing for one dep_event: record it, and when the event
/// is a fetch "request", resolve the depot and push the dep to the
/// requesting session. Denials are ledger-recorded only (the F1 protocol
/// has no deny command; a denied auto-fetch simply times out agent-side).
pub fn process_dep_event(
    db: &DbPool,
    sessions: &SharedSessions,
    sess_id: u32,
    ev: &crate::common::DepEvent,
) -> String {
    let status = handle_dep_event(db, sess_id, ev);
    if ev.event != "request" {
        return status;
    }
    let deny = |reason: String| -> String {
        if let Ok(conn) = db.get() {
            let _ = database::record_dep_event(
                &conn, sess_id, &ev.id, &ev.version, None, "denied",
            );
        }
        format!("dep request denied: {}", reason)
    };
    let depot = match global() {
        Some(d) => d,
        None => return deny("depot unavailable".to_string()),
    };
    let (abi, platform) = match sessions.get(&sess_id) {
        Some(s) => (s.dep_abi.clone(), s.platform.clone()),
        None => return deny("session offline".to_string()),
    };
    let version = if ev.version.is_empty() { None } else { Some(ev.version.as_str()) };
    let entry = match depot.resolve_id(&ev.id, version, &abi, &platform) {
        Ok(e) => e,
        Err(e) => return deny(e),
    };
    match push_dep_to_session(&depot, sessions, db, sess_id, &entry, "fetch") {
        Ok(_) => format!(
            "dep granted: {}@{} ({} bytes blob)",
            entry.manifest.id, entry.manifest.version, entry.manifest.size
        ),
        Err(e) => deny(e),
    }
}

/// Send the staged dep commands (session key, dep key, manifest, chunks)
/// to a live session and record the ledger event named by `event`.
pub fn push_dep_to_session(
    depot: &Depot,
    sessions: &SharedSessions,
    db: &DbPool,
    sess_id: u32,
    entry: &DepEntry,
    event: &str,
) -> Result<(), String> {
    let (tx, signing) = match sessions.get(&sess_id) {
        Some(s) => (s.tx.clone(), s.signing_key.clone()),
        None => return Err("session offline".to_string()),
    };
    let cmds = depot.stage_commands(sess_id, entry, &signing)?;
    for cmd in cmds {
        if !try_send_session_command(sess_id, &tx, cmd, None) {
            return Err("session command queue rejected command".to_string());
        }
    }
    if let Ok(conn) = db.get() {
        if let Err(e) = database::record_dep_event(
            &conn,
            sess_id,
            &entry.manifest.id,
            &entry.manifest.version,
            Some(&entry.manifest.sha256),
            event,
        ) {
            crate::logging::log(crate::logging::Level::Error,
                "deps", None,
                "session dep ledger write failed",
                serde_json::json!({"session_id": sess_id, "error": e.to_string()}),
            );
        }
    }
    Ok(())
}

/// Session-open preload hook: push every id from RCM_DEP_PRELOAD that the
/// agent does not already report as cached and that resolves cleanly.
/// Failures skip the dep (preload is a recommendation, not a hard task).
pub fn spawn_preload(sess_id: u32, sessions: SharedSessions, db: DbPool) {
    tokio::spawn(async move {
        // Let auto-recon commands land in the queue first.
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        let depot = match global() {
            Some(d) => d,
            None => return,
        };
        let preload = depot.preload_list().to_vec();
        if preload.is_empty() {
            return;
        }
        let (abi, platform, cached) = match sessions.get(&sess_id) {
            Some(s) => (s.dep_abi.clone(), s.platform.clone(), s.cached_deps.clone()),
            None => return,
        };
        for item in preload {
            let (id, version) = match item.split_once('@') {
                Some((i, v)) => (i.to_string(), Some(v.to_string())),
                None => (item.clone(), None),
            };
            let already_cached = cached.iter().any(|c| {
                c.id == id && version.as_deref().map(|v| v == c.version).unwrap_or(false)
                    || (c.id == id && version.is_none())
            });
            if already_cached {
                continue;
            }
            if let Ok(entry) = depot.resolve_id(&id, version.as_deref(), &abi, &platform) {
                if cached.iter().any(|c| c.id == entry.manifest.id
                    && c.version == entry.manifest.version)
                {
                    continue;
                }
                if let Err(e) =
                    push_dep_to_session(&depot, &sessions, &db, sess_id, &entry, "preload")
                {
                    warn!(sess_id, dep_id = %id, error = %e, "Dep preload push failed");
                }
            }
        }
    });
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{session_command_channel, Session, SessionTransport};
    use r2d2::Pool;
    use r2d2_sqlite::SqliteConnectionManager;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn test_master() -> [u8; 32] {
        let mut m = [0u8; 32];
        for (i, b) in m.iter_mut().enumerate() {
            *b = i as u8;
        }
        m
    }

    fn test_settings(dir: &Path, cipher: DepCipher) -> DepsSettings {
        DepsSettings {
            depot_dir: dir.to_path_buf(),
            cipher,
            master_key: test_master(),
            preload: Vec::new(),
        }
    }

    fn test_db() -> DbPool {
        let mgr = SqliteConnectionManager::memory();
        let pool = Pool::builder().max_size(1).build(mgr).unwrap();
        pool.get()
            .unwrap()
            .execute_batch(crate::database::SESSION_DEPS_DDL)
            .unwrap();
        pool
    }

    fn test_session(sid: u32, abi: &str, platform: &str) -> (SharedSessions, tokio::sync::mpsc::Receiver<(String, Option<tokio::sync::oneshot::Sender<u64>>)>) {
        let (tx, rx) = session_command_channel(64);
        let sessions: SharedSessions = Arc::new(DashMap::new());
        sessions.insert(
            sid,
            Session {
                id: sid,
                transport: SessionTransport::Http,
                computer_id: "cid".into(),
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4444),
                hostname: "host".into(),
                os: "linux".into(),
                tx,
                signing_key: SigningKey::from_bytes(&[7u8; 32]),
                parent_id: None,
                last_seen: Arc::new(std::sync::atomic::AtomicI64::new(0)),
                interfaces: Vec::new(),
                hibernation_mode: false,
                dep_abi: abi.to_string(),
                platform: platform.to_string(),
                capabilities: Vec::new(),
                cached_deps: Vec::new(),
            },
        );
        (sessions, rx)
    }

    #[allow(clippy::too_many_arguments)]
    fn add_dep(
        depot: &Depot,
        id: &str,
        version: &str,
        kind: &str,
        platforms: &[&str],
        caps: &[&str],
        min_abi: &str,
        min_server: &str,
    ) -> DepManifest {
        depot
            .add(
                id,
                version,
                kind,
                platforms.iter().map(|s| s.to_string()).collect(),
                caps.iter().map(|s| s.to_string()).collect(),
                min_abi,
                min_server,
                format!("payload-{}@{}", id, version).as_bytes(),
                "tester",
            )
            .unwrap()
    }

    // -- crypto --

    #[test]
    fn hkdf_matches_reference_vector() {
        // Reference value computed independently (RFC 5869, zero salt,
        // single 32-byte output block) for info = b"rcm-dep" || id || "@" || version.
        let key = dep_key(&test_master(), "shot", "1.0.0");
        assert_eq!(
            hex::encode(key),
            "c69764a32e37b459bebd33f80db6c66797516ada75ab1970ea79c4cc23672062"
        );
    }

    #[test]
    fn dep_key_is_id_and_version_scoped() {
        let a = dep_key(&test_master(), "shot", "1.0.0");
        assert_eq!(a, dep_key(&test_master(), "shot", "1.0.0"));
        assert_ne!(a, dep_key(&test_master(), "shot", "1.0.1"));
        assert_ne!(a, dep_key(&test_master(), "other", "1.0.0"));
        assert_ne!(a, dep_key(&[9u8; 32], "shot", "1.0.0"));
    }

    #[test]
    fn encrypt_decrypt_roundtrip_both_ciphers() {
        for cipher in [DepCipher::Aes256Gcm, DepCipher::XChaCha20Poly1305] {
            let key = dep_key(&test_master(), "k", "1.0.0");
            let pt = b"dependency plaintext \x00\x01\x02";
            let blob = encrypt_blob(cipher, &key, pt).unwrap();
            assert_ne!(&blob[..pt.len()], pt, "ciphertext must differ from plaintext");
            // nonce prepended
            let nonce_len = if cipher == DepCipher::Aes256Gcm { 12 } else { 24 };
            assert_eq!(blob.len(), nonce_len + pt.len() + 16);
            assert_eq!(decrypt_blob(cipher, &key, &blob).unwrap(), pt);
        }
    }

    #[test]
    fn hkdf_matches_agent_side_and_pinned_vector() {
        // The server derivation must equal the agent's derive_dep_key for
        // the same inputs, and both must hit the reference vector pinned in
        // src/agent/deps.rs (test_master() = bytes 0..32, same as there).
        let master = test_master();
        let server_key = dep_key(&master, "errorsink", "1.0.0");
        let agent_key = crate::agent::deps::derive_dep_key(&master, "errorsink", "1.0.0").unwrap();
        assert_eq!(server_key, agent_key, "server/agent HKDF drift");
        assert_eq!(
            hex::encode(server_key),
            "f9cd1b8e0fa605a6aad802ed3ff1423bdfc58da10fcd45deffdb18e1013bb91b"
        );
    }

    /// Known-answer, cross-side roundtrip with the REAL depot layout: a dep
    /// packaged by the depot (Depot::add - the packager shared by
    /// depot_build autobootstrap and dep-add) must decrypt through the
    /// AGENT-side crypto functions using exactly the key material the
    /// staged wire commands deliver. Regression test for the aead::Error
    /// bug: the wire transported the derived content key instead of the
    /// master key, so the agent double-derived and every decrypt failed.
    #[test]
    fn staged_dep_decrypts_with_agent_side_crypto() {
        for cipher in [DepCipher::Aes256Gcm, DepCipher::XChaCha20Poly1305] {
            let dir = tempfile::tempdir().unwrap();
            let depot = Depot::open(&test_settings(dir.path(), cipher)).unwrap();
            let payload = format!("cross-side {} payload \x00\x01", cipher.as_str());
            depot
                .add(
                    "shot",
                    "1.0.0",
                    "rhai",
                    vec!["linux-x86_64".to_string()],
                    vec!["screenshot".to_string()],
                    "1.0.0",
                    "0.1.0",
                    payload.as_bytes(),
                    "tester",
                )
                .unwrap();
            let entry = depot.get("shot", "1.0.0").unwrap();

            let signing = SigningKey::from_bytes(&[7u8; 32]);
            let cmds = depot.stage_commands(4242, &entry, &signing).unwrap();
            assert_eq!(cmds.len(), 4, "session key + key + manifest + 1 chunk");

            // Parse the staged commands exactly like the agent does.
            let sk_b64 = cmds[0].strip_prefix("dep_session_key|").unwrap();
            let sk: [u8; 32] = BASE64.decode(sk_b64).unwrap().try_into().unwrap();
            let key_json: serde_json::Value = serde_json::from_slice(
                &BASE64
                    .decode(cmds[1].strip_prefix("dep_key|").unwrap())
                    .unwrap(),
            )
            .unwrap();
            let wrapped = hex::decode(key_json["wrapped_key"].as_str().unwrap()).unwrap();
            let mut blob = Vec::new();
            for cmd in &cmds[3..] {
                let parts: Vec<&str> = cmd.split('|').collect();
                assert_eq!(parts[0], "dep_chunk");
                assert_eq!(parts[1], "shot");
                assert_eq!(parts[2], "1.0.0");
                let chunk = BASE64.decode(parts[5]).unwrap();
                assert_eq!(parts[6], hex::encode(Sha256::digest(&chunk)));
                blob.extend_from_slice(&chunk);
            }
            assert_eq!(blob.len() as u64, entry.manifest.size);
            assert_eq!(hex::encode(Sha256::digest(&blob)), entry.manifest.sha256);

            // Agent-side crypto (src/agent/deps.rs): unwrap the master key,
            // derive the content key, decrypt nonce || ct || tag.
            let master = crate::agent::deps::unwrap_master_key(&sk, &wrapped).unwrap();
            assert_eq!(master, test_master(), "wire must transport the master key");
            let content_key = crate::agent::deps::derive_dep_key(&master, "shot", "1.0.0").unwrap();
            let agent_cipher = match cipher {
                DepCipher::Aes256Gcm => crate::agent::deps::DepCipher::Aes256Gcm,
                DepCipher::XChaCha20Poly1305 => crate::agent::deps::DepCipher::XChaCha20Poly1305,
            };
            let pt = agent_cipher.decrypt(&content_key, &blob).unwrap();
            assert_eq!(pt, payload.as_bytes());
        }
    }

    #[test]
    fn decrypt_rejects_wrong_key_and_tampering() {
        let key = dep_key(&test_master(), "k", "1.0.0");
        let blob = encrypt_blob(DepCipher::Aes256Gcm, &key, b"data").unwrap();
        assert!(decrypt_blob(DepCipher::Aes256Gcm, &[0u8; 32], &blob).is_err());
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(decrypt_blob(DepCipher::Aes256Gcm, &key, &tampered).is_err());
    }

    #[test]
    fn wrap_unwrap_session_key_roundtrip() {
        let sk = [3u8; 32];
        let dk = dep_key(&test_master(), "shot", "1.0.0");
        let wrapped = wrap_dep_key(&sk, &dk);
        assert_eq!(unwrap_dep_key(&sk, &wrapped).unwrap(), dk);
        assert!(unwrap_dep_key(&[4u8; 32], &wrapped).is_err());
    }

    // -- manifest signing --

    fn signed_manifest() -> (SigningKey, DepManifest) {
        let signing = signing_key_for(&test_master());
        let mut m = DepManifest {
            id: "shot".into(),
            version: "1.0.0".into(),
            sha256: "ab".repeat(32),
            size: 42,
            platforms: vec!["linux-x86_64".into()],
            min_agent_abi: "1.0.0".into(),
            min_server: "0.1.0".into(),
            capabilities: vec!["screenshot".into()],
            kind: "rhai".into(),
            signature: String::new(),
        };
        sign_manifest(&signing, &mut m);
        (signing, m)
    }

    #[test]
    fn sign_verify_and_tamper_rejection() {
        let (signing, m) = signed_manifest();
        assert!(verify_manifest(&signing.verifying_key(), &m));
        for field in ["id", "version", "sha256", "capabilities", "kind"] {
            let mut bad = m.clone();
            match field {
                "id" => bad.id = "evil".into(),
                "version" => bad.version = "9.9.9".into(),
                "sha256" => bad.sha256 = "cd".repeat(32),
                "capabilities" => bad.capabilities.push("extra".into()),
                _ => bad.kind = "pe".into(),
            }
            assert!(
                !verify_manifest(&signing.verifying_key(), &bad),
                "tampered field {} must fail verification",
                field
            );
        }
        // Signature from a different key must fail.
        let other = SigningKey::from_bytes(&[8u8; 32]);
        assert!(!verify_manifest(&other.verifying_key(), &m));
        // Garbage signature must fail.
        let mut bad = m.clone();
        bad.signature = "zz".into();
        assert!(!verify_manifest(&signing.verifying_key(), &bad));
    }

    #[test]
    fn canonical_json_has_sorted_keys_and_no_signature() {
        let (_, m) = signed_manifest();
        let text = String::from_utf8(canonical_manifest_bytes(&m)).unwrap();
        assert!(!text.contains("signature"));
        assert!(!text.contains(' '), "canonical form must be compact");
        let cap = text.find("\"capabilities\"").unwrap();
        let id = text.find("\"id\"").unwrap();
        let ver = text.find("\"version\"").unwrap();
        assert!(cap < id && id < ver, "keys must be sorted: {}", text);
    }

    // -- semver --

    #[test]
    fn semver_parse_and_compare() {
        // Strict x.y.z, matching the canonical agent-side parser .
        assert_eq!(parse_semver("1.0.0"), Some((1, 0, 0)));
        assert_eq!(parse_semver("2.1"), None);
        assert_eq!(parse_semver("1.0.0-rc1"), None);
        assert_eq!(parse_semver("junk"), None);
        assert!(semver_satisfies("1.0.0", "1.0.0"));
        assert!(semver_satisfies("2.0.0", "1.9.9"));
        assert!(!semver_satisfies("0.9.9", "1.0.0"));
        assert!(!semver_satisfies("", "1.0.0"));
    }

    // -- depot service --

    #[test]
    fn index_roundtrip_and_stats() {
        let dir = tempfile::tempdir().unwrap();
        let settings = test_settings(dir.path(), DepCipher::Aes256Gcm);
        let depot = Depot::open(&settings).unwrap();
        add_dep(&depot, "shot", "1.0.0", "rhai", &["linux-x86_64"], &["screenshot"], "1.0.0", "0.1.0");
        add_dep(&depot, "shot", "1.1.0", "rhai", &["linux-x86_64"], &["screenshot"], "1.0.0", "0.1.0");
        add_dep(&depot, "lsass", "2.0.0", "pe", &["windows-x86_64"], &["creds"], "1.0.0", "0.1.0");

        // Blob, sidecar manifest and index were written (flat F1 layout).
        assert!(dir.path().join("index.json").is_file());
        assert!(dir.path().join("shot-1.0.0.dep").is_file());
        assert!(dir.path().join("shot-1.0.0.manifest.json").is_file());

        // Reopen: index survives a restart.
        let depot2 = Depot::open(&test_settings(dir.path(), DepCipher::Aes256Gcm)).unwrap();
        assert_eq!(depot2.list().len(), 3);
        assert!(depot2.get("shot", "1.1.0").is_some());
        assert!(depot2.get("shot", "9.9.9").is_none());
        let stats = depot2.stats();
        assert_eq!(stats.total, 3);
        assert_eq!(stats.deprecated, 0);
        assert_eq!(stats.kinds.get("rhai"), Some(&2));
        assert!(stats.total_blob_bytes > 0);
    }

    #[test]
    fn encrypt_decrypt_through_depot_both_ciphers() {
        for cipher in [DepCipher::Aes256Gcm, DepCipher::XChaCha20Poly1305] {
            let dir = tempfile::tempdir().unwrap();
            let depot = Depot::open(&test_settings(dir.path(), cipher)).unwrap();
            let m = add_dep(&depot, "mod", "1.0.0", "py", &["any"], &["run"], "1.0.0", "0.1.0");
            let entry = depot.get("mod", "1.0.0").unwrap();
            let pt = depot.decrypt_entry(&entry).unwrap();
            assert_eq!(pt, b"payload-mod@1.0.0");
            // Manifest sha256/size cover the ENCRYPTED blob (F1 contract).
            let blob = depot.read_blob(&entry).unwrap();
            assert_eq!(m.sha256, hex::encode(Sha256::digest(&blob)));
            assert_eq!(m.size, blob.len() as u64);
            assert_eq!(entry.cipher, cipher.as_str());
        }
    }

    #[test]
    fn reopen_drops_tampered_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let settings = test_settings(dir.path(), DepCipher::Aes256Gcm);
        let depot = Depot::open(&settings).unwrap();
        add_dep(&depot, "shot", "1.0.0", "rhai", &["any"], &["cap"], "1.0.0", "0.1.0");
        drop(depot);

        // Tamper: rewrite index.json with a changed capability (signature now stale).
        let index_path = dir.path().join("index.json");
        let mut idx: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
        idx["deps"][0]["manifest"]["capabilities"] =
            serde_json::json!(["cap", "tampered"]);
        std::fs::write(&index_path, serde_json::to_vec(&idx).unwrap()).unwrap();

        let depot2 = Depot::open(&settings).unwrap();
        assert!(depot2.list().is_empty(), "tampered entry must be dropped");
    }

    #[test]
    fn resolution_matrix() {
        let dir = tempfile::tempdir().unwrap();
        let depot = Depot::open(&test_settings(dir.path(), DepCipher::Aes256Gcm)).unwrap();
        add_dep(&depot, "shot", "1.0.0", "rhai", &["linux-x86_64"], &["screenshot"], "1.0.0", "0.1.0");
        add_dep(&depot, "shot", "1.2.0", "rhai", &["linux-x86_64"], &["screenshot"], "1.1.0", "0.1.0");
        add_dep(&depot, "shot", "2.0.0", "rhai", &["windows-x86_64"], &["screenshot"], "1.0.0", "0.1.0");

        // Newest compatible for abi 1.0.0 on linux: 1.0.0 (1.2.0 needs abi 1.1.0).
        let r = depot.resolve("screenshot", "1.0.0", "linux-x86_64").unwrap();
        assert_eq!(r.manifest.version, "1.0.0");
        // Newer abi picks 1.2.0.
        let r = depot.resolve("screenshot", "1.1.0", "linux-x86_64").unwrap();
        assert_eq!(r.manifest.version, "1.2.0");
        // Windows agent on abi 1.0.0: only 2.0.0 matches the platform.
        let r = depot.resolve("screenshot", "1.0.0", "windows-x86_64").unwrap();
        assert_eq!(r.manifest.version, "2.0.0");
        // Wrong platform entirely.
        assert!(depot.resolve("screenshot", "1.0.0", "macos-aarch64").is_none());
        // ABI too old for every entry (min_agent_abi 1.0.0 not met).
        assert!(depot.resolve("screenshot", "0.9.0", "linux-x86_64").is_none());
        // Legacy agent without dep support.
        assert!(depot.resolve("screenshot", "", "linux-x86_64").is_none());
        // Unknown capability.
        assert!(depot.resolve("nope", "1.0.0", "linux-x86_64").is_none());

        // Deprecated entries are excluded.
        depot.deprecate("shot", "1.0.0").unwrap();
        let r = depot.resolve("screenshot", "1.0.0", "linux-x86_64");
        assert!(r.is_none());
        assert!(depot.deprecate("shot", "9.9.9").is_err());
    }

    #[test]
    fn resolve_id_pinned_and_newest() {
        let dir = tempfile::tempdir().unwrap();
        let depot = Depot::open(&test_settings(dir.path(), DepCipher::Aes256Gcm)).unwrap();
        add_dep(&depot, "a", "1.0.0", "rules", &["any"], &["x"], "1.0.0", "0.1.0");
        add_dep(&depot, "a", "1.1.0", "rules", &["any"], &["x"], "1.0.0", "0.1.0");
        let r = depot.resolve_id("a", None, "1.0.0", "linux-x86_64").unwrap();
        assert_eq!(r.manifest.version, "1.1.0");
        let r = depot.resolve_id("a", Some("1.0.0"), "1.0.0", "linux-x86_64").unwrap();
        assert_eq!(r.manifest.version, "1.0.0");
        assert!(depot.resolve_id("a", Some("9.9.9"), "1.0.0", "any").is_err());
        assert!(depot.resolve_id("missing", None, "1.0.0", "any").is_err());
    }

    /// Regression: sessions report "os-arch" ("windows-x86_64") while depot
    /// manifests commonly target the bare OS name ("windows"). Live bug: every
    /// dep fetch from a real agent was denied with "no compatible version".
    #[test]
    fn resolve_id_os_name_matches_arch_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let depot = Depot::open(&test_settings(dir.path(), DepCipher::Aes256Gcm)).unwrap();
        add_dep(&depot, "m", "1.0.0", "rhai", &["windows"], &["media"], "1.0.0", "0.1.0");
        add_dep(&depot, "m", "1.1.0", "rhai", &["linux"], &["media"], "1.0.0", "0.1.0");
        let r = depot.resolve_id("m", None, "1.0.0", "windows-x86_64").unwrap();
        assert_eq!(r.manifest.version, "1.0.0");
        assert!(depot.resolve_id("m", None, "1.0.0", "linux-x86_64").is_ok());
        assert!(depot.resolve_id("m", None, "1.0.0", "macos-arm64").is_err());
    }

    #[test]
    fn invalid_fields_rejected_on_add() {
        let dir = tempfile::tempdir().unwrap();
        let depot = Depot::open(&test_settings(dir.path(), DepCipher::Aes256Gcm)).unwrap();
        assert!(depot.add("../evil", "1.0.0", "rhai", vec!["any".into()], vec![], "1.0.0", "0.1.0", b"x", "t").is_err());
        assert!(depot.add("ok", "1.0", "rhai", vec!["any".into()], vec![], "1.0.0", "0.1.0", b"x", "t").is_err());
        assert!(depot.add("ok", "1.0.0", "exe", vec!["any".into()], vec![], "1.0.0", "0.1.0", b"x", "t").is_err());
        assert!(depot.add("ok", "1.0.0", "rhai", vec![], vec![], "1.0.0", "0.1.0", b"x", "t").is_err());
        assert!(depot.add("ok", "1.0.0", "rhai", vec!["any".into()], vec![], "1.0.0", "0.1.0", b"", "t").is_err());
        assert!(depot.list().is_empty());
    }

    #[test]
    fn env_validation_names_bad_variable() {
        // One test owns env mutation for this module; always clean up.
        let result = std::panic::catch_unwind(|| {
            std::env::set_var(ENV_DEP_CIPHER, "rot13");
            let err = validate_env().unwrap_err();
            assert!(err.contains(ENV_DEP_CIPHER), "error names the variable: {}", err);
            std::env::remove_var(ENV_DEP_CIPHER);

            std::env::set_var(ENV_DEP_MASTER_KEY, "nothex");
            let err = validate_env().unwrap_err();
            assert!(err.contains(ENV_DEP_MASTER_KEY));
            std::env::remove_var(ENV_DEP_MASTER_KEY);

            std::env::set_var(ENV_DEP_MASTER_KEY, hex::encode([1u8; 32]));
            assert!(validate_env().is_ok());
            std::env::remove_var(ENV_DEP_MASTER_KEY);

            std::env::set_var(crate::logging::ENV_LOG_MAX_FILE_MB, "banana");
            let err = validate_env().unwrap_err();
            assert!(err.contains(crate::logging::ENV_LOG_MAX_FILE_MB));
            std::env::remove_var(crate::logging::ENV_LOG_MAX_FILE_MB);
        });
        std::env::remove_var(ENV_DEP_CIPHER);
        std::env::remove_var(ENV_DEP_MASTER_KEY);
        std::env::remove_var(crate::logging::ENV_LOG_MAX_FILE_MB);
        result.unwrap();
    }

    #[test]
    fn master_key_persisted_0600_outside_depot() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let key1 = load_or_create_master_key(&data_dir).unwrap();
        let key2 = load_or_create_master_key(&data_dir).unwrap();
        assert_eq!(key1, key2, "persisted key must reload");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(data_dir.join(MASTER_KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let mut bad = [0u8; 3];
        std::fs::write(data_dir.join(MASTER_KEY_FILE), &mut bad[..]).unwrap();
        assert!(load_or_create_master_key(&data_dir).is_err());
    }

    // -- wire format and tasking --

        #[test]
    fn dep_request_grants_and_stages_blob() {
        let dir = tempfile::tempdir().unwrap();
        let depot = Depot::open(&test_settings(dir.path(), DepCipher::Aes256Gcm)).unwrap();
        add_dep(&depot, "shot", "1.0.0", "rhai", &["linux-x86_64"], &["screenshot"], "1.0.0", "0.1.0");
        let db = test_db();
        let (sessions, mut rx) = test_session(11, "1.0.0", "linux-x86_64");

        // A "request" event with no process-global depot is denied (ledger
        // only; the F1 protocol has no deny command on the wire).
        let req: crate::common::DepEvent = serde_json::from_str(
            "{\"type\":\"dep_event\",\"id\":\"shot\",\"version\":\"\",\"event\":\"request\",\"sha256\":\"\"}",
        )
        .unwrap();
        let msg = process_dep_event(&db, &sessions, 11, &req);
        assert!(msg.contains("denied"), "no global depot in tests: {}", msg);
        assert!(rx.try_recv().is_err(), "denials are ledger-only, no command enqueued");

        let entry = depot.get("shot", "1.0.0").unwrap();
        push_dep_to_session(&depot, &sessions, &db, 11, &entry, "fetch").unwrap();

        // F1 wire order: dep_session_key, dep_key, dep_manifest, dep_chunk.
        let (sk_cmd, _) = rx.try_recv().unwrap();
        let sk_b64 = sk_cmd.strip_prefix("dep_session_key|").unwrap();
        let sk: [u8; 32] = BASE64.decode(sk_b64).unwrap().try_into().unwrap();

        let (key_cmd, _) = rx.try_recv().unwrap();
        let key_json: serde_json::Value = serde_json::from_slice(
            &BASE64.decode(key_cmd.strip_prefix("dep_key|").unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(key_json["id"], "shot");
        assert_eq!(key_json["version"], "1.0.0");
        let wrapped = hex::decode(key_json["wrapped_key"].as_str().unwrap()).unwrap();
        let unwrapped = unwrap_dep_key(&sk, &wrapped).unwrap();
        // dep ABI 1.0.0: the wire transports the MASTER key; the agent
        // derives the content key via HKDF before decrypting.
        assert_eq!(unwrapped, test_master());

        let (man_cmd, _) = rx.try_recv().unwrap();
        let man_json = BASE64.decode(man_cmd.strip_prefix("dep_manifest|").unwrap()).unwrap();
        let wire_manifest: DepManifest = serde_json::from_slice(&man_json).unwrap();
        assert_eq!(wire_manifest.id, "shot");
        // Re-signed with the session per-build key ([7u8;32] in test_session),
        // NOT the depot at-rest identity.
        let build_verify = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        assert!(verify_manifest(&build_verify, &wire_manifest));
        assert!(!verify_manifest(&depot.verifying_key(), &wire_manifest));

        let (chunk, _) = rx.try_recv().unwrap();
        assert!(chunk.starts_with("dep_chunk|shot|1.0.0|0|1|"), "{}", chunk);
        assert!(rx.try_recv().is_err(), "exactly four commands expected");

        // Ledger has the request/denied pair from the probe plus the fetch.
        let rows = crate::database::list_session_dep_events(&db.get().unwrap(), 11);
        let events: Vec<&str> = rows.iter().map(|r| r.event.as_str()).collect();
        assert_eq!(events, vec!["request", "denied", "fetch"]);
        assert_eq!(rows[2].dep_id, "shot");
    }
    #[test]
    fn dep_event_records_ledger() {
        let db = test_db();
        let ev: crate::common::DepEvent = serde_json::from_str(
            "{\"type\":\"dep_event\",\"id\":\"shot\",\"version\":\"1.0.0\",\"event\":\"installed\",\"sha256\":\"aa\"}",
        )
        .unwrap();
        let msg = handle_dep_event(&db, 5, &ev);
        assert!(msg.contains("recorded"), "{}", msg);
        let rows = crate::database::list_session_dep_events(&db.get().unwrap(), 5);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event, "installed");
        assert_eq!(rows[0].sha256.as_deref(), Some("aa"));

        let bad: crate::common::DepEvent = serde_json::from_str(
            "{\"type\":\"dep_event\",\"id\":\"../x\",\"version\":\"1\",\"event\":\"e\",\"sha256\":\"\"}",
        )
        .unwrap();
        assert!(handle_dep_event(&db, 5, &bad).contains("rejected"));
        let mut wrong_type = ev;
        wrong_type.r#type = "not_a_dep_event".to_string();
        assert!(handle_dep_event(&db, 5, &wrong_type).contains("rejected"));
    }
    #[test]
    fn keyring_lifecycle() {
        let ring = SessionKeyRing::new();
        let k1 = ring.key_for(1);
        assert_eq!(k1, ring.key_for(1));
        assert_ne!(k1, ring.key_for(2));
        ring.drop(1);
        assert_ne!(k1, ring.key_for(1), "dropped key must be regenerated");
    }
}
