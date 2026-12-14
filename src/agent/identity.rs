// src/agent/identity.rs
//
// Per-machine ed25519 enrollment identity (A7, agent side).
//
// Modes (config enroll_mode, overridable with RCM_ENROLL_MODE):
// "off"/"" - disabled; no key material, hello carries no enroll_pubkey.
// "persist" - generate once, persist the 32-byte seed in the agent data
// dir (0600). Survives restarts; the machine keeps its key.
// "derive" - HKDF-SHA256(secret = persistent hwid, salt = machine-uid)
// at every start; deterministic, nothing on disk.
// "ephemeral" - fresh random keypair per process start.
//
// The private key never leaves the agent; the server only ever sees the
// public key plus challenge signatures (see src/enroll.rs).

use std::io;
use std::path::PathBuf;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::common::C2Config;
use crate::strcrypt_rt;
use crate::utils;
use strcrypt::aes_str;

/// Loaded agent identity: an ed25519 signing key for this machine.
pub struct AgentIdentity {
    key: SigningKey,
}

impl AgentIdentity {
    /// Base64-encoded public key, as presented in the hello.
    pub fn pubkey_b64(&self) -> String {
        B64.encode(self.key.verifying_key().to_bytes())
    }

    /// Answer an enrollment challenge: sign nonce || pubkey || build_id.
    pub fn sign_enrollment(&self, nonce_hex: &str, build_id: &str) -> io::Result<String> {
        let pubkey = self.pubkey_b64();
        let msg = crate::enroll::signing_bytes(nonce_hex, &pubkey, build_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, aes_str!("bad enroll challenge")))?;
        Ok(B64.encode(self.key.sign(&msg).to_bytes()))
    }
}

/// Resolve the effective enroll mode: env override beats build config.
pub fn effective_mode(config: &C2Config) -> String {
    match std::env::var(aes_str!("RCM_ENROLL_MODE")) {
        Ok(v) if !v.is_empty() => v,
        _ => config.enroll_mode.clone(),
    }
}

/// Load (or create) the agent identity. Returns None when enrollment is
/// disabled or key setup fails - the caller then runs the legacy HMAC-only
/// posture unchanged.
pub fn load(config: &C2Config) -> Option<AgentIdentity> {
    match effective_mode(config).as_str() {
        m if m == "persist" => load_or_create_persisted().ok(),
        m if m == "derive" => Some(derive_identity()),
        m if m == "ephemeral" => {
            let mut seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
            Some(AgentIdentity { key: SigningKey::from_bytes(&seed) })
        }
        _ => None, // off / unknown values fail open to legacy behavior
    }
}

/// Persisted mode: read the seed file or generate+store it.
fn load_or_create_persisted() -> io::Result<AgentIdentity> {
    let path = key_file_path();
    if let Ok(raw) = std::fs::read(&path) {
        if raw.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw);
            return Ok(AgentIdentity { key: SigningKey::from_bytes(&seed) });
        }
        // Wrong length: treat as corrupt and regenerate below.
    }
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, seed)?;
    restrict_permissions(&path);
    Ok(AgentIdentity { key: SigningKey::from_bytes(&seed) })
}

/// Derived mode: deterministic keypair from stable machine identifiers.
/// Mirrors the OverLord reference: HKDF-SHA256(secret = hwid, salt =
/// machine-uid, info = purpose tag).
fn derive_identity() -> AgentIdentity {
    let hwid = utils::get_persistent_id();
    let machine_uid = machine_uid::get().unwrap_or_else(|_| hwid.clone());
    let hk = Hkdf::<Sha256>::new(Some(machine_uid.as_bytes()), hwid.as_bytes());
    let mut seed = [0u8; 32];
    // expand() into 32 bytes cannot fail (output < 255 * hash len).
    let _ = hk.expand(aes_str!("rcm-agent-identity-v1").as_bytes(), &mut seed);
    AgentIdentity { key: SigningKey::from_bytes(&seed) }
}

/// Agent data dir: %LOCALAPPDATA%\<machine-derived> on Windows (same policy
/// as the keylogger), ./data elsewhere. Shared by identity persistence and
/// the self-update status file.
pub fn data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(base) = std::env::var(aes_str!("LOCALAPPDATA")) {
            if !base.is_empty() {
                let mut hasher = Sha256::new();
                use sha2::Digest;
                hasher.update(utils::get_persistent_id().as_bytes());
                hasher.update(aes_str!("rcm_identity_dir_salt_v1").as_bytes());
                let digest = hasher.finalize();
                let name: String = digest[..6].iter().map(|b| format!("{:02x}", b)).collect();
                return PathBuf::from(base).join(name);
            }
        }
    }
    PathBuf::from(aes_str!("./data"))
}

fn key_file_path() -> PathBuf {
    data_dir().join(aes_str!("id_ed25519"))
}

/// Best-effort 0600 on POSIX; Windows ACLs stay at directory defaults.
#[cfg(unix)]
fn restrict_permissions(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        let _ = std::fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &std::path::Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_enrollment_verifies() {
        let id = AgentIdentity { key: SigningKey::from_bytes(&[7u8; 32]) };
        let nonce = hex::encode([1u8; 32]);
        let sig = id.sign_enrollment(&nonce, "build-9").expect("sign");
        assert!(crate::enroll::verify_response(&nonce, &id.pubkey_b64(), "build-9", &sig));
        // Wrong build binding does not verify.
        assert!(!crate::enroll::verify_response(&nonce, &id.pubkey_b64(), "build-8", &sig));
    }

    #[test]
    fn test_persisted_roundtrip_and_stability() {
        // Point the data dir at a temp location by running in a temp CWD.
        let dir = tempfile::tempdir().expect("tempdir");
        let cwd = std::env::current_dir().expect("cwd");
        std::env::set_current_dir(dir.path()).expect("chdir");
        let r1 = load_or_create_persisted();
        let r2 = load_or_create_persisted();
        std::env::set_current_dir(cwd).expect("restore cwd");
        let a = r1.expect("first load");
        let b = r2.expect("second load");
        assert_eq!(a.pubkey_b64(), b.pubkey_b64(), "persisted key must be stable");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("data/id_ed25519"))
                .expect("key file").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn test_derive_is_deterministic() {
        let a = derive_identity();
        let b = derive_identity();
        assert_eq!(a.pubkey_b64(), b.pubkey_b64(), "derived key must be deterministic");
    }

    #[test]
    fn test_ephemeral_differs() {
        let mut s1 = [0u8; 32];
        let mut s2 = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut s1);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut s2);
        assert_ne!(s1, s2);
    }
}
