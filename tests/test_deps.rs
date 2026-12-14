// tests/test_deps.rs - Integration tests for the dependency system.
//
// Drives the public DepManager API end to end with a mock transfer:
// signed manifest -> wrapped key -> sha256-checked chunks -> install ->
// dispatch -> purge. Both ciphers and both storage backends are covered.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use sha2::Digest as _;
use rcm::agent::deps::{
    derive_dep_key, wrap_master_key, DepCipher, DepManager, DepManifest, DepMode, DepsConfig,
    DEP_ABI,
};

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn sign(m: &mut DepManifest, key: &SigningKey) {
    let msg = m.canonical_signed_bytes().unwrap();
    m.signature = hex::encode(key.sign(&msg).to_bytes());
}

struct Push {
    manifest_b64: String,
    key_b64: String,
    session_b64: String,
    blob: Vec<u8>,
}

/// Build a fully signed/encrypted dep push set the way the server does.
fn build_push(id: &str, version: &str, kind: &str, payload: &[u8], cipher: DepCipher) -> Push {
    let key = signing_key();
    let session = [9u8; 32];
    let master = [3u8; 32];
    let dep_key = derive_dep_key(&master, id, version).unwrap();
    let blob = cipher.encrypt(&dep_key, payload).unwrap();

    let mut m = DepManifest {
        id: id.to_string(),
        version: version.to_string(),
        sha256: hex::encode(sha2::Sha256::digest(&blob)),
        size: blob.len() as u64,
        platforms: vec!["*".to_string()],
        min_agent_abi: DEP_ABI.to_string(),
        min_server: "0.1.0".to_string(),
        capabilities: vec![format!("cap:{}", id)],
        kind: kind.to_string(),
        signature: String::new(),
    };
    sign(&mut m, &key);

    let wrapped = wrap_master_key(&session, &master).unwrap();
    let key_msg = serde_json::json!({
        "id": id, "version": version, "wrapped_key": hex::encode(wrapped)
    });
    Push {
        manifest_b64: BASE64.encode(serde_json::to_string(&m).unwrap()),
        key_b64: BASE64.encode(key_msg.to_string()),
        session_b64: BASE64.encode(session),
        blob,
    }
}

fn mgr(dir: &std::path::Path, mode: DepMode, cipher: DepCipher) -> DepManager {
    let cfg = DepsConfig {
        cipher,
        mode,
        cache_dir: dir.to_path_buf(),
        auto_fetch: true,
        fetch_timeout: std::time::Duration::from_secs(5),
    };
    let mut m = DepManager::with_config(cfg).unwrap();
    m.set_verify_key(signing_key().verifying_key());
    m
}

/// Feed a push set through the manager exactly as the tasking handlers do.
fn apply_push(m: &mut DepManager, push: &Push, chunk_size: usize) {
    m.set_session_key(&push.session_b64).unwrap();
    m.handle_manifest(&push.manifest_b64).unwrap();
    let total = push.blob.len().div_ceil(chunk_size);
    // Chunk args: id|version|idx|total|b64|chunk_sha256; id/version
    // recovered from the manifest JSON.
    let manifest_json = String::from_utf8(BASE64.decode(&push.manifest_b64).unwrap()).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_json).unwrap();
    let id = manifest["id"].as_str().unwrap();
    let version = manifest["version"].as_str().unwrap();
    for (i, chunk) in push.blob.chunks(chunk_size).enumerate() {
        let digest = hex::encode(sha2::Sha256::digest(chunk));
        let args = format!(
            "{}|{}|{}|{}|{}|{}",
            id,
            version,
            i,
            total,
            BASE64.encode(chunk),
            digest
        );
        m.handle_chunk(&args).unwrap();
    }
    m.handle_dep_key(&push.key_b64).unwrap();
}

// Disk mode is compiled out under --cfg dep_mem_only (builder
// `--deps mem-only`), so this test is gated the same way as the store.
#[cfg(not(dep_mem_only))]
#[test]
fn end_to_end_aes256gcm_disk_mode() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = mgr(dir.path(), DepMode::Disk, DepCipher::Aes256Gcm);
    let push = build_push("demo", "1.0.0", "rules", b"{\"rule\":true}", DepCipher::Aes256Gcm);
    apply_push(&mut m, &push, 11);
    assert!(m.is_installed("demo"));
    // rules dispatch returns the plaintext rules payload.
    let out = m.dispatch("demo", "run", "").unwrap();
    assert_eq!(out, "{\"rule\":true}");
    // Check-in data: capability union and cached refs.
    assert!(m.capabilities().contains(&"cap:demo".to_string()));
    let list: serde_json::Value = serde_json::from_str(&m.list_json()).unwrap();
    assert_eq!(list["dep_abi"], DEP_ABI);
    assert_eq!(list["installed"][0]["id"], "demo");
    assert_eq!(list["cached"][0]["sha256"], push.manifest_sha256_note());
    // Purge removes install + cache.
    m.purge("demo").unwrap();
    assert!(!m.is_installed("demo"));
    let list: serde_json::Value = serde_json::from_str(&m.list_json()).unwrap();
    assert_eq!(list["cached"].as_array().unwrap().len(), 0);
}

#[test]
fn end_to_end_xchacha_memory_mode() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = mgr(dir.path(), DepMode::Memory, DepCipher::XChaCha20Poly1305);
    let push = build_push("xdep", "0.2.0", "rules", b"[1,2,3]", DepCipher::XChaCha20Poly1305);
    apply_push(&mut m, &push, 4096);
    assert!(m.is_installed("xdep"));
    assert_eq!(m.dispatch("xdep", "run", "").unwrap(), "[1,2,3]");
    m.purge("all").unwrap();
    assert!(!m.is_installed("xdep"));
}

#[test]
fn wrong_signature_blocks_pipeline() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = mgr(dir.path(), DepMode::Memory, DepCipher::Aes256Gcm);
    let mut push = build_push("forged", "1.0.0", "rules", b"{}", DepCipher::Aes256Gcm);
    // Re-sign with a different key: the embedded verify key must reject it.
    let rogue = SigningKey::from_bytes(&[8u8; 32]);
    let manifest_json = String::from_utf8(BASE64.decode(&push.manifest_b64).unwrap()).unwrap();
    let mut manifest: DepManifest = serde_json::from_str(&manifest_json).unwrap();
    sign(&mut manifest, &rogue);
    push.manifest_b64 = BASE64.encode(serde_json::to_string(&manifest).unwrap());
    m.set_session_key(&push.session_b64).unwrap();
    assert!(m.handle_manifest(&push.manifest_b64).is_err());
    assert!(!m.is_installed("forged"));
}

// Helper used by the list assertion above.
impl Push {
    fn manifest_sha256_note(&self) -> String {
        let manifest_json = String::from_utf8(BASE64.decode(&self.manifest_b64).unwrap()).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&manifest_json).unwrap();
        manifest["sha256"].as_str().unwrap().to_string()
    }
}
