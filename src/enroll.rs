// src/enroll.rs
//
// Per-machine enrollment identity: canonical signing bytes, server-side
// verification, and the single-use challenge nonce store.
//
// Protocol:
// - A new-style agent presents its ed25519 public key in the hello
// (ClientHello.enroll_pubkey). Legacy agents send an empty key and skip
// this module entirely - their HMAC-only posture is untouched.
// - The server issues a random nonce (inline on stream transports, via
// POST /enroll + this nonce store on the HTTP transport).
// - The agent signs nonce || pubkey || build_id with its identity key.
// - The server verifies the signature against the presented key and, when
// the machine was enrolled before, against the stored key (pinning:
// a different key for a known machine is rejected).
//
// Fail-closed rule: presenting a key but failing the challenge rejects the
// session. Never presenting a key is the legacy path and stays allowed.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use rand::RngCore;

/// Build the exact bytes the agent signs for an enrollment challenge:
/// raw nonce bytes || raw pubkey bytes || build_id bytes. Returns None on
/// malformed encodings (callers treat that as a verification failure).
pub fn signing_bytes(nonce_hex: &str, pubkey_b64: &str, build_id: &str) -> Option<Vec<u8>> {
    let nonce = hex::decode(nonce_hex).ok()?;
    let pubkey = B64.decode(pubkey_b64).ok()?;
    if nonce.len() != 32 || pubkey.len() != 32 {
        return None;
    }
    let mut out = Vec::with_capacity(64 + build_id.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&pubkey);
    out.extend_from_slice(build_id.as_bytes());
    Some(out)
}

/// Verify an enrollment response. Constant-shape: every failure path returns
/// false, there is no partial-trust state.
pub fn verify_response(nonce_hex: &str, pubkey_b64: &str, build_id: &str, sig_b64: &str) -> bool {
    let Some(msg) = signing_bytes(nonce_hex, pubkey_b64, build_id) else {
        return false;
    };
    let Ok(pk_raw) = B64.decode(pubkey_b64) else { return false };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_raw.as_slice().try_into() else { return false };
    let Ok(key) = VerifyingKey::from_bytes(&pk_arr) else { return false };
    let Ok(sig_raw) = B64.decode(sig_b64) else { return false };
    let Ok(sig) = Signature::from_slice(&sig_raw) else { return false };
    key.verify(&msg, &sig).is_ok()
}

/// Outcome of an HTTP enrollment attempt (nonce store path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollOutcome {
    /// Challenge answered correctly; nonce consumed.
    Enrolled,
    /// No pending challenge for this machine+key (unknown or expired).
    NoChallenge,
    /// Challenge existed but the signature did not verify.
    BadSignature,
}

/// Single-use enrollment challenge store with TTL. One pending challenge per
/// (computer_id, pubkey) pair; issuing a new one replaces the old. A nonce is
/// consumed by the first verification attempt, so a captured (nonce,
/// signature) pair cannot be replayed.
pub struct NonceStore {
    inner: Mutex<HashMap<String, (String, i64)>>,
    ttl_secs: i64,
}

impl NonceStore {
    pub fn new(ttl_secs: i64) -> Self {
        Self { inner: Mutex::new(HashMap::new()), ttl_secs }
    }

    fn key(computer_id: &str, pubkey_b64: &str) -> String {
        format!("{}|{}", computer_id, pubkey_b64)
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    /// Issue a fresh 32-byte nonce (hex) for a machine+key pair.
    pub fn issue(&self, computer_id: &str, pubkey_b64: &str) -> String {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let nonce = hex::encode(raw);
        let expiry = Self::now() + self.ttl_secs;
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(Self::key(computer_id, pubkey_b64), (nonce.clone(), expiry));
        nonce
    }

    /// Verify a response against the pending challenge. The challenge is
    /// consumed on every attempt - success, bad signature, or expiry alike -
    /// so replays always see NoChallenge.
    pub fn take_and_verify(
        &self,
        computer_id: &str,
        pubkey_b64: &str,
        build_id: &str,
        sig_b64: &str,
    ) -> EnrollOutcome {
        let entry = {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&Self::key(computer_id, pubkey_b64))
        };
        let Some((nonce, expiry)) = entry else {
            return EnrollOutcome::NoChallenge;
        };
        // >= so a ttl of 0 expires at once (used by tests and by
        // configurations that want single-shot challenges).
        if Self::now() >= expiry {
            return EnrollOutcome::NoChallenge;
        }
        if verify_response(&nonce, pubkey_b64, build_id, sig_b64) {
            EnrollOutcome::Enrolled
        } else {
            EnrollOutcome::BadSignature
        }
    }

    /// Drop expired challenges. Called from the HTTP listener's prune sweep.
    pub fn prune(&self) {
        let now = Self::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (_, expiry)| *expiry >= now);
    }

    /// Pending-challenge count (diagnostics/tests).
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    fn sign(key: &SigningKey, nonce_hex: &str, pubkey_b64: &str, build_id: &str) -> String {
        let msg = signing_bytes(nonce_hex, pubkey_b64, build_id).unwrap();
        B64.encode(key.sign(&msg).to_bytes())
    }

    fn pubkey_b64(key: &SigningKey) -> String {
        B64.encode(key.verifying_key().to_bytes())
    }

    #[test]
    fn test_sign_verify_roundtrip() {
        let key = test_key();
        let nonce = hex::encode([7u8; 32]);
        let pk = pubkey_b64(&key);
        let sig = sign(&key, &nonce, &pk, "build-1");
        assert!(verify_response(&nonce, &pk, "build-1", &sig));
    }

    #[test]
    fn test_reject_wrong_signature() {
        let key = test_key();
        let other = SigningKey::from_bytes(&[43u8; 32]);
        let nonce = hex::encode([7u8; 32]);
        let pk = pubkey_b64(&key);
        // Signed by a different key than the presented pubkey.
        let sig = sign(&other, &nonce, &pk, "build-1");
        assert!(!verify_response(&nonce, &pk, "build-1", &sig));
    }

    #[test]
    fn test_reject_wrong_nonce_and_build() {
        let key = test_key();
        let pk = pubkey_b64(&key);
        let nonce = hex::encode([7u8; 32]);
        let sig = sign(&key, &nonce, &pk, "build-1");
        // Same signature replayed against another nonce: invalid.
        assert!(!verify_response(&hex::encode([8u8; 32]), &pk, "build-1", &sig));
        // Same nonce, different build binding: invalid.
        assert!(!verify_response(&nonce, &pk, "build-2", &sig));
    }

    #[test]
    fn test_reject_malformed_inputs() {
        let key = test_key();
        let pk = pubkey_b64(&key);
        let nonce = hex::encode([7u8; 32]);
        let sig = sign(&key, &nonce, &pk, "build-1");
        assert!(!verify_response("zz", &pk, "build-1", &sig));
        assert!(!verify_response(&nonce, "!!notb64!!", "build-1", &sig));
        assert!(!verify_response(&nonce, &pk, "build-1", "!!notb64!!"));
        // Truncated pubkey/sig lengths must not verify.
        assert!(!verify_response(&nonce, &B64.encode([1u8; 16]), "build-1", &sig));
        assert!(!verify_response(&nonce, &pk, "build-1", &B64.encode([1u8; 16])));
    }

    #[test]
    fn test_nonce_store_replay_rejected() {
        let store = NonceStore::new(300);
        let key = test_key();
        let pk = pubkey_b64(&key);
        let nonce = store.issue("host-1", &pk);
        let sig = sign(&key, &nonce, &pk, "build-1");

        // First attempt enrolls and consumes the nonce.
        assert_eq!(store.take_and_verify("host-1", &pk, "build-1", &sig), EnrollOutcome::Enrolled);
        // Replay of the exact same (nonce, signature) pair fails: consumed.
        assert_eq!(store.take_and_verify("host-1", &pk, "build-1", &sig), EnrollOutcome::NoChallenge);
    }

    #[test]
    fn test_nonce_store_bad_signature_consumes() {
        let store = NonceStore::new(300);
        let key = test_key();
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let pk = pubkey_b64(&key);
        let nonce = store.issue("host-1", &pk);
        let bad = sign(&other, &nonce, &pk, "build-1");
        assert_eq!(store.take_and_verify("host-1", &pk, "build-1", &bad), EnrollOutcome::BadSignature);
        // A second attempt with the correct signature is too late.
        let good = sign(&key, &nonce, &pk, "build-1");
        assert_eq!(store.take_and_verify("host-1", &pk, "build-1", &good), EnrollOutcome::NoChallenge);
    }

    #[test]
    fn test_nonce_store_expiry() {
        let store = NonceStore::new(0); // expires immediately
        let key = test_key();
        let pk = pubkey_b64(&key);
        let nonce = store.issue("host-1", &pk);
        let sig = sign(&key, &nonce, &pk, "build-1");
        assert_eq!(store.take_and_verify("host-1", &pk, "build-1", &sig), EnrollOutcome::NoChallenge);
    }

    #[test]
    fn test_nonce_store_per_machine_isolation() {
        let store = NonceStore::new(300);
        let key = test_key();
        let pk = pubkey_b64(&key);
        store.issue("host-1", &pk);
        // host-2 never requested a challenge.
        let sig = sign(&key, &hex::encode([1u8; 32]), &pk, "build-1");
        assert_eq!(store.take_and_verify("host-2", &pk, "build-1", &sig), EnrollOutcome::NoChallenge);
    }
}
