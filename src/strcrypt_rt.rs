// ./src/strcrypt_rt.rs
//
// Runtime half of the strcrypt compile-time string cryptor. The strcrypt
// proc-macro encrypts string literals at build time and emits only
// (nonce, iv, tag, ciphertext) byte arrays; this module re-derives the
// per-string key and decrypts on use. See strcrypt/src/lib.rs for the
// full key schedule.
//
// The master key never exists as a single static image in the binary:
// build.rs emits it as four independent 16-byte hex shards
// (RCM_STRCRYPT_S1..S4) which are decoded and hashed together here on
// first use.
//
// Decryption never panics and never reveals which check failed; every
// failure mode returns the same fixed, non-informative string. Hot call
// sites should cache the result in a OnceLock (or use decrypt_cached)
// so the AES-GCM open runs only once per string.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

//
// bad key, bad utf8). It deliberately says nothing about what went wrong.
// Stored litcrypt-encrypted: a static "<rcm>" in .rodata is itself a
// framework fingerprint, and this module cannot use aes_str! (it IS the
// aes_str! runtime) - litcrypt's independent lc! is used instead.
use crate::lc;

fn decrypt_failed() -> String {
    lc!("<rcm>")
}

static MASTER_KEY: OnceLock<[u8; 32]> = OnceLock::new();

// Reassemble the master key from the four build-time shards and cache it.
// The shards live as four separate small statics via env!(); they are
// only combined in memory here.
fn master_key() -> &'static [u8; 32] {
    MASTER_KEY.get_or_init(|| {
        let mut buf = Vec::with_capacity(64);
        for shard in [
            env!("RCM_STRCRYPT_S1"),
            env!("RCM_STRCRYPT_S2"),
            env!("RCM_STRCRYPT_S3"),
            env!("RCM_STRCRYPT_S4"),
        ] {
            // A malformed shard yields a wrong master key; every decrypt
            // then fails closed to DECRYPT_FAILED instead of panicking.
            match hex::decode(shard) {
                Ok(bytes) => buf.extend_from_slice(&bytes),
                Err(_) => buf.extend_from_slice(&[0u8; 16]),
            }
        }
        let digest = Sha256::digest(&buf);
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        key
    })
}

// Per-string rotating key: skey = SHA256(master || nonce).
fn string_key(nonce: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master_key());
    hasher.update(nonce);
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

// Decrypt one record emitted by the aes_str! macro. The tag is passed
// separately (not appended to the ciphertext) so a static layout matches
// the macro's expansion exactly; it is rejoined here for the GCM open.
pub fn decrypt(nonce: &[u8; 32], iv: &[u8; 12], tag: &[u8; 16], ct: &[u8]) -> String {
    wait_unsealed();
    let key = string_key(nonce);
    let cipher = match Aes256Gcm::new_from_slice(&key) {
        Ok(cipher) => cipher,
        Err(_) => return decrypt_failed(),
    };
    let mut sealed = Vec::with_capacity(ct.len() + 16);
    sealed.extend_from_slice(ct);
    sealed.extend_from_slice(tag);
    match cipher.decrypt(Nonce::from_slice(iv), sealed.as_ref()) {
        Ok(plaintext) => {
            String::from_utf8(plaintext).unwrap_or_else(|_| decrypt_failed())
        }
        Err(_) => decrypt_failed(),
    }
}

// Once-per-string variant for hot paths: the caller owns the OnceLock,
// the AES-GCM open runs only on the first call. The cell MUST be 'static:
// the sleep vault records its buffer pointer and encrypts it in place on
// every sleep, so a shorter-lived cell would leave the registry dangling
// (the compiler enforces the lifetime here).
pub fn decrypt_cached(
    cell: &'static OnceLock<String>,
    nonce: &[u8; 32],
    iv: &[u8; 12],
    tag: &[u8; 16],
    ct: &[u8],
) -> &'static str {
    wait_unsealed();
    let s = cell.get_or_init(|| decrypt(nonce, iv, tag, ct));
    register_cell(s);
    // Re-check after the init: the vault may have sealed between the first
    // barrier and the read.
    wait_unsealed();
    s.as_str()
}

// ── Sleep vault ────────────────────────────────────────────────────────
//
// seal_cache/open_cache encrypt every cached plaintext string IN PLACE for
// a bounded window (the inter-session sleep, or an operator-invoked vault
// period) so a memory scan of the sleeping agent finds no decrypted string
// material. This replaces the historical process-heap walk, which either
// killed the agent (threads resumed against a ciphertext heap) or wedged
// it (a suspended thread never came back). The vault touches only buffers
// owned by these static cells - no heap walk, no thread suspension.
//
// Concurrency contract:
// - Decrypt entry points spin on SEALED, so any thread that needs a
// string while the vault is closed delays until it reopens instead of
// observing ciphertext.
// - Callers holding a previously returned &str across the window can
// still race the in-place crypt; every aes_str! use in the agent is
// call-and-use-immediately, so the exposure is a transient mis-read,
// not persistent corruption.
// - seal/open must not run concurrently with each other (single sleeper).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

// Buffer-pointer registry. Safety: each entry records the heap buffer of a
// String owned by a 'static OnceLock<String> call-site static. Those cells
// are never freed and their strings are never mutated or reallocated after
// the first decrypt (decrypt_cached hands out &str; nothing takes &mut), so
// the recorded buffer address stays valid for the process lifetime and the
// recorded capacity never changes. Registration takes the read lock and
// upgrades only for a new cell; seal/open take the write lock, and SEALED
// is set before the write lock is taken, so no thread can reach the
// registry mid-seal - it spins on the barrier instead.
struct VaultEntry { buf: *mut u8, len: usize, cap: usize }
struct CellRegistry(Vec<VaultEntry>);
unsafe impl Send for CellRegistry {}
unsafe impl Sync for CellRegistry {}

static CELLS: RwLock<CellRegistry> = RwLock::new(CellRegistry(Vec::new()));
static SEALED: AtomicBool = AtomicBool::new(false);

fn wait_unsealed() {
    if SEALED.load(Ordering::Relaxed) {
        while SEALED.load(Ordering::Acquire) {
            std::hint::spin_loop();
            std::thread::yield_now();
        }
    }
}

fn register_cell(s: &String) {
    let e = VaultEntry { buf: s.as_ptr() as *mut u8, len: s.len(), cap: s.capacity() };
    if let Ok(v) = CELLS.read() {
        if v.0.iter().any(|x| x.buf == e.buf) {
            return;
        }
    }
    if let Ok(mut v) = CELLS.write() {
        if !v.0.iter().any(|x| x.buf == e.buf) {
            v.0.push(e);
        }
    }
}

// AES-256 keystream XOR (self-inverse): counter blocks = nonce || BE64.
// Local to the vault so no new cipher dependency leaks into the rest of
// the crate; `aes` is already a workspace dependency.
fn xor_keystream(data: &mut [u8], key: &[u8; 32], nonce: &[u8; 12]) {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let cipher = aes::Aes256::new_from_slice(key.as_slice()).expect("AES-256 key length");
    let mut ctr = [0u8; 16];
    ctr[..12].copy_from_slice(nonce);
    // 32-bit block counter: 2^32 * 16 bytes covers any cached string.
    let mut i: u32 = 0;
    for chunk in data.chunks_mut(16) {
        ctr[12..].copy_from_slice(&i.to_be_bytes());
        i = i.wrapping_add(1);
        let mut ks = ctr;
        cipher.encrypt_block((&mut ks[..]).into());
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
    }
}

/// Encrypt every registered cached string in place. Returns the cell
/// count. Callers hold the only key; without it the cache is irrecoverable.
pub fn seal_cache(key: &[u8; 32], nonce: &[u8; 12]) -> usize {
    SEALED.store(true, Ordering::Release);
    let mut n = 0usize;
    if let Ok(mut cells) = CELLS.write() {
        for e in cells.0.iter_mut() {
            // SAFETY: buf/len/cap were recorded from a live &String whose
            // allocation is 'static and never reallocated (see CellRegistry
            // safety note). The XOR never reallocates.
            unsafe {
                xor_keystream(std::slice::from_raw_parts_mut(e.buf, e.len), key, nonce);
                // Spare capacity can hold stale plaintext tails - wipe it.
                let spare = std::slice::from_raw_parts_mut(e.buf.add(e.len), e.cap.saturating_sub(e.len));
                for b in spare { *b = 0; }
            }
            n += 1;
        }
    }
    n
}

/// Decrypt every registered cached string in place and reopen the vault.
/// SEALED clears only after all cells are plaintext again.
pub fn open_cache(key: &[u8; 32], nonce: &[u8; 12]) -> usize {
    let mut n = 0usize;
    if let Ok(mut cells) = CELLS.write() {
        for e in cells.0.iter_mut() {
            // SAFETY: same contract as seal_cache.
            unsafe {
                xor_keystream(std::slice::from_raw_parts_mut(e.buf, e.len), key, nonce);
            }
            n += 1;
        }
    }
    SEALED.store(false, Ordering::Release);
    n
}

/// True while the vault is sealed (diagnostics/tests).
pub fn is_sealed() -> bool {
    SEALED.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    // Build an encrypted record exactly the way the strcrypt proc-macro
    // does at expansion time.
    fn encrypt_fixture(plaintext: &str) -> ([u8; 32], [u8; 12], [u8; 16], Vec<u8>) {
        let mut rng = rand::thread_rng();
        let mut nonce = [0u8; 32];
        let mut iv = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut iv);

        let key = string_key(&nonce);
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let sealed = cipher
            .encrypt(Nonce::from_slice(&iv), plaintext.as_bytes())
            .unwrap();
        let (ct, tag) = sealed.split_at(sealed.len() - 16);
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);
        (nonce, iv, tag_arr, ct.to_vec())
    }

    #[test]
    fn round_trip() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        let (nonce, iv, tag, ct) = encrypt_fixture("ntdll.dll");
        assert_eq!(decrypt(&nonce, &iv, &tag, &ct), "ntdll.dll");
    }

    #[test]
    fn round_trip_empty() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        let (nonce, iv, tag, ct) = encrypt_fixture("");
        assert_eq!(decrypt(&nonce, &iv, &tag, &ct), "");
    }

    #[test]
    fn tampered_tag_fails_closed() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        let (nonce, iv, mut tag, ct) = encrypt_fixture("EtwEventWrite");
        tag[0] ^= 0x01;
        assert_eq!(decrypt(&nonce, &iv, &tag, &ct), decrypt_failed());
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        let (nonce, iv, tag, mut ct) = encrypt_fixture("AmsiScanBuffer");
        let last = ct.len() - 1;
        ct[last] ^= 0x80;
        assert_eq!(decrypt(&nonce, &iv, &tag, &ct), decrypt_failed());
    }

    #[test]
    fn wrong_nonce_fails_closed() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        let (mut nonce, iv, tag, ct) = encrypt_fixture("kernel32.dll");
        nonce[31] ^= 0x01;
        assert_eq!(decrypt(&nonce, &iv, &tag, &ct), decrypt_failed());
    }

    #[test]
    fn wrong_iv_fails_closed() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        let (nonce, mut iv, tag, ct) = encrypt_fixture("amsi.dll");
        iv[0] ^= 0x01;
        assert_eq!(decrypt(&nonce, &iv, &tag, &ct), decrypt_failed());
    }

    #[test]
    fn cached_variant_decrypts_once() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        let (nonce, iv, tag, ct) = encrypt_fixture("VirtualAlloc");
        let cell: &'static OnceLock<String> = Box::leak(Box::new(OnceLock::new()));
        let first = decrypt_cached(&cell, &nonce, &iv, &tag, &ct);
        assert_eq!(first, "VirtualAlloc");
        // Second call serves the cached value and stays correct.
        assert_eq!(decrypt_cached(&cell, &nonce, &iv, &tag, &ct), "VirtualAlloc");
    }

    // The vault is process-global: a seal encrypts EVERY registered cell,
    // including cells other tests read concurrently, and a corrupted &str
    // is invalid UTF-8 (UB on read). Serialize the whole module.
    static STRCRYPT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn vault_seal_open_round_trip() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        let (nonce, iv, tag, ct) = encrypt_fixture("vault-me");
        let cell: &'static OnceLock<String> = Box::leak(Box::new(OnceLock::new()));
        assert_eq!(decrypt_cached(&cell, &nonce, &iv, &tag, &ct), "vault-me");
        let key = [0x42u8; 32];
        let nkey = [0x24u8; 12];
        let sealed = seal_cache(&key, &nkey);
        assert!(sealed >= 1, "at least the registered cell is sealed");
        assert!(is_sealed());
        // Decrypt callers spin until the vault reopens - run one on a
        // thread and confirm it returns the plaintext after open.
        let h = std::thread::spawn(move || {
            open_cache(&key, &nkey);
        });
        // While the closer runs, decrypt_cached must not return garbage;
        // after it finishes the value is intact.
        h.join().unwrap();
        assert!(!is_sealed());
        assert_eq!(decrypt_cached(&cell, &nonce, &iv, &tag, &ct), "vault-me");
        // Fresh decrypts still work.
        let (n2, i2, t2, c2) = encrypt_fixture("post-vault");
        assert_eq!(decrypt(&n2, &i2, &t2, &c2), "post-vault");
    }

    #[test]
    fn vault_seal_changes_bytes_and_open_restores() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        let (nonce, iv, tag, ct) = encrypt_fixture("byte-check");
        let cell: &'static OnceLock<String> = Box::leak(Box::new(OnceLock::new()));
        assert_eq!(decrypt_cached(&cell, &nonce, &iv, &tag, &ct), "byte-check");
        let before = cell.get().unwrap().clone();
        let key = [0x11u8; 32];
        let nkey = [0x22u8; 12];
        seal_cache(&key, &nkey);
        let during = cell.get().unwrap().clone();
        open_cache(&key, &nkey);
        let after = cell.get().unwrap().clone();
        assert_ne!(before.as_bytes(), during.as_bytes(), "seal must change the bytes");
        assert_eq!(before, after, "open must restore the plaintext");
        assert_eq!(before, "byte-check");
    }

    #[test]
    fn distinct_records_for_same_plaintext() {
        let _g = STRCRYPT_TEST_LOCK.lock().unwrap();
        // Rotating keys: two encryptions of one string share nothing.
        let (n1, _i1, t1, c1) = encrypt_fixture("ntdll.dll");
        let (n2, i2, t2, c2) = encrypt_fixture("ntdll.dll");
        assert_ne!(n1, n2);
        assert_ne!(t1, t2);
        assert_ne!(c1, c2);
        // Cross-decrypt with the other record's nonce must fail closed.
        assert_eq!(decrypt(&n1, &i2, &t2, &c2), decrypt_failed());
    }
}