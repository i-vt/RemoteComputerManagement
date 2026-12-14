// src/agent/self_update.rs
//
// Hash-verified, signature-checked agent self-update .
//
// Wire protocol (all commands are normal signed SecuredCommands):
// update:check|<manifest b64> -> verify signature + platform,
// report applicability, change nothing
// update:begin|<manifest b64>|<chunks> -> verify manifest, open staging
// update:chunk|<index>|<payload b64> -> buffer one chunk (out of order ok)
// update:apply -> hash-verify, atomic swap, restart
// update:abort -> drop staged bytes
//
// Trust chain: the manifest signature is an ed25519 signature with the
// build's signing key (the same key that signs SecuredCommands) over the
// canonical manifest form, and the manifest pins the payload SHA-256 plus
// the target os/arch/dep_abi triple. An update that fails any check is
// rejected before a single byte touches the install path.
//
// Swap mechanics:
// - write payload to <exe>.new
// - rename running exe to <exe>.bak (allowed on Windows for a running exe)
// - rename <exe>.new to <exe> (POSIX rename / Windows replace semantics)
// - POSIX: execve self-replace; if execve returns, restore .bak and report
// - Windows: spawn the new binary as a child and watch the status file for
// its boot-ok mark within update_health_timeout_secs; on timeout kill the
// child, restore .bak, keep running the old build
// - the new process proves boot health in startup_check() and reports
// update_status on its first C2 session (see send_pending_report)
//
// Crash-after-exec on POSIX has no in-binary rollback (the old process is
// gone); that case needs a supervisor wrapper, which is tracked separately.

use std::path::PathBuf;
use std::sync::Mutex;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::common::UpdateManifest;
use crate::strcrypt_rt;
use strcrypt::aes_str;

// ── Manifest verification (pure) ─────────────────────────────────────────

/// Verify the manifest signature against the build's signing key.
pub fn verify_manifest(m: &UpdateManifest, key: &VerifyingKey) -> Result<(), String> {
    let sig_raw = B64.decode(&m.signature)
        .map_err(|_| aes_str!("manifest signature is not base64").to_string())?;
    let sig = Signature::from_slice(&sig_raw)
        .map_err(|_| aes_str!("manifest signature is not ed25519").to_string())?;
    key.verify(&m.canonical_bytes(), &sig)
        .map_err(|_| aes_str!("manifest signature invalid").to_string())
}

/// Does this binary match the manifest target triple? Compares against the
// running build's os/arch and dep ABI (cfg target_env).
pub fn manifest_applicable(m: &UpdateManifest) -> bool {
    m.target_os == std::env::consts::OS
        && m.target_arch == std::env::consts::ARCH
        && m.dep_abi == current_dep_abi()
}

/// Dependency ABI of the running build (target_env at compile time).
pub fn current_dep_abi() -> &'static str {
    // target_env is "" on some bare-metal targets; normalize to "none".
    // (std::env::consts has no ENV entry; resolve via cfg! at compile time.)
    if cfg!(target_env = "") {
        "none"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "musl") {
        "musl"
    } else {
        "other"
    }
}

/// SHA-256 hex of the payload must equal the manifest hash.
pub fn payload_hash_ok(m: &UpdateManifest, payload: &[u8]) -> bool {
    let digest = Sha256::digest(payload);
    hex::encode(digest) == m.sha256
}

// ── Swap state machine (pure, unit-tested) ───────────────────────────────

/// Stages of an update application. Transitions are explicit; anything off
/// the happy path lands in RolledBack or Failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateStage {
    Idle,
    ManifestOk,
    Receiving,
    Staged,
    Swapped,
    PendingBoot,
    Healthy,
    RolledBack,
    Failed,
}

/// Events that drive the update state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateEvent {
    ManifestVerified,
    ChunkReceived,
    AllChunksReceived,
    HashVerified,
    SwapDone,
    Restarted,
    BootOk,
    HealthTimeout,
    Error,
}

/// Pure transition function. Illegal transitions are rejected, which keeps
/// the handler code honest about ordering (e.g. apply before all chunks).
pub fn advance(stage: UpdateStage, event: UpdateEvent) -> Result<UpdateStage, String> {
    use UpdateEvent::*;
    use UpdateStage::*;
    let next = match (stage, event) {
        (Idle, ManifestVerified) => ManifestOk,
        (ManifestOk, ChunkReceived) => Receiving,
        (Receiving, ChunkReceived) => Receiving,
        (Receiving, AllChunksReceived) | (ManifestOk, AllChunksReceived) => Staged,
        (Staged, HashVerified) => Staged,
        (Staged, SwapDone) => Swapped,
        (Swapped, Restarted) => PendingBoot,
        (PendingBoot, BootOk) => Healthy,
        (PendingBoot, HealthTimeout) => RolledBack,
        (Swapped, Error) => RolledBack,
        (_, Error) => Failed,
        _ => return Err(format!("illegal update transition {:?} + {:?}", stage, event)),
    };
    Ok(next)
}

// ── Chunk staging ────────────────────────────────────────────────────────

struct Staging {
    manifest: UpdateManifest,
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
}

impl Staging {
    fn complete(&self) -> bool {
        self.received == self.chunks.len()
    }
}

static STAGING: Mutex<Option<Staging>> = Mutex::new(None);

fn lock_staging() -> std::sync::MutexGuard<'static, Option<Staging>> {
    STAGING.lock().unwrap_or_else(|e| e.into_inner())
}

/// update:check - verify the manifest only, report applicability.
pub fn cmd_check(manifest_b64: &str, key: &VerifyingKey) -> Result<String, String> {
    let m = decode_manifest(manifest_b64)?;
    verify_manifest(&m, key)?;
    if manifest_applicable(&m) {
        Ok(format!("{}: {}", aes_str!("update applicable"), m.version))
    } else {
        Err(format!("{}: {} ({}/{}/{} {} {}/{}/{})",
            aes_str!("platform mismatch"), m.version,
            m.target_os, m.target_arch, m.dep_abi,
            aes_str!("vs"), std::env::consts::OS, std::env::consts::ARCH, current_dep_abi()))
    }
}

/// update:begin - verify manifest and open a staging buffer.
pub fn cmd_begin(manifest_b64: &str, total_chunks: usize, key: &VerifyingKey) -> Result<String, String> {
    if total_chunks == 0 || total_chunks > 4096 {
        return Err(aes_str!("bad chunk count").to_string());
    }
    let m = decode_manifest(manifest_b64)?;
    verify_manifest(&m, key)?;
    if !manifest_applicable(&m) {
        return Err(aes_str!("platform mismatch").to_string());
    }
    let mut guard = lock_staging();
    *guard = Some(Staging {
        manifest: m.clone(),
        chunks: vec![None; total_chunks],
        received: 0,
    });
    Ok(format!("{}: {} ({} {})", aes_str!("update staged"), m.version, total_chunks, aes_str!("chunks")))
}

/// update:chunk - buffer one chunk; duplicate indexes are idempotent.
pub fn cmd_chunk(index: usize, payload_b64: &str) -> Result<String, String> {
    let raw = B64.decode(payload_b64)
        .map_err(|_| aes_str!("chunk not base64").to_string())?;
    if raw.len() > 4 * 1024 * 1024 {
        return Err(aes_str!("chunk too large").to_string());
    }
    let mut guard = lock_staging();
    let st = guard.as_mut().ok_or_else(|| aes_str!("no update staged").to_string())?;
    if index >= st.chunks.len() {
        return Err(aes_str!("chunk index out of range").to_string());
    }
    if st.chunks[index].is_none() {
        st.received += 1;
    }
    st.chunks[index] = Some(raw);
    Ok(format!("{} {}/{}", aes_str!("chunk"), st.received, st.chunks.len()))
}

/// update:abort - drop staged bytes.
pub fn cmd_abort() -> String {
    *lock_staging() = None;
    aes_str!("update aborted").to_string()
}

fn decode_manifest(manifest_b64: &str) -> Result<UpdateManifest, String> {
    let raw = B64.decode(manifest_b64)
        .map_err(|_| aes_str!("manifest not base64").to_string())?;
    serde_json::from_slice(&raw)
        .map_err(|_| aes_str!("manifest not valid").to_string())
}

/// Assemble the staged payload and verify the manifest hash. Returns the
/// manifest and payload on success. An INCOMPLETE staging is left in place
/// (a premature update:apply must not nuke a partially downloaded update);
/// the staging is cleared on success and on a hash mismatch (terminal for
/// that payload).
fn take_verified_payload() -> Result<(UpdateManifest, Vec<u8>), String> {
    {
        let guard = lock_staging();
        let st = guard.as_ref().ok_or_else(|| aes_str!("no update staged").to_string())?;
        if !st.complete() {
            return Err(aes_str!("update incomplete").to_string());
        }
    }
    let st = lock_staging().take().ok_or_else(|| aes_str!("no update staged").to_string())?;
    let mut payload = Vec::new();
    for (i, c) in st.chunks.iter().enumerate() {
        match c {
            Some(bytes) => payload.extend_from_slice(bytes),
            None => return Err(format!("{} {}", aes_str!("missing chunk"), i)),
        }
    }
    if !payload_hash_ok(&st.manifest, &payload) {
        return Err(aes_str!("payload hash mismatch").to_string());
    }
    Ok((st.manifest, payload))
}

// ── Status file + report-back ────────────────────────────────────────────

/// Persisted update status; survives the exec/restart so the new process
/// can report the outcome on its first session.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UpdateStatus {
    pub version: String,
    /// applying | pending_boot | boot_ok | ok | rollback | error
    pub state: String,
    pub detail: String,
    pub ts: i64,
    /// True until the report has been delivered to the server.
    pub report_pending: bool,
}

fn status_path() -> PathBuf {
    crate::agent::identity::data_dir().join(aes_str!("update_status.json"))
}

fn write_status(st: &UpdateStatus) -> std::io::Result<()> {
    let path = status_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(aes_str!("tmp"));
    std::fs::write(&tmp, serde_json::to_vec(st).unwrap_or_default())?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn read_status() -> Option<UpdateStatus> {
    let raw = std::fs::read(status_path()).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// The report line sent over the result channel:
/// UPDATE_STATUS|<version>|<ok|rollback|error>|<detail>
pub fn report_line(st: &UpdateStatus) -> String {
    let state = match st.state.as_str() {
        "ok" | "boot_ok" => aes_str!("ok"),
        "rollback" => aes_str!("rollback"),
        _ => aes_str!("error"),
    };
    format!("UPDATE_STATUS|{}|{}|{}", st.version, state, st.detail)
}

/// Called early in the agent run: if a swapped binary boots, mark boot-ok.
/// Returns the status when a report is owed to the server.
pub fn startup_check() -> Option<UpdateStatus> {
    let mut st = read_status()?;
    if st.state == "pending_boot" {
        // We are the freshly swapped binary and we booted: that is the local
        // health proof the old process (Windows) watches for.
        st.state = aes_str!("boot_ok").to_string();
        st.report_pending = true;
        let _ = write_status(&st);
    }
    if st.report_pending { Some(st) } else { None }
}

/// Called after every successful connect/registration. Delivers the pending
/// update report over the result channel exactly once, then cleans up the
/// .bak left by a healthy swap.
pub async fn send_pending_report(tx: &tokio::sync::mpsc::Sender<Vec<u8>>) {
    let Some(mut st) = startup_check() else { return };
    let line = report_line(&st);
    let resp = crate::common::CommandResponse {
        request_id: 0,
        output: line,
        error: String::new(),
        exit_code: 0,
    };
    if let Ok(data) = serde_json::to_vec(&resp) {
        if tx.send(data).await.is_ok() {
            st.report_pending = false;
            let _ = write_status(&st);
            if st.state == "ok" || st.state == "boot_ok" {
                remove_backup();
            }
        }
    }
}

// ── Apply: swap + restart ────────────────────────────────────────────────

/// update:apply - verify the staged payload and swap the running binary.
/// On the POSIX happy path this never returns (execve replaces the process);
/// it returns only to report a failure (already rolled back) or, on Windows,
/// after the child-and-handoff completes.
pub fn cmd_apply(health_timeout_secs: u64) -> Result<String, String> {
    let (manifest, payload) = take_verified_payload()?;
    apply(&manifest, &payload, health_timeout_secs)
}

/// The swap proper, split from the command handler for testability of the
/// pre-exec steps.
fn apply(manifest: &UpdateManifest, payload: &[u8], health_timeout_secs: u64) -> Result<String, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("{}: {}", aes_str!("current_exe failed"), e))?;
    let new_path = with_suffix(&exe, &aes_str!(".new"));
    let bak_path = with_suffix(&exe, &aes_str!(".bak"));

    let mut st = UpdateStatus {
        version: manifest.version.clone(),
        state: aes_str!("applying").to_string(),
        detail: String::new(),
        ts: chrono::Utc::now().timestamp(),
        report_pending: true,
    };

    // Stage the new binary next to the current one.
    if let Err(e) = write_executable(&new_path, payload) {
        return fail_status(&mut st, format!("{}: {}", aes_str!("write new binary failed"), e));
    }

    // Atomic-ish swap: exe -> .bak, .new -> exe. Both renames are on the same
    // filesystem because all three paths share the exe's directory.
    if let Err(e) = swap_files(&exe, &new_path, &bak_path) {
        let _ = std::fs::remove_file(&new_path);
        return fail_status(&mut st, format!("{}: {}", aes_str!("swap failed"), e));
    }

    st.state = aes_str!("pending_boot").to_string();
    let _ = write_status(&st);

    restart(&exe, &bak_path, &st, health_timeout_secs)
}

fn with_suffix(exe: &std::path::Path, suffix: &str) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

fn write_executable(path: &std::path::Path, payload: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, payload)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn swap_files(exe: &std::path::Path, new_path: &std::path::Path, bak_path: &std::path::Path) -> std::io::Result<()> {
    let _ = std::fs::remove_file(bak_path);
    // Rename the running binary away first; Windows permits renaming a
    // running exe, and on POSIX this is the classic atomic swap pair.
    std::fs::rename(exe, bak_path)?;
    if let Err(e) = std::fs::rename(new_path, exe) {
        // Best effort: put the old binary back where it belongs.
        let _ = std::fs::rename(bak_path, exe);
        return Err(e);
    }
    Ok(())
}

fn remove_backup() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(with_suffix(&exe, &aes_str!(".bak")));
    }
}

fn fail_status(st: &mut UpdateStatus, detail: String) -> Result<String, String> {
    st.state = aes_str!("error").to_string();
    st.detail = detail.clone();
    st.report_pending = true;
    let _ = write_status(st);
    Err(detail)
}

/// Restart into the swapped binary; platform-specific.
#[cfg(unix)]
fn restart(exe: &std::path::Path, bak_path: &std::path::Path, st: &UpdateStatus, _timeout: u64) -> Result<String, String> {
    use std::os::unix::process::CommandExt;
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // execve replaces this process image; it only returns on failure.
    let err = std::process::Command::new(exe).args(&args).exec();
    // Exec failed: restore the backup and keep the old process alive.
    let _ = std::fs::remove_file(exe);
    let _ = std::fs::rename(bak_path, exe);
    let mut st = st.clone();
    st.state = aes_str!("rollback").to_string();
    st.detail = format!("{}: {}", aes_str!("exec failed"), err);
    let _ = write_status(&st);
    Err(format!("{}: {}", aes_str!("exec failed; rolled back"), err))
}

/// Windows: child-and-handoff. Spawn the new binary, watch the status file
/// for its boot-ok mark, then exit. On health timeout: kill the child,
/// restore .bak, keep running the old build.
#[cfg(windows)]
fn restart(exe: &std::path::Path, bak_path: &std::path::Path, st: &UpdateStatus, timeout_secs: u64) -> Result<String, String> {
    let child = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .env(aes_str!("RCM_UPDATE_CHILD"), aes_str!("1"))
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(exe);
            let _ = std::fs::rename(bak_path, exe);
            let mut st = st.clone();
            st.state = aes_str!("rollback").to_string();
            st.detail = format!("{}: {}", aes_str!("spawn failed"), e);
            let _ = write_status(&st);
            return Err(format!("{}: {}", aes_str!("spawn failed; rolled back"), e));
        }
    };

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.max(5));
    loop {
        if let Some(cur) = read_status() {
            if cur.state == aes_str!("boot_ok") || cur.state == "ok" {
                // New binary is healthy; hand off. The child reports the
                // update_status on its first session.
                std::process::exit(0);
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = std::fs::remove_file(exe);
            let _ = std::fs::rename(bak_path, exe);
            let mut st = st.clone();
            st.state = aes_str!("rollback").to_string();
            st.detail = aes_str!("health check timeout").to_string();
            let _ = write_status(&st);
            return Err(aes_str!("health check timeout; rolled back").to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

// Keep the strcrypt runtime import used like every other agent module.
#[allow(dead_code)]
fn _anchor() { let _ = strcrypt_rt::decrypt; }

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use ed25519_dalek::SigningKey;

    /// The staging buffer is a process-global static (one update per agent),
    /// so the tests that touch it must not run concurrently.
    static STAGING_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn sign_manifest(key: &SigningKey, m: &UpdateManifest) -> UpdateManifest {
        let sig = key.sign(&m.canonical_bytes());
        UpdateManifest { signature: B64.encode(sig.to_bytes()), ..m.clone() }
    }

    fn manifest_for_this_platform(key: &SigningKey, payload: &[u8]) -> UpdateManifest {
        let m = UpdateManifest {
            version: "9.9.9".into(),
            sha256: hex::encode(Sha256::digest(payload)),
            signature: String::new(),
            target_os: std::env::consts::OS.into(),
            target_arch: std::env::consts::ARCH.into(),
            dep_abi: current_dep_abi().into(),
        };
        sign_manifest(key, &m)
    }

    #[test]
    fn test_manifest_verify_ok_and_bad() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let vk = key.verifying_key();
        let payload = b"new-agent-binary";
        let m = manifest_for_this_platform(&key, payload);
        assert!(verify_manifest(&m, &vk).is_ok());
        assert!(manifest_applicable(&m));
        assert!(payload_hash_ok(&m, payload));

        // Tampered hash: signature no longer matches the canonical form.
        let mut bad = m.clone();
        bad.sha256 = hex::encode([0u8; 32]);
        assert!(verify_manifest(&bad, &vk).is_err());

        // Valid signature but wrong payload bytes: hash check catches it.
        assert!(!payload_hash_ok(&m, b"tampered"));

        // Signature from the wrong key never verifies.
        let other = SigningKey::from_bytes(&[4u8; 32]);
        let m2 = sign_manifest(&other, &UpdateManifest {
            version: "9.9.9".into(), sha256: m.sha256.clone(), signature: String::new(),
            target_os: std::env::consts::OS.into(), target_arch: std::env::consts::ARCH.into(),
            dep_abi: current_dep_abi().into(),
        });
        assert!(verify_manifest(&m2, &vk).is_err());
    }

    #[test]
    fn test_manifest_platform_mismatch() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let m = UpdateManifest {
            version: "1.0.0".into(),
            sha256: hex::encode(Sha256::digest(b"x")),
            signature: String::new(),
            target_os: "plan9".into(),
            target_arch: "mips".into(),
            dep_abi: "musl".into(),
        };
        let m = sign_manifest(&key, &m);
        assert!(verify_manifest(&m, &key.verifying_key()).is_ok());
        assert!(!manifest_applicable(&m));
        // cmd_check reports the mismatch without touching staging.
        let b64 = B64.encode(serde_json::to_vec(&m).unwrap());
        assert!(cmd_check(&b64, &key.verifying_key()).is_err());
    }

    #[test]
    fn test_state_machine_happy_and_illegal() {
        use UpdateEvent::*;
        use UpdateStage::*;
        let mut st = Idle;
        st = advance(st, ManifestVerified).unwrap();
        st = advance(st, ChunkReceived).unwrap();
        st = advance(st, AllChunksReceived).unwrap();
        assert_eq!(st, Staged);
        st = advance(st, HashVerified).unwrap();
        st = advance(st, SwapDone).unwrap();
        st = advance(st, Restarted).unwrap();
        st = advance(st, BootOk).unwrap();
        assert_eq!(st, Healthy);
        // Illegal: apply before staging.
        assert!(advance(Idle, SwapDone).is_err());
        assert!(advance(Receiving, Restarted).is_err());
        // Rollback path.
        let st = advance(PendingBoot, HealthTimeout).unwrap();
        assert_eq!(st, RolledBack);
        let st = advance(Swapped, Error).unwrap();
        assert_eq!(st, RolledBack);
        // Error from anywhere else is terminal failure.
        assert_eq!(advance(Receiving, Error).unwrap(), Failed);
    }

    #[test]
    fn test_staging_assemble_and_hash() {
        let _serial = STAGING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let payload: Vec<u8> = (0..10_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let m = manifest_for_this_platform(&key, &payload);
        let m_b64 = B64.encode(serde_json::to_vec(&m).unwrap());

        cmd_abort();
        // Chunk it in 3 pieces, delivered out of order.
        let third = payload.len() / 3;
        let parts = [&payload[..third], &payload[third..2 * third], &payload[2 * third..]];
        cmd_begin(&m_b64, 3, &key.verifying_key()).unwrap();
        cmd_chunk(2, &B64.encode(parts[2])).unwrap();
        cmd_chunk(0, &B64.encode(parts[0])).unwrap();
        // Incomplete: apply must fail.
        assert!(cmd_apply(5).is_err());
        cmd_chunk(1, &B64.encode(parts[1])).unwrap();

        let (m2, assembled) = take_verified_payload().unwrap();
        assert_eq!(assembled, payload);
        assert_eq!(m2.version, "9.9.9");
        cmd_abort();
    }

    #[test]
    fn test_staging_rejects_bad_begin() {
        let _serial = STAGING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let key = SigningKey::from_bytes(&[5u8; 32]);
        cmd_abort();
        // Manifest signed by the wrong key.
        let other = SigningKey::from_bytes(&[6u8; 32]);
        let m = manifest_for_this_platform(&other, b"payload");
        let m_b64 = B64.encode(serde_json::to_vec(&m).unwrap());
        assert!(cmd_begin(&m_b64, 1, &key.verifying_key()).is_err());
        // Zero and absurd chunk counts rejected.
        let m = manifest_for_this_platform(&key, b"payload");
        let m_b64 = B64.encode(serde_json::to_vec(&m).unwrap());
        assert!(cmd_begin(&m_b64, 0, &key.verifying_key()).is_err());
        assert!(cmd_begin(&m_b64, 99999, &key.verifying_key()).is_err());
        cmd_abort();
    }

    #[test]
    fn test_report_line_and_status_roundtrip() {
        let st = UpdateStatus {
            version: "2.0.0".into(),
            state: "boot_ok".into(),
            detail: "clean".into(),
            ts: 0,
            report_pending: true,
        };
        assert_eq!(report_line(&st), "UPDATE_STATUS|2.0.0|ok|clean");
        let st2 = UpdateStatus { state: "rollback".into(), ..st.clone() };
        assert_eq!(report_line(&st2), "UPDATE_STATUS|2.0.0|rollback|clean");
        let st3 = UpdateStatus { state: "applying".into(), ..st.clone() };
        assert_eq!(report_line(&st3), "UPDATE_STATUS|2.0.0|error|clean");
    }

    #[test]
    fn test_swap_files_in_tempdir() {
        // Exercise the file placement of the swap without exec: old exe,
        // new payload, expect .bak + replaced exe bytes.
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("agent");
        let new_path = dir.path().join("agent.new");
        let bak_path = dir.path().join("agent.bak");
        std::fs::write(&exe, b"old-binary").unwrap();
        std::fs::write(&new_path, b"new-binary").unwrap();
        swap_files(&exe, &new_path, &bak_path).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new-binary");
        assert_eq!(std::fs::read(&bak_path).unwrap(), b"old-binary");
        assert!(!new_path.exists());
    }
}
