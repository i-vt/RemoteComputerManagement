// src/agent/scripting/deps_host.rs
//
// Dependency host layer for the extension engine .
// BLUF: extensions declare the deps they need with a pragma comment and the
// host fetches missing deps before the script runs; native stubs that fail
// with a "DEP_MISSING:<id>" marker are retried once after a transparent
// fetch. Both paths go through the dep manager's bounded auto-fetch stub
// (RCM_DEP_AUTO_FETCH honored inside), so a skeleton agent grows its
// capability set on demand instead of failing with "function not found".
//
// Pragma syntax (comment lines anywhere in the script):
// // requires: dep:<id>
// // requires: dep:<id>@>=1.0.0
//
// DEP_MISSING contract (shared with the native-gating work stream): a
// gated native returns an error string containing "DEP_MISSING:<dep_id>".
// The catcher fetches <dep_id>, installs it, retries the call ONCE, and
// returns the retry result; when the fetch fails or the retry still
// reports the marker, the ORIGINAL error is returned unchanged.

use std::sync::{Arc, Mutex};

use crate::agent::deps::{self, DepManager};
use crate::strcrypt_rt;
use strcrypt::aes_str;

/// Marker prefix emitted by gated native stubs (contract: DEP_MISSING:<id>).
pub const DEP_MISSING_MARKER: &str = "DEP_MISSING:";

/// One parsed `// requires: dep:<id>[@>=<min_version>]` pragma.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepRequirement {
    pub id: String,
    /// Minimum acceptable version from `@>=x.y.z`; None = any version.
    pub min_version: Option<String>,
}

/// Parse all dep-requirement pragmas from a script source. Pure: comment
/// lines of the form `// requires: dep:<id>` or `// requires:
/// dep:<id>@>=x.y.z` are collected; anything else (including other
// "requires:" prose such as "requires: admin") is ignored.
pub fn parse_requires(source: &str) -> Vec<DepRequirement> {
    let mut out = Vec::new();
    for line in source.lines() {
        let comment = match line.trim_start().strip_prefix("//") {
            Some(c) => c.trim_start(),
            None => continue,
        };
        let spec = match comment.strip_prefix("requires:") {
            Some(s) => s.trim(),
            None => continue,
        };
        // One dep per pragma line; the token ends at whitespace.
        let token = spec.split_whitespace().next().unwrap_or("");
        let body = match token.strip_prefix("dep:") {
            Some(b) => b,
            None => continue,
        };
        let (id, min_version) = match body.split_once('@') {
            Some((i, constraint)) => {
                let v = constraint.strip_prefix(">=").unwrap_or(constraint);
                if deps::semver_satisfies_min(v, v) {
                    (i, Some(v.to_string()))
                } else {
                    continue; // malformed version constraint: ignore pragma
                }
            }
            None => (body, None),
        };
        if deps::valid_dep_id(id) {
            out.push(DepRequirement {
                id: id.to_string(),
                min_version,
            });
        }
    }
    out
}

/// Extract the dep id from a call result carrying the DEP_MISSING marker.
/// The id is the valid-dep-id charset run directly after the marker.
pub fn extract_dep_missing(text: &str) -> Option<String> {
    let start = text.find(DEP_MISSING_MARKER)? + DEP_MISSING_MARKER.len();
    let id: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '.' || *c == '_' || *c == '-')
        .collect();
    if deps::valid_dep_id(&id) {
        Some(id)
    } else {
        None
    }
}

/// Whether the installed version of a dep satisfies a requirement.
fn requirement_satisfied(mgr: &Arc<Mutex<DepManager>>, req: &DepRequirement) -> bool {
    let installed = mgr
        .lock()
        .ok()
        .and_then(|m| m.installed_version(&req.id));
    match (installed, &req.min_version) {
        (Some(v), Some(min)) => deps::semver_satisfies_min(&v, min),
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// Ensure every pragma requirement is installed, fetching missing or
/// outdated deps through the auto-fetch stub. The returned error names the
/// dep and the requirement so the operator sees exactly what is missing.
pub fn ensure_requirements(
    mgr: &Arc<Mutex<DepManager>>,
    reqs: &[DepRequirement],
) -> Result<(), String> {
    for req in reqs {
        if requirement_satisfied(mgr, req) {
            continue;
        }
        let note = match &req.min_version {
            Some(v) => format!("@>={}", v),
            None => String::new(),
        };
        deps::ensure_installed(mgr, &req.id).map_err(|e| {
            format!(
                "{} '{}{}': {}",
                aes_str!("extension requires dep"),
                req.id,
                note,
                e
            )
        })?;
        if !requirement_satisfied(mgr, req) {
            let have = mgr
                .lock()
                .ok()
                .and_then(|m| m.installed_version(&req.id))
                .unwrap_or_else(|| aes_str!("none"));
            return Err(format!(
                "{} '{}{}': {} {}",
                aes_str!("extension requires dep"),
                req.id,
                note,
                aes_str!("installed version is"),
                have
            ));
        }
    }
    Ok(())
}

/// DEP_MISSING catcher: run `call`; when the result carries the
/// "DEP_MISSING:<id>" marker, fetch+install <id> (auto-fetch stub, honors
/// RCM_DEP_AUTO_FETCH) and retry ONCE. Fetch failure or a retry that still
/// carries the marker returns the ORIGINAL result unchanged.
pub fn call_with_dep_retry<F>(mgr: &Arc<Mutex<DepManager>>, mut call: F) -> String
where
    F: FnMut() -> String,
{
    let first = call();
    let id = match extract_dep_missing(&first) {
        Some(id) => id,
        None => return first,
    };
    if deps::ensure_installed(mgr, &id).is_err() {
        return first;
    }
    let second = call();
    if extract_dep_missing(&second).is_some() {
        first
    } else {
        second
    }
}

/// Full extension-load path: scan `// requires: dep:` pragmas and fetch
/// missing deps BEFORE running, then run through the DEP_MISSING retry
/// catcher. `runner` executes the script (the caller owns the engine
/// lock); it is invoked at most twice (initial run + one retry).
pub fn run_with_deps<F>(script: &str, args: Vec<String>, mut runner: F) -> String
where
    F: FnMut(&str, Vec<String>) -> String,
{
    let mgr = deps::global_manager();
    let reqs = parse_requires(script);
    if !reqs.is_empty() {
        if let Err(e) = ensure_requirements(&mgr, &reqs) {
            return format!("{} {}", aes_str!("Error:"), e);
        }
    }
    call_with_dep_retry(&mgr, || runner(script, args.clone()))
}

// ── Unit tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::Digest as _;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[11u8; 32])
    }

    fn sign_manifest(key: &SigningKey, m: &mut deps::DepManifest) {
        let msg = m.canonical_signed_bytes().unwrap();
        m.signature = hex::encode(key.sign(&msg).to_bytes());
    }

    /// Mock-transfer install over the PUBLIC dep manager API: session key,
    /// signed manifest, chunks, wrapped key (same message order the server
    /// uses on the wire).
    fn install_via_mock_transfer(mgr: &Arc<Mutex<DepManager>>, id: &str, version: &str, payload: &[u8]) {
        let sk = test_signing_key();
        {
            let mut g = mgr.lock().unwrap();
            g.set_verify_key(sk.verifying_key());
            let session = [9u8; 32];
            g.set_session_key(&BASE64.encode(session)).unwrap();
        }
        let master = [3u8; 32];
        let dep_key = deps::derive_dep_key(&master, id, version).unwrap();
        let blob = deps::DepCipher::Aes256Gcm.encrypt(&dep_key, payload).unwrap();
        let mut m = deps::DepManifest {
            id: id.to_string(),
            version: version.to_string(),
            sha256: hex::encode(sha2::Sha256::digest(&blob)),
            size: blob.len() as u64,
            platforms: vec!["*".to_string()],
            min_agent_abi: "1.0.0".to_string(),
            min_server: "0.1.0".to_string(),
            capabilities: vec!["test".to_string()],
            kind: "rhai".to_string(),
            signature: String::new(),
        };
        sign_manifest(&sk, &mut m);
        {
            let mut g = mgr.lock().unwrap();
            g.handle_manifest(&BASE64.encode(serde_json::to_string(&m).unwrap()))
                .unwrap();
            let digest = hex::encode(sha2::Sha256::digest(&blob));
            let chunk_args = format!("{}|{}|0|1|{}|{}", id, version, BASE64.encode(&blob), digest);
            g.handle_chunk(&chunk_args).unwrap();
            let wrapped = deps::wrap_master_key(&[9u8; 32], &master).unwrap();
            let key_msg = serde_json::json!({
                "id": id, "version": version, "wrapped_key": hex::encode(&wrapped)
            });
            g.handle_dep_key(&BASE64.encode(key_msg.to_string().as_bytes()))
                .unwrap();
        }
    }

    fn test_manager(fetch_timeout_ms: u64) -> Arc<Mutex<DepManager>> {
        // Memory mode never touches cache_dir.
        let cfg = deps::DepsConfig {
            cipher: deps::DepCipher::Aes256Gcm,
            mode: deps::DepMode::Memory,
            cache_dir: std::path::PathBuf::from(strcrypt::aes_str!("./data/deps")),
            auto_fetch: true,
            fetch_timeout: std::time::Duration::from_millis(fetch_timeout_ms),
        };
        Arc::new(Mutex::new(DepManager::with_config(cfg).unwrap()))
    }

    // ── Pragma parsing (pure) ──────────────────────────────────────────

    #[test]
    fn pragma_parse_plain_and_min_version() {
        let src = "// requires: dep:psrunner\nprint_log(\"hi\");\n";
        let reqs = parse_requires(src);
        assert_eq!(reqs, vec![DepRequirement { id: "psrunner".into(), min_version: None }]);

        let src = "// requires: dep:credpack@>=1.0.0\n";
        let reqs = parse_requires(src);
        assert_eq!(reqs, vec![DepRequirement {
            id: "credpack".into(),
            min_version: Some("1.0.0".into()),
        }]);
    }

    #[test]
    fn pragma_parse_ignores_prose_and_malformed() {
        let src = "// requires: admin rights\n\
                   // requires: dep:\n\
                   // requires: dep:Bad Id\n\
                   // requires: dep:x@>=banana\n\
                   //requires: dep:ok_dep-1\n\
                   let x = 1; // requires: dep:trailing_not_comment_start\n";
        let reqs = parse_requires(src);
        // The indented comment with no space after // is still a comment;
        // the trailing-code comment IS a comment line too (trimmed start
        // does not begin with //, so it is ignored).
        assert_eq!(reqs, vec![DepRequirement { id: "ok_dep-1".into(), min_version: None }]);
    }

    #[test]
    fn pragma_parse_multiple_and_anywhere_in_file() {
        let src = "print_log(\"start\");\n// requires: dep:a\nlet x = 1;\n  //   requires:   dep:b@>=2.0.0  \n";
        let reqs = parse_requires(src);
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].id, "a");
        assert_eq!(reqs[1].id, "b");
        assert_eq!(reqs[1].min_version.as_deref(), Some("2.0.0"));
    }

    // ── DEP_MISSING marker extraction (pure) ───────────────────────────

    #[test]
    fn dep_missing_marker_extraction() {
        assert_eq!(extract_dep_missing("Error: DEP_MISSING:psrunner"), Some("psrunner".into()));
        assert_eq!(
            extract_dep_missing("x DEP_MISSING:credpack extra text"),
            Some("credpack".into())
        );
        assert_eq!(extract_dep_missing("no marker here"), None);
        assert_eq!(extract_dep_missing("DEP_MISSING:"), None);
        assert_eq!(extract_dep_missing("DEP_MISSING:Bad Id"), None);
        // Trailing punctuation is not part of the id charset.
        assert_eq!(extract_dep_missing("DEP_MISSING:mediapack!"), Some("mediapack".into()));
    }

    // ── requires-triggered fetch (mock pipeline) ───────────────────────

    #[test]
    fn requires_fetch_installs_then_satisfies() {
        let mgr = test_manager(3_000);
        let reqs = parse_requires("// requires: dep:latedep@>=1.0.0");
        let worker = mgr.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            install_via_mock_transfer(&worker, "latedep", "1.0.0", b"\"ok\"");
        });
        ensure_requirements(&mgr, &reqs).expect("fetch must satisfy the requirement");
        assert!(mgr.lock().unwrap().is_installed("latedep"));
        // Second call is a no-op (already satisfied).
        ensure_requirements(&mgr, &reqs).unwrap();
    }

    #[test]
    fn requires_fetch_failure_names_the_dep() {
        let mgr = test_manager(300);
        let reqs = parse_requires("// requires: dep:ghostdep");
        let err = ensure_requirements(&mgr, &reqs).unwrap_err();
        assert!(err.contains("ghostdep"), "error names the dep: {}", err);
    }

    #[test]
    fn requires_min_version_recheck_after_fetch() {
        let mgr = test_manager(3_000);
        let reqs = parse_requires("// requires: dep:olddep@>=9.9.9");
        let worker = mgr.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            install_via_mock_transfer(&worker, "olddep", "1.0.0", b"\"ok\"");
        });
        let err = ensure_requirements(&mgr, &reqs).unwrap_err();
        assert!(err.contains("olddep"), "{}", err);
        assert!(err.contains("9.9.9"), "{}", err);
    }

    // ── DEP_MISSING retry-once semantics ───────────────────────────────

    #[test]
    fn dep_missing_fetch_ok_retries_once_and_succeeds() {
        let mgr = test_manager(3_000);
        let worker = mgr.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            install_via_mock_transfer(&worker, "psrunner", "1.0.0", b"\"ok\"");
        });
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls2 = calls.clone();
        let out = call_with_dep_retry(&mgr, move || {
            let n = calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                "Error: DEP_MISSING:psrunner (gated native)".to_string()
            } else {
                "psrunner output".to_string()
            }
        });
        assert_eq!(out, "psrunner output");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2, "exactly one retry");
    }

    #[test]
    fn dep_missing_fetch_fail_returns_original_error() {
        let mgr = test_manager(300); // short budget: fetch times out
        let original = "Error: DEP_MISSING:ghostdep (gated native)";
        let out = call_with_dep_retry(&mgr, || original.to_string());
        assert_eq!(out, original, "original error must be returned unchanged");
    }

    #[test]
    fn dep_missing_retry_still_failing_returns_original() {
        let mgr = test_manager(3_000);
        // Install a DIFFERENT dep than the marker names; the marker dep
        // never arrives, so the fetch times out... instead simulate the
        // "installed but native still stubbed" case by making the marker
        // point at a dep we install while the call keeps failing.
        let worker = mgr.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            install_via_mock_transfer(&worker, "stubdep", "1.0.0", b"\"ok\"");
        });
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls2 = calls.clone();
        let out = call_with_dep_retry(&mgr, move || {
            calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            "Error: DEP_MISSING:stubdep".to_string()
        });
        assert_eq!(out, "Error: DEP_MISSING:stubdep", "original error on persistent marker");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2, "exactly one retry");
    }
}
