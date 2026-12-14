// tests/test_scripting_crednative.rs
//
// End-to-end wiring tests for scripting/crednative.rs: every native runs
// through the real Rhai engine so registration, arity overloading, and the
// base64/hex byte-carrier contract are exercised. Crypto known-answer
// vectors live in the module's unit tests; here the NIST AES-GCM vector is
// replayed through the script boundary, and the parser natives are checked
// for honest errors on bad input.
//
// Whole file is gated on dep-cred-native: the skeleton profile registers
// DEP_MISSING stubs instead of the real natives (see
// tests/test_skeleton_gates.rs for the stub-side assertions).
#![cfg(feature = "dep-cred-native")]

use rcm::agent::scripting::ExtensionManager;

fn run(script: &str) -> String {
    ExtensionManager::new().run_script(script, vec![])
}

// NIST AES-256-GCM all-zero vector wrapped as a Chromium v10 blob:
// "v10" || nonce[12]=0 || ct=cea7403d.. || tag=d0d1c8a7...
const V10_BLOB_B64: &str = "djEwAAAAAAAAAAAAAAAAzqdAPU1ga24HTsXTuvOdGNDRyKeZmWvwJluYtdSKuRk=";
const KEY32_ZERO_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[test]
fn chrome_v10_decrypt_through_engine() {
    let script = format!(
        r#"internal_chrome_decrypt_v10("{}", "{}")"#,
        V10_BLOB_B64, KEY32_ZERO_B64
    );
    assert_eq!(run(&script), "00000000000000000000000000000000");
}

#[test]
fn chrome_v11_accepts_same_scheme() {
    // v10/v11 share the AES-256-GCM layout; the v11 entry point must accept
    // a v10-prefixed blob too.
    let script = format!(
        r#"internal_chrome_decrypt_v11("{}", "{}")"#,
        V10_BLOB_B64, KEY32_ZERO_B64
    );
    assert_eq!(run(&script), "00000000000000000000000000000000");
}

#[test]
fn chrome_v20_app_bound_is_honest() {
    let r = run(r#"internal_chrome_decrypt_v10("djIwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")"#);
    assert!(r.starts_with("Error:"), "expected error, got {}", r);
    assert!(r.contains("app-bound"), "expected app-bound note, got {}", r);
}

#[test]
fn chrome_decrypt_rejects_bad_carrier() {
    let r = run(r#"internal_chrome_decrypt_v10("!!!", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")"#);
    assert!(r.starts_with("Error:"), "expected error, got {}", r);
}

#[test]
fn masterkey_bad_json_is_honest() {
    let r = run(r#"internal_chrome_masterkey_from_local_state("not json")"#);
    assert!(r.starts_with("Error:"), "expected error, got {}", r);
}

#[cfg(target_os = "linux")]
#[test]
fn masterkey_linux_pbkdf2_fallback_through_engine() {
    // "{}" has no os_crypt section: Linux profiles derive the keyring key.
    // PBKDF2-HMAC-SHA1("peanuts", "saltysalt", 1, 16), base64-encoded.
    let r = run(r#"internal_chrome_masterkey_from_local_state("{}")"#);
    assert_eq!(r, "/WIf5aK0AlOd+hR8qScneA==");
}

#[cfg(not(target_os = "windows"))]
#[test]
fn masterkey_windows_blob_is_honest_off_windows() {
    // os_crypt.encrypted_key present but DPAPI is Windows-only.
    let r = run(r#"internal_chrome_masterkey_from_local_state("{\"os_crypt\":{\"encrypted_key\":\"RFBBUEl3cmFwcGVkLWtleS1ibG9i\"}}")"#);
    assert!(r.starts_with("Error:"), "expected error, got {}", r);
    assert!(r.contains("DPAPI"), "expected DPAPI note, got {}", r);
}

#[test]
fn sqlite_locked_read_missing_file() {
    let r = run(r#"internal_sqlite_locked_read("/nonexistent/no-such.db")"#);
    assert!(r.starts_with("Error:"), "expected error, got {}", r);
}

#[test]
fn login_data_parse_rejects_non_sqlite() {
    let r = run(r#"internal_login_data_parse("hex:00")"#);
    assert!(r.starts_with("Error:"), "expected error, got {}", r);
}

#[test]
fn history_parse_rejects_non_sqlite() {
    let r = run(r#"internal_history_parse("hex:00")"#);
    assert!(r.starts_with("Error:"), "expected error, got {}", r);
}

#[test]
fn bookmarks_parse_chromium_json_through_engine() {
    // No fixture file needed: the script base64-encodes a Bookmarks JSON
    // document and the native parses it back out.
    let r = run(r#"
        let j = "{\"roots\":{\"bookmark_bar\":{\"name\":\"bar\",\"type\":\"folder\",\"children\":[{\"name\":\"A\",\"type\":\"url\",\"url\":\"https://a.example\"}]}}}";
        internal_bookmarks_parse(internal_base64_encode(j))
    "#);
    assert!(r.contains("https://a.example"), "expected url in rows, got {}", r);
}

#[test]
fn firefox_nss_rejects_garbage_inputs() {
    let r = run(r#"internal_firefox_nss_decrypt("hex:00", "hex:00", "")"#);
    assert!(r.starts_with("Error:"), "expected error, got {}", r);
}
