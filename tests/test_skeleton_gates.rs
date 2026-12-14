// tests/test_skeleton_gates.rs
//
// Meta test for the skeleton capability gates (dep-ps, dep-cred-native,
// dep-injection, dep-media).
//
// The same file compiles under both profiles and branches on
// cfg!(feature = "..."):
// - full profile (feature ON): the real natives are registered, so a
// call must NOT produce the DEP_MISSING marker and must NOT fail with
// "Function not found".
// - skeleton profile (feature OFF, `--no-default-features --features
// core`): the same call returns the structured DEP_MISSING stub error
// (see src/agent/scripting/depstub.rs), proving scripts still parse
// and fail only at call time with a machine-readable marker.

use rcm::agent::scripting::depstub;
use rcm::agent::scripting::ExtensionManager;

fn run(script: &str) -> String {
    ExtensionManager::new().run_script(script, vec![])
}

/// Assert the skeleton/full contract for one gated native call.
fn assert_gate(feature_on: bool, dep_id: &str, fn_name: &str, call: &str) {
    let out = run(call);
    if feature_on {
        assert!(
            !out.contains(depstub::DEP_MISSING_PREFIX),
            "{} must be the real impl when its group is compiled in: {}",
            fn_name, out
        );
        assert!(
            !out.contains("Function not found"),
            "{} must stay registered: {}",
            fn_name, out
        );
    } else {
        let marker = format!("{}{}", depstub::DEP_MISSING_PREFIX, dep_id);
        assert!(
            out.starts_with(&marker),
            "{} must start with {}: {}",
            fn_name, marker, out
        );
        assert!(out.contains(fn_name), "{} names the fn: {}", fn_name, out);
        assert!(
            out.contains("unavailable in skeleton build"),
            "{} carries the remediation text: {}",
            fn_name, out
        );
    }
}

#[test]
fn gate_ps_exec_natives() {
    let on = cfg!(feature = "dep-ps");
    assert_gate(on, depstub::DEP_PSRUNNER, "exec_os", r#"exec_os("echo rcm_probe")"#);
    assert_gate(on, depstub::DEP_PSRUNNER, "exec_os_timeout", r#"exec_os_timeout("echo rcm_probe", 5)"#);
    if on {
        // Sanity: the real exec path actually ran the command.
        assert!(run(r#"exec_os("echo rcm_probe")"#).contains("rcm_probe"));
    }
}

#[test]
fn gate_cred_native_natives() {
    let on = cfg!(feature = "dep-cred-native");
    assert_gate(on, depstub::DEP_CREDPACK, "internal_dpapi_decrypt",
        r#"internal_dpapi_decrypt("", "")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_chrome_cookies",
        r#"internal_chrome_cookies("/nonexistent_rcm_profile")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_chrome_decrypt_v10",
        r#"internal_chrome_decrypt_v10("b64:AAAA", "b64:AAAA")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_chrome_masterkey_from_local_state",
        r#"internal_chrome_masterkey_from_local_state("{}")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_sqlite_locked_read",
        r#"internal_sqlite_locked_read("/nonexistent_rcm.db")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_login_data_parse",
        r#"internal_login_data_parse("b64:AAAA")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_history_parse",
        r#"internal_history_parse("b64:AAAA")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_bookmarks_parse",
        r#"internal_bookmarks_parse("b64:AAAA")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_firefox_nss_decrypt",
        r#"internal_firefox_nss_decrypt("b64:AAAA", "b64:AAAA", "")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_firefox_logins",
        r#"internal_firefox_logins("/nonexistent_rcm_profile")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_chrome_decrypt_linux",
        r#"internal_chrome_decrypt_linux("aabb")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_ssh_keys",
        r#"internal_ssh_keys("/nonexistent_rcm_dir")"#);
    assert_gate(on, depstub::DEP_CREDPACK, "internal_credential_sweep",
        r#"internal_credential_sweep()"#);
}

#[test]
fn gate_injection_natives() {
    let on = cfg!(feature = "dep-injection");
    // "!!!" is invalid base64: the real impls decode to an empty payload and
    // take the honest "Shellcode is empty" error path - never execute.
    assert_gate(on, depstub::DEP_INJECTIONPACK, "native_inject_self",
        r#"native_inject_self("!!!")"#);
    assert_gate(on, depstub::DEP_INJECTIONPACK, "native_inject_remote_hijack",
        r#"native_inject_remote_hijack("0", "!!!")"#);
    assert_gate(on, depstub::DEP_INJECTIONPACK, "native_inject_spawn_advanced",
        r#"native_inject_spawn_advanced("x", "0", "!!!")"#);
}

#[test]
fn gate_media_natives() {
    let on = cfg!(feature = "dep-media");
    assert_gate(on, depstub::DEP_MEDIAPACK, "internal_screenshot", r#"internal_screenshot()"#);
    assert_gate(on, depstub::DEP_MEDIAPACK, "internal_clipboard_get", r#"internal_clipboard_get()"#);
    assert_gate(on, depstub::DEP_MEDIAPACK, "internal_clipboard_set", r#"internal_clipboard_set("x")"#);
    assert_gate(on, depstub::DEP_MEDIAPACK, "internal_clipboard_clear", r#"internal_clipboard_clear()"#);
    assert_gate(on, depstub::DEP_MEDIAPACK, "internal_mic_record", r#"internal_mic_record(1)"#);
}

#[test]
fn core_natives_are_never_gated() {
    // The skeleton keeps the bare-minimum surface fully functional.
    assert_eq!(run(r#"internal_exec_script("(6 * 7).to_string()")"#).trim(), "42");
    assert!(!run(r#"internal_env("PATH")"#).is_empty());
}

#[test]
fn dep_missing_error_string_contract() {
    // Exact contract the dep auto-fetch layer (S2) hooks on.
    let e = depstub::dep_missing_error(depstub::DEP_PSRUNNER, "exec_os");
    assert!(e.starts_with("DEP_MISSING:psrunner"));
    assert!(e.contains(
        "capability ps unavailable in skeleton build; fetch dep psrunner or rebuild with --deps ps"
    ));
}
