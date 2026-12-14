// tests/extension_recon.rs
//
// Mock-harness tests for the A5 grabber/recon extensions
// (extensions/hunter.rhai + recon_*.rhai, feat/a5-grabber-recon).
//
// Each script is evaluated in a bare rhai engine whose internal_* natives
// are stubs backed by an in-memory fake host (filesystem / registry /
// command table). Tests are hermetic: no real disk, registry, or netsh.

use rhai::{Engine, Scope};
use std::collections::HashMap;
use std::sync::Arc;

// ── Fake host ────────────────────────────────────────────────────────────────

#[derive(Default, Clone)]
struct FakeHost {
    env:      HashMap<String, String>,
    // dir path -> [(name, is_dir, size)]
    dirs:     HashMap<String, Vec<(String, bool, u64)>>,
    files:    HashMap<String, Vec<u8>>,
    // (hive\key) -> subkey names
    reg_keys: HashMap<String, Vec<String>>,
    // (hive\key, value) -> data
    reg_vals: HashMap<(String, String), String>,
    // (substring of cmd) -> stdout
    exec:     Vec<(String, String)>,
}

impl FakeHost {
    fn windows() -> Self {
        let mut h = FakeHost::default();
        h.env.insert("OS".into(), "Windows_NT".into());
        h.env.insert("USERPROFILE".into(), "C:\\Users\\bob".into());
        h.env.insert("APPDATA".into(), "C:\\Users\\bob\\AppData\\Roaming".into());
        h.env.insert("LOCALAPPDATA".into(), "C:\\Users\\bob\\AppData\\Local".into());
        h.env.insert("TEMP".into(), "C:\\Windows\\Temp".into());
        h.env.insert("ProgramFiles".into(), "C:\\Program Files".into());
        h.env.insert("ProgramData".into(), "C:\\ProgramData".into());
        h
    }
    fn linux() -> Self {
        let mut h = FakeHost::default();
        h.env.insert("HOME".into(), "/home/bob".into());
        h.env.insert("USER".into(), "bob".into());
        h
    }
    fn add_file(&mut self, path: &str, content: &str) {
        self.files.insert(path.to_string(), content.as_bytes().to_vec());
        if let Some((dir, name)) = path.rsplit_once(|c| c == '/' || c == '\\') {
            self.dirs.entry(dir.to_string()).or_default()
                .push((name.to_string(), false, content.len() as u64));
        }
    }
    fn add_dir(&mut self, path: &str) {
        self.dirs.entry(path.to_string()).or_default();
        // Register the dir in its parent listing too, or directory-walking
        // scripts (hunter) can never descend into it.
        if let Some((parent, name)) = path.rsplit_once(|c| c == '/' || c == '\\') {
            let e = self.dirs.entry(parent.to_string()).or_default();
            if !e.iter().any(|(n, _, _)| n == name) {
                e.push((name.to_string(), true, 0));
            }
        }
    }
}

/// Mirror of scripting/helpers.rs json_get_path (dotted path, numeric index).
fn json_get(json_str: &str, path: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return "Error: invalid JSON".into();
    };
    for part in path.split('.') {
        val = if let Ok(i) = part.parse::<usize>() {
            match val.get(i) { Some(v) => v.clone(), None => return "null".into() }
        } else {
            match val.get(part) { Some(v) => v.clone(), None => return "null".into() }
        };
    }
    match val {
        serde_json::Value::String(s) => s,
        serde_json::Value::Null      => "null".into(),
        other                        => other.to_string(),
    }
}

/// Build a bare engine with all natives the A5 scripts touch, stubbed
/// against the fake host.
fn mock_engine(host: FakeHost) -> Engine {
    let host = Arc::new(host);
    let mut e = Engine::new();
    // Mirror production release parser limits (debug defaults are shallower).
    e.set_max_expr_depths(64, 32);

    let h = host.clone();
    e.register_fn("internal_env", move |k: &str| -> String {
        h.env.get(k).cloned().unwrap_or_else(|| "Not Found".into())
    });

    let h = host.clone();
    e.register_fn("internal_ls", move |path: &str| -> String {
        match h.dirs.get(path) {
            Some(entries) => {
                let arr: Vec<serde_json::Value> = entries.iter().map(|(n, d, s)| {
                    serde_json::json!({"name": n, "is_dir": d, "size": s,
                                       "perms": "rw", "mod_time": 1700000000u64})
                }).collect();
                serde_json::to_string(&arr).unwrap()
            }
            None => serde_json::json!({"error": format!("Failed to read path: {}", path)}).to_string(),
        }
    });

    let h = host.clone();
    e.register_fn("internal_read", move |path: &str| -> String {
        match h.files.get(path) {
            Some(bytes) => String::from_utf8_lossy(bytes).to_string(),
            None => format!("Error: no such file {}", path),
        }
    });

    let h = host.clone();
    e.register_fn("internal_read_bytes", move |path: &str| -> String {
        match h.files.get(path) {
            Some(bytes) => hex::encode(bytes),
            None => format!("Error: no such file {}", path),
        }
    });

    let h = host.clone();
    e.register_fn("internal_file_size", move |path: &str| -> String {
        h.files.get(path).map(|b| b.len() as i64).unwrap_or(-1).to_string()
    });

    let h = host.clone();
    e.register_fn("internal_exists", move |path: &str| -> String {
        if h.files.contains_key(path) || h.dirs.contains_key(path) { "true".into() } else { "false".into() }
    });

    e.register_fn("internal_json_get", |j: &str, p: &str| -> String { json_get(j, p) });

    let h = host.clone();
    e.register_fn("internal_reg_enum_keys", move |hive: &str, key: &str| -> String {
        let fq = format!("{}\\{}", hive, key);
        match h.reg_keys.get(&fq) {
            Some(subs) => serde_json::to_string(subs).unwrap(),
            None => "Error: key not found".into(),
        }
    });

    let h = host.clone();
    e.register_fn("internal_reg_read", move |hive: &str, key: &str, val: &str| -> String {
        let fq = format!("{}\\{}", hive, key);
        h.reg_vals.get(&(fq, val.to_string())).cloned()
            .unwrap_or_else(|| "Error: value not found".into())
    });

    let h = host.clone();
    e.register_fn("internal_reg_enum_values", move |hive: &str, key: &str| -> String {
        let fq = format!("{}\\{}", hive, key);
        let vals: Vec<serde_json::Value> = h.reg_vals.iter()
            .filter(|((k, _), _)| k == &fq)
            .map(|((_, v), d)| serde_json::json!({"name": v, "type": "REG_SZ", "data": d}))
            .collect();
        if vals.is_empty() { "Error: key not found".into() } else { serde_json::to_string(&vals).unwrap() }
    });

    let h = host.clone();
    e.register_fn("exec_os", move |cmd: &str| -> String {
        for (pat, out) in &h.exec {
            if cmd.contains(pat) { return out.clone(); }
        }
        String::new()
    });

    e.register_fn("internal_sha256_bytes", |hex_in: &str| -> String {
        use sha2::Digest as _;
        let bytes = hex::decode(hex_in).unwrap_or_else(|_| hex_in.as_bytes().to_vec());
        format!("{:x}", sha2::Sha256::digest(&bytes))
    });

    e.register_fn("internal_base64_encode_hex", |hex_in: &str| -> String {
        use base64::Engine as _;
        let bytes = hex::decode(hex_in).unwrap_or_else(|_| hex_in.as_bytes().to_vec());
        base64::engine::general_purpose::STANDARD.encode(&bytes)
    });

    e.register_fn("internal_crc32", |s: &str| -> String {
        crc32fast::hash(s.as_bytes()).to_string()
    });

    e.register_fn("internal_hostname", || -> String { "testhost".into() });
    e.register_fn("internal_mkdir", |_p: &str| -> String { "Created".into() });
    e.register_fn("internal_delete", |_p: &str| -> String { "Deleted".into() });
    e.register_fn("internal_write", |_p: &str, _d: &str| -> String { "Success".into() });
    e.register_fn("print_log", |_m: &str| {});

    e.register_fn("internal_sysinfo_json", || -> String {
        serde_json::json!({"hostname":"testhost","os_type":"Linux"}).to_string()
    });
    e.register_fn("internal_sysinfo_ex", || -> String {
        serde_json::json!({"hostname":"testhost","uptime_secs":42,"av_edr":[],
            "drives":[],"env":{},"domain":"","domain_joined":false}).to_string()
    });
    e.register_fn("internal_ps_ex", || -> String {
        serde_json::json!([{"pid":1,"name":"init"}]).to_string()
    });

    e
}

/// Eval an extension script with args; panics with the rhai error on failure.
fn run_ext(name: &str, host: FakeHost, args: Vec<&str>) -> String {
    let path = format!("{}/extensions/{}", env!("CARGO_MANIFEST_DIR"), name);
    let script = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {}", path, e));
    let mut engine = mock_engine(host);
    let mut scope = Scope::new();
    let dyn_args: Vec<rhai::Dynamic> = args.into_iter().map(|s| s.into()).collect();
    scope.push("args", dyn_args);
    engine.eval_with_scope::<String>(&mut scope, &script)
        .unwrap_or_else(|e| panic!("{} failed to eval: {}", name, e))
}

// ── hunter.rhai: pattern matcher (pure) ─────────────────────────────────────

fn hunter_host() -> FakeHost {
    let mut h = FakeHost::windows();
    h.add_dir("C:\\Users\\bob");
    h.add_dir("C:\\Users\\bob\\Documents");
    h.add_file("C:\\Users\\bob\\Documents\\wallet.dat", "seed-seed-seed");
    h.add_file("C:\\Users\\bob\\Documents\\notes.txt", "nothing secret here");
    h.add_file("C:\\Users\\bob\\Documents\\id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nabc");
    h.add_file("C:\\Users\\bob\\Documents\\photo.jpg", "jpeg-bytes");
    h
}

#[test]
fn hunter_crypto_preset_matches_wallet_only() {
    let out = run_ext("hunter.rhai", hunter_host(),
        vec!["C:\\Users\\bob", "4", "report", "crypto"]);
    assert!(out.contains("wallet.dat"), "wallet.dat should match: {}", out);
    assert!(!out.contains("photo.jpg"), "photo.jpg must not match: {}", out);
    assert!(!out.contains("id_rsa"), "id_rsa is not in the crypto preset: {}", out);
}

#[test]
fn hunter_keys_preset_matches_key_material() {
    let out = run_ext("hunter.rhai", hunter_host(),
        vec!["C:\\Users\\bob", "4", "report", "keys"]);
    assert!(out.contains("id_rsa"), "id_rsa must match keys preset: {}", out);
    assert!(!out.contains("wallet.dat"), "wallet.dat is not a keys hit: {}", out);
}

#[test]
fn hunter_default_mode_is_report_not_exfil() {
    // Backward-compat: no mode arg -> report output, never a dump.
    let out = run_ext("hunter.rhai", hunter_host(), vec!["C:\\Users\\bob", "4"]);
    assert!(out.starts_with("=== HUNTER"), "report header expected: {}", out);
    assert!(!out.starts_with("HUNTER_DUMP:"));
}

#[test]
fn hunter_all_preset_keeps_content_scanning() {
    let mut h = FakeHost::windows();
    h.add_dir("C:\\Users\\bob");
    h.add_file("C:\\Users\\bob\\config.ini", "user=x\npassword=hunter2\n");
    let out = run_ext("hunter.rhai", h, vec!["C:\\Users\\bob", "4", "report", "all"]);
    assert!(out.contains("[cont ]"), "content hit expected: {}", out);
}

#[test]
fn hunter_rejects_unknown_preset() {
    let out = run_ext("hunter.rhai", hunter_host(),
        vec!["C:\\Users\\bob", "4", "report", "bogus"]);
    assert!(out.contains("unknown preset"), "expected preset error: {}", out);
}

// ── hunter.rhai: exfil + caps logic ─────────────────────────────────────────

#[test]
fn hunter_exfil_emits_dump_with_correct_payload() {
    let out = run_ext("hunter.rhai", hunter_host(),
        vec!["C:\\Users\\bob", "4", "exfil", "crypto", "10", "256"]);
    assert!(out.starts_with("HUNTER_DUMP:"), "exfil must emit the dump marker: {}", out);
    let json: serde_json::Value = serde_json::from_str(&out["HUNTER_DUMP:".len()..])
        .expect("dump must be valid JSON");
    assert_eq!(json["collected"].as_u64(), Some(1));
    let files = json["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert!(files[0]["path"].as_str().unwrap().ends_with("wallet.dat"));
    // sha256 must match the file content.
    use sha2::Digest as _;
    let expect = format!("{:x}", sha2::Sha256::digest(b"seed-seed-seed"));
    assert_eq!(files[0]["sha256"].as_str().unwrap(), expect);
    // b64 must round-trip to the file content.
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(files[0]["b64"].as_str().unwrap()).unwrap();
    assert_eq!(raw, b"seed-seed-seed");
}

#[test]
fn hunter_exfil_max_files_cap() {
    let mut h = FakeHost::windows();
    h.add_dir("C:\\Users\\bob");
    for i in 0..3 {
        h.add_file(&format!("C:\\Users\\bob\\id_rsa{}", i), "key-material");
    }
    let out = run_ext("hunter.rhai", h,
        vec!["C:\\Users\\bob", "4", "exfil", "keys", "1", "256"]);
    let json: serde_json::Value = serde_json::from_str(&out["HUNTER_DUMP:".len()..]).unwrap();
    assert_eq!(json["collected"].as_u64(), Some(1), "max_files=1 caps collection");
    assert_eq!(json["skipped_caps"].as_u64(), Some(2), "overflow hits are counted");
    assert_eq!(json["matched"].as_u64(), Some(3), "matching is independent of caps");
}

#[test]
fn hunter_exfil_size_cap_skips_large_files() {
    let mut h = FakeHost::windows();
    h.add_dir("C:\\Users\\bob");
    h.add_file("C:\\Users\\bob\\id_rsa_big", &"k".repeat(600 * 1024));
    let out = run_ext("hunter.rhai", h,
        vec!["C:\\Users\\bob", "4", "exfil", "keys", "25", "256"]);
    let json: serde_json::Value = serde_json::from_str(&out["HUNTER_DUMP:".len()..]).unwrap();
    assert_eq!(json["collected"].as_u64(), Some(0), "600 KiB file exceeds 256 KiB cap");
    assert_eq!(json["skipped_caps"].as_u64(), Some(1));
}

// ── recon_wifi.rhai ─────────────────────────────────────────────────────────

#[test]
fn recon_wifi_linux_networkmanager() {
    let mut h = FakeHost::linux();
    h.add_dir("/etc/NetworkManager/system-connections");
    h.add_file("/etc/NetworkManager/system-connections/home.nmconnection",
        "[connection]\nid=home\n[wifi]\nssid=HomeNet\n[wifi-security]\npsk=s3cret\n");
    let out = run_ext("recon_wifi.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("wifi JSON");
    let profiles = v["wifi"]["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["ssid"], "HomeNet");
    assert_eq!(profiles[0]["key"], "s3cret");
    assert_eq!(profiles[0]["source"], "networkmanager");
}

#[test]
fn recon_wifi_windows_netsh_fallback() {
    let mut h = FakeHost::windows();
    // Export pass: scratch dir does not exist in the fake fs -> error,
    // so the script must fall back to `show profiles` parsing.
    h.exec.push(("show profiles".into(),
        "\n    All User Profile     : CorpWifi\n".into()));
    h.exec.push(("show profile name".into(),
        "Profile CorpWifi\n    Authentication         : WPA2-Personal\n    Key Content            : p@ssw0rd\n".into()));
    let out = run_ext("recon_wifi.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("wifi JSON");
    let profiles = v["wifi"]["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1, "fallback pass should collect one: {}", out);
    assert_eq!(profiles[0]["ssid"], "CorpWifi");
    assert_eq!(profiles[0]["key"], "p@ssw0rd");
    assert_eq!(profiles[0]["source"], "netsh-show");
}

#[test]
fn recon_wifi_windows_export_pass() {
    let mut h = FakeHost::windows();
    // The scratch dir name is TEMP + \wlanx_<crc32("testhost")> - replicate.
    let scratch = format!("C:\\Windows\\Temp\\wlanx_{}", crc32fast::hash(b"testhost"));
    h.add_file(&format!("{}\\Wi-Fi-Net.xml", scratch),
        "<WLANProfile><name>Net</name><MSM><security><authEncryption>\
         <authentication>WPA2PSK</authentication></authEncryption></security></MSM>\
         <keyMaterial>exportkey</keyMaterial></WLANProfile>");
    let out = run_ext("recon_wifi.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("wifi JSON");
    let profiles = v["wifi"]["profiles"].as_array().unwrap();
    assert!(profiles.iter().any(|p| p["ssid"] == "Net" && p["key"] == "exportkey"
        && p["source"] == "netsh-export"), "export pass should win: {}", out);
}

// ── recon_mail.rhai ─────────────────────────────────────────────────────────

#[test]
fn recon_mail_windows_outlook_and_thunderbird() {
    let mut h = FakeHost::windows();
    h.reg_keys.insert(
        "HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows Messaging Subsystem\\Profiles".into(),
        vec!["Outlook".into()]);
    let tb = "C:\\Users\\bob\\AppData\\Roaming\\Thunderbird";
    h.add_file(&format!("{}\\profiles.ini", tb), "[Profile0]\nPath=Profiles\\abc.default\n");
    h.add_file(&format!("{}\\Profiles\\abc.default\\logins.json", tb), "{\"logins\":[]}");
    h.add_file(&format!("{}\\Profiles\\abc.default\\key4.db", tb), "sqlite");
    let out = run_ext("recon_mail.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("mail JSON");
    assert_eq!(v["mail"]["outlook_profile_count"].as_u64(), Some(1));
    assert_eq!(v["mail"]["outlook_profiles"][0]["name"], "Outlook");
    let arts = v["mail"]["artifacts"].as_array().unwrap();
    assert!(arts.iter().any(|a| a["path"].as_str().unwrap().ends_with("logins.json")), "logins.json flagged: {}", out);
    assert!(arts.iter().any(|a| a["path"].as_str().unwrap().ends_with("key4.db")), "key4.db flagged: {}", out);
}

#[test]
fn recon_mail_linux_thunderbird() {
    let mut h = FakeHost::linux();
    let tb = "/home/bob/.thunderbird";
    h.add_file(&format!("{}/profiles.ini", tb), "[Profile0]\nPath=xyz.default-release\n");
    h.add_file(&format!("{}/xyz.default-release/logins.json", tb), "{}");
    let out = run_ext("recon_mail.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("mail JSON");
    assert_eq!(v["mail"]["outlook_profile_count"].as_u64(), Some(0));
    let arts = v["mail"]["artifacts"].as_array().unwrap();
    assert_eq!(arts.len(), 1);
    assert_eq!(arts[0]["client"], "thunderbird");
}

// ── recon_vpn.rhai ──────────────────────────────────────────────────────────

#[test]
fn recon_vpn_linux_openvpn_inline() {
    let mut h = FakeHost::linux();
    h.add_dir("/etc/openvpn");
    h.add_file("/etc/openvpn/client.ovpn", "client\nremote vpn.example.com 1194\n");
    h.add_file("/etc/openvpn/daemon.log", "not a config");
    let out = run_ext("recon_vpn.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("vpn JSON");
    let arts = v["vpn"]["artifacts"].as_array().unwrap();
    assert_eq!(arts.len(), 1, "only the .ovpn is collected: {}", out);
    assert!(arts[0]["content"].as_str().unwrap().contains("vpn.example.com"));
    assert_eq!(arts[0]["inlined"].as_bool(), Some(true));
}

#[test]
fn recon_vpn_windows_userprofile_config() {
    let mut h = FakeHost::windows();
    h.add_dir("C:\\Users\\bob\\OpenVPN\\config");
    h.add_file("C:\\Users\\bob\\OpenVPN\\config\\corp.ovpn", "client\n");
    let out = run_ext("recon_vpn.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("vpn JSON");
    assert_eq!(v["vpn"]["count"].as_u64(), Some(1));
    assert_eq!(v["vpn"]["artifacts"][0]["client"], "openvpn");
}

// ── recon_remoteaccess.rhai ─────────────────────────────────────────────────

#[test]
fn recon_remoteaccess_windows_winscp_filezilla_teamviewer() {
    let mut h = FakeHost::windows();
    let ws = "HKCU\\Software\\Martin Prikryl\\WinSCP 2\\Sessions";
    h.reg_keys.insert(ws.into(), vec!["prod-sftp".into()]);
    h.reg_vals.insert((format!("{}\\prod-sftp", ws), "HostName".into()), "10.0.0.9".into());
    h.reg_vals.insert((format!("{}\\prod-sftp", ws), "UserName".into()), "deploy".into());
    h.add_file("C:\\Users\\bob\\AppData\\Roaming\\FileZilla\\sitemanager.xml",
        "<FileZilla3><Servers><Server><Host>ftp.example.com</Host></Server></Servers></FileZilla3>");
    h.reg_vals.insert(("HKLM\\SOFTWARE\\TeamViewer".into(), "ClientID".into()), "123456789".into());
    let out = run_ext("recon_remoteaccess.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("remote_access JSON");
    let entries = v["remote_access"]["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["tool"] == "winscp"
        && e["detail"].as_str().unwrap().contains("10.0.0.9")), "winscp session: {}", out);
    assert!(entries.iter().any(|e| e["tool"] == "filezilla"
        && e["detail"].as_str().unwrap().contains("ftp.example.com")), "filezilla xml: {}", out);
    assert!(entries.iter().any(|e| e["tool"] == "teamviewer"
        && e["detail"] == "123456789"), "teamviewer id: {}", out);
}

#[test]
fn recon_remoteaccess_linux_ssh_config() {
    let mut h = FakeHost::linux();
    h.add_file("/home/bob/.ssh/config", "Host prod\n  HostName 10.1.1.1\n");
    let out = run_ext("recon_remoteaccess.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("remote_access JSON");
    let entries = v["remote_access"]["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["tool"] == "ssh"), "ssh config entry: {}", out);
}

// ── recon_software.rhai ─────────────────────────────────────────────────────

#[test]
fn recon_software_windows_uninstall_hives_deduped() {
    let mut h = FakeHost::windows();
    let k64 = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    let k32 = "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    h.reg_keys.insert(k64.into(), vec!["AppA".into()]);
    h.reg_keys.insert(k32.into(), vec!["AppB".into()]);
    h.reg_vals.insert((format!("{}\\AppA", k64), "DisplayName".into()), "App A".into());
    h.reg_vals.insert((format!("{}\\AppA", k64), "DisplayVersion".into()), "1.2".into());
    h.reg_vals.insert((format!("{}\\AppB", k32), "DisplayName".into()), "App A".into()); // dup name
    let out = run_ext("recon_software.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("software JSON");
    assert_eq!(v["software"]["count"].as_u64(), Some(1), "cross-hive dup removed: {}", out);
    assert_eq!(v["software"]["apps"][0]["name"], "App A");
    assert_eq!(v["software"]["apps"][0]["version"], "1.2");
}

#[test]
fn recon_software_linux_desktop_files() {
    let mut h = FakeHost::linux();
    h.add_dir("/usr/share/applications");
    h.add_dir("/usr/local/share/applications");
    h.add_file("/usr/share/applications/firefox.desktop", "[Desktop Entry]");
    h.add_file("/usr/share/applications/README", "text");
    let out = run_ext("recon_software.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("software JSON");
    let apps = v["software"]["apps"].as_array().unwrap();
    assert_eq!(apps.len(), 1, "only .desktop files: {}", out);
    assert_eq!(apps[0]["name"], "firefox");
}

// ── recon_recentfiles.rhai ──────────────────────────────────────────────────

#[test]
fn recon_recentfiles_windows_recent_folder() {
    let mut h = FakeHost::windows();
    let recent = "C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Recent";
    h.add_file(&format!("{}\\report.docx.lnk", recent), "lnk-bytes");
    h.add_file(&format!("{}\\plan.xlsx.lnk", recent), "lnk-bytes");
    let out = run_ext("recon_recentfiles.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("recent_files JSON");
    let items = v["recent_files"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "both shortcuts listed: {}", out);
    assert!(items.iter().all(|i| i["source"] == "recent"));
}

#[test]
fn recon_recentfiles_linux_xbel() {
    let mut h = FakeHost::linux();
    h.add_file("/home/bob/.local/share/recently-used.xbel",
        "<xbel><bookmark href=\"file:///home/bob/docs/secret.pdf\"/><bookmark href=\"file:///home/bob/todo.txt\"/></xbel>");
    let out = run_ext("recon_recentfiles.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("recent_files JSON");
    let items = v["recent_files"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "xbel hrefs parsed: {}", out);
    assert!(items.iter().any(|i| i["path"] == "/home/bob/docs/secret.pdf"), "file:// stripped: {}", out);
}

// ── recon_full.rhai ─────────────────────────────────────────────────────────

#[test]
fn recon_full_merges_all_sections() {
    let mut h = FakeHost::linux();
    h.add_dir("/etc/NetworkManager/system-connections");
    h.add_file("/etc/NetworkManager/system-connections/home.nmconnection",
        "[wifi]\nssid=HomeNet\n[wifi-security]\npsk=s3cret\n");
    h.add_dir("/etc/openvpn");
    h.add_file("/home/bob/.ssh/config", "Host x\n");
    h.add_dir("/usr/share/applications");
    h.add_file("/usr/share/applications/htop.desktop", "[Desktop Entry]");
    let out = run_ext("recon_full.rhai", h, vec![]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("recon_full JSON");
    assert_eq!(v["schema"], "rcm.recon_full.v1");
    for key in ["sysinfo", "sysinfo_ex", "processes", "wifi", "mail", "vpn",
                "remote_access", "software", "recent_files"] {
        assert!(v.get(key).is_some(), "missing section {}", key);
    }
    // Native sections embedded verbatim.
    assert_eq!(v["sysinfo"]["hostname"], "testhost");
    assert_eq!(v["sysinfo_ex"]["uptime_secs"], 42);
    assert_eq!(v["processes"][0]["name"], "init");
    // Inline collectors ran.
    assert_eq!(v["wifi"]["profiles"][0]["ssid"], "HomeNet");
    assert_eq!(v["software"]["apps"][0]["name"], "htop");
    assert_eq!(v["remote_access"]["entries"][0]["tool"], "ssh");
}
