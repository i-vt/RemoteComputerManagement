// recon_software.rhai - installed-software inventory (aokigahara
// CollectSystemInfo Uninstall-walk / vectra ModInstalledApp equivalent).
//
// Windows: enumerates the Uninstall hives (64-bit, WOW6432Node, per-user)
// via the registry natives - no reg.exe spawn (Sysmon-safe).
// Linux: /usr/share/applications/*.desktop plus /var/lib/dpkg/status
// package names when readable.
//
// Output: {"software": {"apps": [...], "count": n, "errors": [...]}}.

fn json_escape(s) {
    let out = "";
    for c in s {
        if c == '\\' { out += "\\\\"; }
        else if c == '"' { out += "\\\""; }
        else if c == '\n' { out += "\\n"; }
        else if c == '\r' { out += "\\r"; }
        else if c == '\t' { out += "\\t"; }
        else { out += c; }
    }
    out
}

fn app_json(name, version, publisher, source) {
    "{\"name\":\"" + json_escape(name) + "\""
        + ",\"version\":\"" + json_escape(version) + "\""
        + ",\"publisher\":\"" + json_escape(publisher) + "\""
        + ",\"source\":\"" + json_escape(source) + "\"}"
}

fn reg_str(hive, key, value) {
    let v = internal_reg_read(hive, key, value);
    if v.starts_with("Error") { return ""; }
    v
}

let is_win = internal_env("OS") == "Windows_NT";
let apps = "";
let count = 0;
let errors = "";
let seen = "\n";   // newline-joined lowercase names for dedup across hives

if is_win {
    let hives = [
        ["HKLM", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "hklm-64"],
        ["HKLM", "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "hklm-32"],
        ["HKCU", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "hkcu"]
    ];
    for h in hives {
        let subs = internal_reg_enum_keys(h[0], h[1]);
        if subs.starts_with("Error") { continue; }
        let i = 0;
        loop {
            let sub = internal_json_get(subs, i.to_string());
            if sub == "null" { break; }
            i += 1;
            let key = h[1] + "\\" + sub;
            let name = reg_str(h[0], key, "DisplayName");
            if name.len() == 0 { continue; }
            let lname = name.to_lower();
            if seen.contains("\n" + lname + "\n") { continue; }
            seen += lname + "\n";
            let version = reg_str(h[0], key, "DisplayVersion");
            let publisher = reg_str(h[0], key, "Publisher");
            if apps.len() > 0 { apps += ","; }
            apps += app_json(name, version, publisher, h[2]);
            count += 1;
        }
    }
} else {
    // ── .desktop inventory ──────────────────────────────────────────────
    let app_dirs = ["/usr/share/applications", "/usr/local/share/applications"];
    for d in app_dirs {
        let listing = internal_ls(d);
        if internal_json_get(listing, "error") != "null" { continue; }
        let i = 0;
        loop {
            let name = internal_json_get(listing, i.to_string() + ".name");
            if name == "null" { break; }
            let is_dir = internal_json_get(listing, i.to_string() + ".is_dir") == "true";
            i += 1;
            if is_dir || !name.ends_with(".desktop") { continue; }
            let app = name.sub_string(0, name.len() - 8);
            let lname = app.to_lower();
            if seen.contains("\n" + lname + "\n") { continue; }
            seen += lname + "\n";
            if apps.len() > 0 { apps += ","; }
            apps += app_json(app, "", "", "desktop");
            count += 1;
        }
    }

    // ── dpkg package list (Package: lines) ──────────────────────────────
    let dpkg = internal_read("/var/lib/dpkg/status");
    if !dpkg.starts_with("Error") && dpkg.len() > 0 {
        let dpkgs = 0;
        for line in dpkg.split("\n") {
            if line.starts_with("Package: ") {
                let name = line.sub_string(9, line.len() - 9);
                name.trim();
                let lname = name.to_lower();
                if seen.contains("\n" + lname + "\n") { continue; }
                seen += lname + "\n";
                if apps.len() > 0 { apps += ","; }
                apps += app_json(name, "", "", "dpkg");
                count += 1;
                dpkgs += 1;
                if dpkgs > 2000 { break; }   // sanity cap
            }
        }
    }
}

if count == 0 {
    errors = "\"no installed software enumerated\"";
}

return "{\"software\":{\"count\":" + count
    + ",\"apps\":[" + apps + "]"
    + ",\"errors\":[" + errors + "]}}";
