// clipper_audit.rhai - clipboard-clipper detection aid (defensive).
//
// BLUF: reports indicators that a clipboard clipper may be active on this
// host. It is a detection aid, not a verdict - every finding carries its
// evidence and a note, and legitimate software can match the same
// patterns.
//
// Checks:
// - running processes whose name contains a clipper-related keyword
// (clipper, clipbanker, swapper, ...) - flagged "review"
// - Windows Run/RunOnce autorun entries whose target lives in a temp
// or roaming-data directory or matches a clipper keyword
// - current clipboard content against common crypto-address formats;
// a formatted address is normal on its own, but if it differs from
// what the user just copied a clipper may have rewritten it
//
// No state is changed: this script only reads. Output is one JSON
// document on stdout (Jobs panel / history).

fn esc(s) {
    // String.replace mutates in place and returns () in this rhai build.
    s.replace("\\", "\\\\");
    s.replace("\"", "\\\"");
    s.replace("\n", "\\n");
    s.replace("\r", "\\r");
    s.replace("\t", "\\t");
    return s;
}

let findings = "[";
let nfind = 0;

fn add_finding(kind, detail, evidence) {
    return "{\"kind\":\"" + kind + "\",\"detail\":\"" + esc(detail) +
           "\",\"evidence\":\"" + esc(evidence) + "\"}";
}

// ── 1. Process names ───────────────────────────────────────────────────
// Known clipper family names and generic keywords. "review" severity:
// a keyword in a process name is suspicious, not proof.
let proc_keywords = ["clipper", "clipbanker", "swapper", "clipsvchost",
                     "clipboard_steal", "cryptoswap", "addressswap"];
let procs = internal_procs();
let scanned = 0;
for line in procs.split("\n") {
    if line.len() < 3 { continue; }
    scanned += 1;
    let parts = line.split("|");
    if parts.len() < 2 { continue; }
    let pname = parts[1].to_lower();
    for kw in proc_keywords {
        if pname.contains(kw) {
            nfind += 1;
            if findings != "[" { findings += ","; }
            findings += add_finding("process", "process name matches clipper keyword '" + kw + "' (review manually)", line);
            break;
        }
    }
}

// ── 2. Autorun entries (Windows) ───────────────────────────────────────
// Clippers persist through Run keys; temp/roaming targets with random
// names are the common shape.
let is_windows = internal_env("OS") == "Windows_NT";
let autoruns_checked = 0;
if is_windows {
    let run_keys = [
        ["HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
        ["HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"],
        ["HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
        ["HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"],
    ];
    let sus_keywords = ["clipper", "swap", "\\temp\\", "\\tmp\\", "appdata\\roaming\\"];
    for rk in run_keys {
        let vals = internal_reg_enum_values(rk[0], rk[1]);
        if vals.starts_with("Error") { continue; }
        autoruns_checked += 1;
        let i = 0;
        loop {
            let name = internal_json_get(vals, i + ".name");
            if name == "null" { break; }
            let data = internal_json_get(vals, i + ".data").to_lower();
            for kw in sus_keywords {
                if data.contains(kw) {
                    nfind += 1;
                    if findings != "[" { findings += ","; }
                    findings += add_finding("autorun", "Run-key entry points at a suspicious location or matches '" + kw + "' (review manually)",
                                            rk[0] + "\\" + rk[1] + " :: " + name);
                    break;
                }
            }
            i += 1;
        }
    }
}

// ── 3. Clipboard content shape ─────────────────────────────────────────
// A clipboard holding a crypto address is normal; the value of this check
// is that the operator can compare it against what the user copied.
let addr_patterns = [
    ["btc_legacy", "^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$"],
    ["btc_bech32", "^bc1[a-z0-9]{39,59}$"],
    ["ethereum",   "^0x[a-fA-F0-9]{40}$"],
    ["litecoin",   "^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$"],
    ["dogecoin",   "^D[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}$"],
    ["tron",       "^T[a-zA-Z0-9]{33}$"],
    ["monero",     "^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}$"],
];
let clip_json = "{\"available\":false}";
let content = internal_clipboard_get();
if !content.contains("unavailable on this build") && !content.contains("Clipboard Init Error")
   && !content.starts_with("[Empty/Image]") && content != "" {
    let trimmed = content;
    let hits = "[";
    let nhits = 0;
    for ap in addr_patterns {
        if internal_regex_match(ap[1], trimmed) == "true" {
            nhits += 1;
            if hits != "[" { hits += ","; }
            hits += "\"" + ap[0] + "\"";
        }
    }
    let preview = trimmed;
    if preview.len() > 120 { preview = preview.sub_string(0, 120) + "..."; }
    clip_json = "{\"available\":true,\"length\":" + trimmed.len() +
                ",\"address_patterns\":" + hits +
                ",\"preview\":\"" + esc(preview) + "\"}";
    if nhits > 0 {
        nfind += 1;
        if findings != "[" { findings += ","; }
        findings += add_finding("clipboard", "clipboard holds a crypto-address-shaped string; compare against what the user intended to copy", preview);
    }
}

print_log("clipper_audit: " + scanned + " process(es), " + autoruns_checked +
          " autorun key(s), " + nfind + " finding(s)");
findings += "]";
return "{\"source\":\"clipper_audit\",\"processes_scanned\":" + scanned +
       ",\"autorun_keys_checked\":" + autoruns_checked +
       ",\"findings_count\":" + nfind +
       ",\"clipboard\":" + clip_json +
       ",\"findings\":" + findings +
       ",\"note\":\"detection aid only; keyword and pattern matches require manual review\"}";
