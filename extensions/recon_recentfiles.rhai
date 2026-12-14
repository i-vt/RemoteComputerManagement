// recon_recentfiles.rhai - recent-documents collector (vectra ModRecentFile).
//
// Windows: %APPDATA%\Microsoft\Windows\Recent (shell shortcuts, newest first)
// plus the jump-list folders (AutomaticDestinations) listed by name.
// Linux: ~/.local/share/recently-used.xbel (GTK) parsed for hrefs and
// ~/.local/share/RecentDocuments when present.
//
// Output: {"recent_files": {"items": [...], "count": n, "errors": [...]}}.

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

fn item_json(name, path, modified, source) {
    "{\"name\":\"" + json_escape(name) + "\""
        + ",\"path\":\"" + json_escape(path) + "\""
        + ",\"modified\":" + modified
        + ",\"source\":\"" + json_escape(source) + "\"}"
}

// Extract href="..." values from an xbel/xml-ish body.
// Returns them appended into the items accumulator by the caller.
fn xml_attr(body, attr) {
    // Returns the first <attr="value"> value; "" when absent.
    let parts = body.split(attr + "=\"");
    if parts.len() < 2 { return ""; }
    let rest = parts[1];
    let endp = rest.split("\"");
    if endp.len() < 1 { return ""; }
    endp[0]
}

let is_win = internal_env("OS") == "Windows_NT";
let sep = if is_win { "\\" } else { "/" };
let items = "";
let count = 0;
let errors = "";
let cap = 200;

if is_win {
    let recent_dir = internal_env("APPDATA") + "\\Microsoft\\Windows\\Recent";
    let dirs = [
        [recent_dir, "recent"],
        [recent_dir + "\\AutomaticDestinations", "jump-list"]
    ];
    for d in dirs {
        let listing = internal_ls(d[0]);
        if internal_json_get(listing, "error") != "null" { continue; }
        let i = 0;
        loop {
            let name = internal_json_get(listing, i.to_string() + ".name");
            if name == "null" { break; }
            let is_dir = internal_json_get(listing, i.to_string() + ".is_dir") == "true";
            let modified = internal_json_get(listing, i.to_string() + ".mod_time");
            i += 1;
            if is_dir { continue; }
            if count >= cap { break; }
            if items.len() > 0 { items += ","; }
            items += item_json(name, d[0] + sep + name,
                (if modified == "null" { "0" } else { modified }), d[1]);
            count += 1;
        }
    }
} else {
    // ── GTK recently-used.xbel ──────────────────────────────────────────
    let xbel = internal_env("HOME") + "/.local/share/recently-used.xbel";
    if internal_exists(xbel) == "true" {
        let body = internal_read(xbel);
        if !body.starts_with("Error") {
            // One <bookmark> per entry; walk href="..." occurrences.
            let rest = body;
            loop {
                let href = xml_attr(rest, "href");
                if href.len() == 0 { break; }
                if count >= cap { break; }
                // strip the file:// scheme for readability
                let path = if href.starts_with("file://") {
                    href.sub_string(7, href.len() - 7)
                } else { href };
                let nm_parts = path.split("/");
                let nm = nm_parts[nm_parts.len() - 1];
                if items.len() > 0 { items += ","; }
                items += item_json(nm, path, "0", "xbel");
                count += 1;
                // advance past this occurrence
                let marker = rest.split("href=\"" + href + "\"");
                if marker.len() < 2 { break; }
                rest = marker[1];
            }
        }
    } else {
        if errors.len() > 0 { errors += ","; }
        errors += "\"no recently-used.xbel\"";
    }
}

if count == 0 && errors.len() == 0 {
    errors = "\"no recent-file artifacts found\"";
}

return "{\"recent_files\":{\"count\":" + count
    + ",\"items\":[" + items + "]"
    + ",\"errors\":[" + errors + "]}}";
