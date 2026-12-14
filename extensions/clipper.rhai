// clipper.rhai - regex clipboard clipper (live pattern -> replacement rewrite).
//
// BLUF: watches the clipboard on an interval; when the content matches an
// operator-supplied regex the clipboard is rewritten to the paired
// replacement. The classic use is swapping copied crypto addresses; the
// rule engine is generic (URLs, account numbers, invite codes).
//
// Usage:
// clipper <duration_secs> <interval_ms> <pattern1> <replacement1> [...]
// clipper 60 500 "^0x[a-fA-F0-9]{40}$" "0xOPERATOR_ADDRESS"
//
// - duration_secs: total watch time, 0 = single pass (max 240; the
// script execution budget is 300 s)
// - interval_ms: poll interval (min 100)
// - pattern/replacement pairs: first matching rule wins per poll; a
// clipboard that already holds the replacement is left alone
//
// Matches are logged with the original content (capped at 200 chars) and
// the replacement. Output is one JSON document on stdout. Builds without
// a clipboard backend report "unavailable" and exit after one probe.

let max_log = 256;               // recorded matches
let max_orig = 200;              // original-content chars per match

fn esc(s) {
    // String.replace mutates in place and returns () in this rhai build.
    s.replace("\\", "\\\\");
    s.replace("\"", "\\\"");
    s.replace("\n", "\\n");
    s.replace("\r", "\\r");
    s.replace("\t", "\\t");
    return s;
}

if args.len() < 4 || (args.len() - 2) % 2 != 0 {
    return "Usage: clipper <duration_secs> <interval_ms> <pattern> <replacement> [pattern replacement ...]";
}

let duration = parse_int(args[0]);
if duration < 0 { duration = 0; }
if duration > 240 { duration = 240; }
let interval = parse_int(args[1]);
if interval < 100 { interval = 100; }

let rules = [];
let i = 2;
while i + 1 < args.len() {
    rules.push([args[i], args[i + 1]]);
    i += 2;
}

print_log("clipper: " + rules.len() + " rule(s), " + duration + " s at " + interval + " ms");

// Validate the patterns before entering the watch loop.
for r in rules {
    let probe = internal_regex_findall(r[0], "");
    if probe.starts_with("Error") {
        return "clipper: invalid regex: " + r[0];
    }
}

let matches = "[";
let swaps = 0;
let iterations = 0;
let status = "ok";
let total_iters = if duration == 0 { 1 } else { (duration * 1000) / interval };

let it = 0;
while it < total_iters {
    it += 1;
    iterations += 1;
    let content = internal_clipboard_get();
    if content.contains("unavailable on this build") || content.contains("Clipboard Init Error") {
        status = "clipboard_unavailable";
        break;
    }
    if content.starts_with("[Empty/Image]") || content == "" {
        if it < total_iters { internal_sleep(interval); }
        continue;
    }
    for r in rules {
        let pattern = r[0];
        let replacement = r[1];
        if content == replacement { break; }
        if internal_regex_match(pattern, content) != "true" { continue; }
        let res = internal_clipboard_set(replacement);
        if res == "Success" {
            swaps += 1;
            if swaps <= max_log {
                let orig = content;
                if orig.len() > max_orig { orig = orig.sub_string(0, max_orig) + "..."; }
                if matches != "[" { matches += ","; }
                matches += "{\"iteration\":" + it + ",\"pattern\":\"" + esc(pattern) +
                           "\",\"original\":\"" + esc(orig) +
                           "\",\"replacement\":\"" + esc(replacement) + "\"}";
            }
        }
        break;
    }
    if it < total_iters { internal_sleep(interval); }
}

print_log("clipper: done, " + swaps + " swap(s) in " + iterations + " iteration(s)");
matches += "]";

let rules_json = "[";
for r in rules {
    if rules_json != "[" { rules_json += ","; }
    rules_json += "{\"pattern\":\"" + esc(r[0]) + "\",\"replacement\":\"" + esc(r[1]) + "\"}";
}
rules_json += "]";

return "{\"source\":\"clipper\",\"status\":\"" + status +
       "\",\"rules\":" + rules_json +
       ",\"duration_secs\":" + duration + ",\"interval_ms\":" + interval +
       ",\"iterations\":" + iterations + ",\"swaps\":" + swaps +
       ",\"matches\":" + matches + "}";
