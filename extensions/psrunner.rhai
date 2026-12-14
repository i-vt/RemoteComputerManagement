// extensions/psrunner.rhai
// requires: none - core natives only.
//
// psrunner: hidden PowerShell execution (dep reference implementation,
// kind "rhai", platforms ["windows"]). Shipped as the "psrunner" depot dep;
// the agent reaches it through dep_psrunner_run(...) / internal_dep_call.
//
// Operations (args[0], default "run"; fixed 120 s execution budget):
// run <ps-command> - stage command to a temp .ps1, execute hidden,
// capture output.
// runb64 <base64-utf8-command> - decode, then same as run.
// runfile <local .ps1 path> - copy to a randomized temp file, execute,
// remove the temp copy.
//
// Invocation contract: a RAW process spawn with the exact argv
// powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden
// -ExecutionPolicy Bypass -File <staged>
// wrapped by cmd.exe /c with output redirected to temp files (that is how
// output capture works without a shell feature). The only natives used are
// CORE (no feature gates): internal_spawn_hidden (process.rs), internal_env
// (system.rs), internal_write / internal_read (fs.rs), internal_delete /
// internal_exists (io.rs), internal_sleep (system.rs), internal_uuid and
// internal_base64_decode (crypto.rs). If the native-gating stream moves the
// spawn_shell powershell wrapper (exec_os) behind a dep gate, psrunner is
// unaffected - it never calls exec_os.

// ── helpers ────────────────────────────────────────────────────────────

// JSON-escape a string for embedding in an internal_spawn_hidden argv array.
fn esc_json(s) {
    s.replace("\\", "\\\\");
    s.replace("\"", "\\\"");
    return s;
}

// Best-effort temp directory (Windows contract; falls back to a fixed path).
fn ps_tmp_dir() {
    let d = internal_env("TEMP");
    if d == "Not Found" { d = internal_env("TMP"); }
    if d == "Not Found" { d = "C:\\Windows\\Temp"; }
    return d;
}

// Execute staged PowerShell text hidden; returns captured stdout with an
// exit-code marker, or an "Error: ..." string. Temp files are always
// removed (best effort) before returning.
fn ps_exec_text(text, timeout_secs) {
    let tag = internal_uuid();
    let dir = ps_tmp_dir();
    let script_f = dir + "\\rcmps_" + tag + ".ps1";
    let out_f    = dir + "\\rcmps_" + tag + ".out";
    let code_f   = dir + "\\rcmps_" + tag + ".code";

    let w = internal_write(script_f, text);
    if w != "Success" {
        return "Error: psrunner staging failed: " + w;
    }

    // Raw spawn of the hidden PowerShell argv (see header). cmd.exe /c runs
    // it synchronously, redirects stdout/stderr to out_f, then writes the
    // exit code to code_f - the completion marker this script polls.
    let line = "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden "
             + "-ExecutionPolicy Bypass -File \"" + script_f
             + "\" > \"" + out_f + "\" 2>&1 & echo %errorlevel%> \"" + code_f + "\"";
    let argv = "[\"/c\", \"" + esc_json(line) + "\"]";
    let pid = internal_spawn_hidden("cmd.exe", argv);
    if pid.starts_with("Error") {
        internal_delete(script_f);
        return "Error: psrunner spawn failed: " + pid;
    }

    // Completion wait: poll for the marker file (250 ms cadence) up to the
    // timeout budget.
    let budget = timeout_secs * 1000;
    let waited = 0;
    while internal_exists(code_f) != "true" {
        if waited >= budget { break; }
        internal_sleep(250);
        waited += 250;
    }
    let done = internal_exists(code_f) == "true";

    let out = internal_read(out_f);
    let code = internal_read(code_f);
    internal_delete(script_f);
    internal_delete(out_f);
    internal_delete(code_f);

    if !done {
        return "Error: psrunner timeout after " + timeout_secs.to_string()
             + "s (partial output below)\n" + out;
    }
    if out.starts_with("Error: ") {
        // internal_read itself failed - surface it.
        return "Error: psrunner capture failed: " + out;
    }
    code.trim();
    return out + "\n[psrunner exit=" + code + "]";
}

// ── operation dispatch ─────────────────────────────────────────────────

let op = "run";
if args.len() > 0 { op = args[0]; }

if op == "list" {
    return "psrunner ops: run <ps> | runb64 <b64> | runfile <path>  (120s budget)";
}

let payload = "";
if args.len() > 1 { payload = args[1]; }

if payload.len() == 0 {
    return "Error: psrunner " + op + " needs an argument (try op \"list\")";
}

if op == "run" {
    return ps_exec_text(payload, 120);
}
if op == "runb64" {
    let text = internal_base64_decode(payload);
    if text.starts_with("Error: ") {
        return "Error: psrunner runb64 decode failed: " + text;
    }
    return ps_exec_text(text, 120);
}
if op == "runfile" {
    if internal_exists(payload) != "true" {
        return "Error: psrunner cannot read " + payload + " (not found)";
    }
    let text = internal_read(payload);
    return ps_exec_text(text, 120);
}
return "Error: unknown psrunner op '" + op + "' (try op \"list\")";
