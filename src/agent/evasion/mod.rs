// src/agent/evasion/mod.rs
//
// Evasion module - split from the original monolithic evasion.rs.
//
// Submodule layout:
// detection - VM/sandbox checks, decoy exit, parent-process validation
// patching - AMSI/ETW patching, ntdll .text unhooking
// sleep - fiber stack spoof, PE self-location, Ekko sleep mask
//
// All public symbols are re-exported here so every existing call-site of
// the form `crate::agent::evasion::foo()` continues to compile unchanged.

pub mod detection;
pub mod patching;
pub mod sleep;

// ── detection ─────────────────────────────────────────────────────────
pub use detection::{
    bad_parent_violation, guardrail_violation, hour_in_window, is_bad_parent,
    is_root_or_system, is_virtualized, remove_own_image, resolve_sandbox_decision,
    run_decoy, sandbox_breadcrumb, virtualization_reason,
    wildcard_match, SandboxDecision, SandboxPolicy,
    // anti-debug battery + opt-in self-delete
    anti_debug_battery, debugger_attach_check, rdtsc_timing_check,
    sandbox_artifact_scan, self_delete, should_self_delete, AntiDebugReport,
};

// ── patching ──────────────────────────────────────────────────────────
pub use patching::{patch_amsi, patch_etw, unhook_ntdll,
    // full byte-level restore of patched functions
    restore_amsi, restore_etw, restore_patches};

// ── heap ──────────────────────────────────────────────────────────────
// ── sleep ─────────────────────────────────────────────────────────────
pub use sleep::{agent_text_section, ekko_sleep, sleep_with_spoofed_stack};