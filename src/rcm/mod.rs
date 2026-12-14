// ./src/rcm/mod.rs
// RCM-SPEC-001 v2.1 "RCM Data Collection and Packaging" - server-side module.
//
// Conformance claim: RCM Level 2 (Collector) + Screenshot (Sec 11) +
// Keylogger (Sec 12). Dirwalk (Sec 9), processlist (Sec 10), email (Sec 14)
// and netstat (Sec 15) are intentionally not implemented (a-la-carte per
// ).

pub mod xml;
pub mod paths;
pub mod counters;
pub mod sidecar;
pub mod fingerprint;
pub mod manifest;
pub mod custody;
pub mod logs;
pub mod package;
pub mod registry;

pub use fingerprint::UpsertOutcome;
pub use package::{
    PackageManager, CollectedMeta, ScreenshotMeta, KeyCapture, KeyEvent, RcmError,
    StealerEntry,
};

// Re-export the global registry accessor so callers can write `rcm::registry()`
// (value namespace) alongside the `rcm::registry` module (type namespace).
pub use registry::registry;

/// Tool identity stamped into custody actors and the Section-13
/// logs/<tool>/ folder: the configured rcm.tool_name plus the "-server"
/// suffix (the server is the stamping component). An empty or
/// fully-sanitized configured name falls back to "RCM" so artifacts never
/// land in a degenerate folder. The default config ("rcm") yields the
/// historical "rcm-server" stamp. The XML envelope root is NOT affected -
/// it is the spec-fixed "RCM" .
pub fn tool_stamp() -> String {
    let configured = crate::config::config().rcm.tool_name.trim().to_string();
    let base = paths::sanitize_component(&configured);
    let base = if base.is_empty() { "RCM".to_string() } else { base };
    format!("{}-server", base)
}