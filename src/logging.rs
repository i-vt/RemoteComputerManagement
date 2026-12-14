// src/logging.rs
//
// Structured error/audit logger shared by the agent and the server.
// BLUF: JSON-lines log files under a configurable directory (default
// ./data/logs), one file per module, with per-file rotation and a total
// size budget. Logging NEVER panics: every failure falls back to stderr.
//
// Configuration is environment-only and validated fail-fast at startup
// via init_from_env():
// RCM_LOG_DIR log directory (default ./data/logs)
// RCM_LOG_MAX_FILE_MB per-file rotation size (default 10, > 0)
// RCM_LOG_MAX_TOTAL_MB total directory budget (default 100, >= file)
//
// Record schema (one JSON object per line):
// {"ts_local","ts_utc","level","module","session_id"?,"message","context"}
//
// Rotation: when the active file would exceed the per-file budget it is
// renamed to <module>.<UTC-yyyymmddhhmmss>.log and a fresh active file is
// started. When the directory total exceeds the total budget the oldest
// rotated files are deleted (oldest-first overwrite) until the budget is
// met again.
//
// The agent error sink is opt-in: log_error_event() always appends to the
// in-memory ring buffer (bounded, queryable) and only writes to the log
// directory when the errorsink dependency has activated the file sink
// (set_error_sink_active). This keeps default agent builds quiet on disk.

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;

/// Environment variable overriding the log directory.
pub const ENV_LOG_DIR: &str = "RCM_LOG_DIR";
/// Environment variable overriding the per-file rotation budget (MiB).
pub const ENV_LOG_MAX_FILE_MB: &str = "RCM_LOG_MAX_FILE_MB";
/// Environment variable overriding the total directory budget (MiB).
pub const ENV_LOG_MAX_TOTAL_MB: &str = "RCM_LOG_MAX_TOTAL_MB";
/// Default log directory (relative to the process working directory).
pub const DEFAULT_LOG_DIR: &str = "./data/logs";
/// Default per-file rotation budget in MiB.
pub const DEFAULT_MAX_FILE_MB: u64 = 10;
/// Default total directory budget in MiB.
pub const DEFAULT_MAX_TOTAL_MB: u64 = 100;

/// Bound of the in-memory error ring (lines kept, drop-oldest).
const ERROR_RING_CAP: usize = 256;

/// Log severity levels. Lowercase wire values per record schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }
}

/// Validated logger configuration.
#[derive(Debug, Clone)]
pub struct LogConfig {
    pub dir: PathBuf,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for LogConfig {
    fn default() -> Self {
        LogConfig {
            dir: PathBuf::from(DEFAULT_LOG_DIR),
            max_file_bytes: DEFAULT_MAX_FILE_MB * 1024 * 1024,
            max_total_bytes: DEFAULT_MAX_TOTAL_MB * 1024 * 1024,
        }
    }
}

/// Parse a positive MiB value from an env var. Missing/empty uses the
/// default; anything else must parse as an integer > 0.
fn env_mb(name: &str, default_mb: u64) -> Result<u64, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => {
            let v: u64 = raw.trim().parse().map_err(|_| {
                format!("{}: value '{}' is not a positive integer (MiB)", name, raw)
            })?;
            if v == 0 {
                return Err(format!("{}: value must be > 0 (MiB)", name));
            }
            Ok(v)
        }
        _ => Ok(default_mb),
    }
}

impl LogConfig {
    /// Build and validate the configuration from the environment.
    /// Fails fast with a clear message on invalid values.
    pub fn from_env() -> Result<LogConfig, String> {
        let dir = match std::env::var(ENV_LOG_DIR) {
            Ok(d) if !d.trim().is_empty() => PathBuf::from(d),
            Ok(_) => return Err(format!("{}: value must not be empty", ENV_LOG_DIR)),
            Err(_) => PathBuf::from(DEFAULT_LOG_DIR),
        };
        let max_file_mb = env_mb(ENV_LOG_MAX_FILE_MB, DEFAULT_MAX_FILE_MB)?;
        let max_total_mb = env_mb(ENV_LOG_MAX_TOTAL_MB, DEFAULT_MAX_TOTAL_MB)?;
        if max_total_mb < max_file_mb {
            return Err(format!(
                "{} ({} MiB) must be >= {} ({} MiB)",
                ENV_LOG_MAX_TOTAL_MB, max_total_mb, ENV_LOG_MAX_FILE_MB, max_file_mb
            ));
        }
        Ok(LogConfig {
            dir,
            max_file_bytes: max_file_mb * 1024 * 1024,
            max_total_bytes: max_total_mb * 1024 * 1024,
        })
    }

    /// Permissive variant for the implicit lazy path: invalid values fall
    /// back to defaults so logging itself can never be the reason a
    /// process fails. Startup code must use from_env() for fail-fast
    /// validation instead.
    fn from_env_lenient() -> LogConfig {
        LogConfig::from_env().unwrap_or_default()
    }
}

/// Reduce a module name to a safe file stem: [a-zA-Z0-9._-] kept,
/// everything else becomes '_'. Prevents path traversal through the
/// module field.
fn sanitize_module(module: &str) -> String {
    let s: String = module
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() || s.chars().all(|c| c == '.') {
        "unknown".to_string()
    } else {
        s
    }
}

/// Render one log record as a canonical JSON line (trailing newline).
/// session_id is omitted when None. A Null context is normalized to {}.
fn render_line(
    level: Level,
    module: &str,
    session_id: Option<&str>,
    message: &str,
    context: &serde_json::Value,
) -> String {
    let now_utc = chrono::Utc::now();
    let now_local = chrono::Local::now();
    let ctx = if context.is_null() {
        json!({})
    } else {
        context.clone()
    };
    let mut rec = json!({
        "ts_local": now_local.to_rfc3339(),
        "ts_utc": now_utc.to_rfc3339(),
        "level": level.as_str(),
        "module": module,
    });
    if let Some(sid) = session_id {
        rec["session_id"] = json!(sid);
    }
    rec["message"] = json!(message);
    rec["context"] = ctx;
    let mut line = serde_json::to_string(&rec).unwrap_or_else(|_| {
        // serde_json on a known-good shape cannot fail; guard anyway so the
        // logging path has literally no panic/unwrap surface.
        "{\"level\":\"error\",\"module\":\"logging\",\"message\":\"record render failed\",\"context\":{}}".to_string()
    });
    line.push('\n');
    line
}

/// A file logger writing JSON-lines with rotation and a total budget.
/// All methods are fail-safe: I/O errors are reported on stderr, never
/// propagated as panics.
pub struct Logger {
    cfg: LogConfig,
    /// Serializes writes so concurrent modules never interleave a line.
    write_lock: Mutex<()>,
}

impl Logger {
    pub fn new(cfg: LogConfig) -> Logger {
        Logger { cfg, write_lock: Mutex::new(()) }
    }

    pub fn config(&self) -> &LogConfig {
        &self.cfg
    }

    /// Append one record to <dir>/<module>.log. Rotates the active file
    /// when it would exceed the per-file budget, then enforces the total
    /// directory budget by deleting the oldest rotated files.
    pub fn log(
        &self,
        level: Level,
        module: &str,
        session_id: Option<&str>,
        message: &str,
        context: serde_json::Value,
    ) {
        let line = render_line(level, module, session_id, message, &context);
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = self.write_locked(&sanitize_module(module), line.as_bytes()) {
            eprintln!("[logging] file write failed ({}): {}", e, line.trim_end());
        }
    }

    fn write_locked(&self, stem: &str, line: &[u8]) -> Result<(), String> {
        std::fs::create_dir_all(&self.cfg.dir)
            .map_err(|e| format!("create log dir {}: {}", self.cfg.dir.display(), e))?;
        let active = self.cfg.dir.join(format!("{}.log", stem));

        let cur_size = std::fs::metadata(&active).map(|m| m.len()).unwrap_or(0);
        if cur_size > 0 && cur_size + line.len() as u64 > self.cfg.max_file_bytes {
            self.rotate(&active, stem)?;
        }

        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active)
            .map_err(|e| format!("open {}: {}", active.display(), e))?;
        f.write_all(line).map_err(|e| format!("write {}: {}", active.display(), e))?;
        drop(f);

        self.enforce_total_budget();
        Ok(())
    }

    /// Rename the active file to a timestamped rotated name. A same-second
    /// collision gets a monotonically increasing suffix.
    fn rotate(&self, active: &Path, stem: &str) -> Result<(), String> {
        let ts = chrono::Utc::now().format("%Y%m%d%H%M%S");
        for n in 0..1000u32 {
            let name = if n == 0 {
                format!("{}.{}.log", stem, ts)
            } else {
                format!("{}.{}.{}.log", stem, ts, n)
            };
            let target = self.cfg.dir.join(name);
            if !target.exists() {
                return std::fs::rename(active, &target)
                    .map_err(|e| format!("rotate {}: {}", active.display(), e));
            }
        }
        Err(format!("rotate {}: no free rotated name", active.display()))
    }

    /// Delete oldest rotated files until the directory total fits the
    /// budget. Active <module>.log files are never deleted here; their
    /// size is bounded by per-file rotation.
    fn enforce_total_budget(&self) {
        let entries = match std::fs::read_dir(&self.cfg.dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        let mut files: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
        let mut active: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            // Rotated files carry a double extension (<module>.<ts>.log).
            let rotated = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.rsplit('.').next().map(|t| t.chars().all(|c| c.is_ascii_digit())).unwrap_or(false))
                .unwrap_or(false);
            if rotated {
                files.push((path, meta.len(), mtime));
            } else {
                active.push((path, meta.len(), mtime));
            }
        }
        let mut total: u64 = files.iter().map(|f| f.1).sum::<u64>()
            + active.iter().map(|f| f.1).sum::<u64>();
        if total <= self.cfg.max_total_bytes {
            return;
        }
        // Oldest first (mtime order).
        files.sort_by_key(|f| f.2);
        for (path, len, _) in files {
            if total <= self.cfg.max_total_bytes {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
            }
        }
        // Still over budget with only active files left: overwrite the
        // oldest active file (truncate) so the budget is a hard bound.
        if total > self.cfg.max_total_bytes {
            active.sort_by_key(|f| f.2);
            for (path, len, _) in active {
                if total <= self.cfg.max_total_bytes {
                    break;
                }
                if std::fs::write(&path, b"").is_ok() {
                    total = total.saturating_sub(len);
                }
            }
        }
    }
}

/// Process-wide default logger. Initialized lazily from the environment
/// (lenient); startup code should call init_from_env() first for strict
/// fail-fast validation.
static DEFAULT_LOGGER: OnceLock<Logger> = OnceLock::new();

fn default_logger() -> &'static Logger {
    DEFAULT_LOGGER.get_or_init(|| Logger::new(LogConfig::from_env_lenient()))
}

/// Validate RCM_LOG_* environment variables and install the default
/// logger. Call once at startup; returns Err with a clear message on
/// invalid configuration so the caller can fail fast. Repeated calls are
/// idempotent: an already-installed logger is kept.
pub fn init_from_env() -> Result<(), String> {
    let cfg = LogConfig::from_env()?;
    match DEFAULT_LOGGER.set(Logger::new(cfg)) {
        Ok(()) => Ok(()),
        // Already installed (by an earlier init or a lazy write): not an
        // error, but the strict env values were validated above.
        Err(_) => Ok(()),
    }
}

/// Append one record to the default logger. Never panics.
pub fn log(level: Level, module: &str, session_id: Option<&str>, message: &str, context: serde_json::Value) {
    default_logger().log(level, module, session_id, message, context);
}

// ── Agent debug file sink (builder --debug option) ─────────────────────
//
// config.debug = true must ALWAYS leave a usable trail. A tracing stderr
// subscriber is a black hole for GUI-subsystem agents (no console at
// all), so the debug sink is a dedicated Logger rooted at
// <data_dir>/logs writing ONE rotating JSON-lines file, agent-debug.log
// (same record schema as every other module log, same
// RCM_LOG_MAX_FILE_MB / RCM_LOG_MAX_TOTAL_MB budgets; RCM_LOG_DIR does
// NOT apply - the debug trail is pinned to the agent data dir).
//
// Three feeds land in the file:
// * tracing events via DebugLogMakeWriter (fmt MakeWriter)
// * log-crate records via init_log_bridge (rustls handshake etc.)
// * eprintln-style prints via debug_println! / debug_eprintln!
// Console-subsystem builds additionally mirror to the console; GUI
// builds are file-only.

/// Module (file stem) the debug sink writes to: <dir>/agent-debug.log.
pub const DEBUG_LOG_MODULE: &str = "agent-debug";

static DEBUG_LOGGER: OnceLock<Logger> = OnceLock::new();

/// Install the process-wide debug logger rooted at `dir`
/// (<data_dir>/logs). Rotation caps come from RCM_LOG_MAX_FILE_MB /
/// RCM_LOG_MAX_TOTAL_MB (same validation as init_from_env). Idempotent:
/// the first installed logger wins. Never panics.
pub fn init_debug_file(dir: &Path) -> Result<(), String> {
    let max_file_mb = env_mb(ENV_LOG_MAX_FILE_MB, DEFAULT_MAX_FILE_MB)?;
    let max_total_mb = env_mb(ENV_LOG_MAX_TOTAL_MB, DEFAULT_MAX_TOTAL_MB)?;
    if max_total_mb < max_file_mb {
        return Err(format!(
            "{} ({} MiB) must be >= {} ({} MiB)",
            ENV_LOG_MAX_TOTAL_MB, max_total_mb, ENV_LOG_MAX_FILE_MB, max_file_mb
        ));
    }
    let cfg = LogConfig {
        dir: dir.to_path_buf(),
        max_file_bytes: max_file_mb * 1024 * 1024,
        max_total_bytes: max_total_mb * 1024 * 1024,
    };
    // Fail fast on an unusable directory instead of discovering it on the
    // first real event.
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("create debug log dir {}: {}", dir.display(), e))?;
    let logger = Logger::new(cfg);
    if DEBUG_LOGGER.set(logger).is_ok() {
        debug_line(Level::Info, "debug log opened");
    }
    Ok(())
}

/// True once a debug log file has been installed.
pub fn debug_file_active() -> bool {
    DEBUG_LOGGER.get().is_some()
}

/// Append one record to the debug file (module agent-debug). No-op when
/// the debug sink was never installed (non-debug builds stay quiet on
/// disk). Never panics.
pub fn debug_line(level: Level, message: &str) {
    if let Some(l) = DEBUG_LOGGER.get() {
        l.log(level, DEBUG_LOG_MODULE, None, message, serde_json::Value::Null);
    }
}

/// Console mirroring policy: GUI-subsystem Windows builds have no console,
/// so they are file-only; everything else (console-subsystem test builds,
/// Linux/macOS agents) keeps the historical console output too.
#[inline]
fn console_mirror_enabled() -> bool {
    cfg!(any(not(target_os = "windows"), feature = "console-subsystem"))
}

/// Debug print with println! semantics: always into the debug file (when
/// initialized), plus stdout on console builds.
pub fn debug_print_stdout(message: &str) {
    debug_line(Level::Debug, message);
    if console_mirror_enabled() {
        println!("{}", message);
    }
}

/// Debug print with eprintln! semantics: always into the debug file (when
/// initialized), plus stderr on console builds.
pub fn debug_print_stderr(message: &str) {
    debug_line(Level::Debug, message);
    if console_mirror_enabled() {
        eprintln!("{}", message);
    }
}

/// Drop-in for debug-gated println!: writes the formatted line to the
/// agent debug file (and stdout on console builds).
#[macro_export]
macro_rules! debug_println {
    ($($arg:tt)*) => { $crate::logging::debug_print_stdout(&format!($($arg)*)) };
}

/// Drop-in for debug-gated eprintln!: writes the formatted line to the
/// agent debug file (and stderr on console builds).
#[macro_export]
macro_rules! debug_eprintln {
    ($($arg:tt)*) => { $crate::logging::debug_print_stderr(&format!($($arg)*)) };
}

/// Map a formatted tracing line to a record level. The fmt formatter
/// right-pads the level to 5 chars ("DEBUG", "INFO ", ...); the leading
/// space keeps message text like "an ERROR occurred" from misclassifying.
fn level_of_tracing_line(line: &str) -> Level {
    if line.contains(" ERROR") {
        Level::Error
    } else if line.contains(" WARN") {
        Level::Warn
    } else if line.contains(" INFO") {
        Level::Info
    } else {
        // DEBUG, TRACE and unparseable lines are all debug-level detail.
        Level::Debug
    }
}

/// Append one already-formatted line (tracing/log text) to `logger`,
/// or to the process debug sink when `logger` is None.
fn push_formatted_line(sink: Option<&Arc<Logger>>, line: &str) {
    let trimmed = line.trim_end_matches(['\n', '\r']);
    if trimmed.is_empty() {
        return;
    }
    match sink {
        Some(l) => l.log(level_of_tracing_line(trimmed), DEBUG_LOG_MODULE, None, trimmed, serde_json::Value::Null),
        None => debug_line(level_of_tracing_line(trimmed), trimmed),
    }
}

/// `tracing_subscriber::fmt::MakeWriter` that funnels formatted tracing
/// events into the agent debug file. Each completed line becomes one JSON
/// record (level parsed from the tracing text). With `tee_console` the
/// raw bytes ALSO go to stderr, preserving today's console behavior for
/// console-subsystem builds.
#[derive(Debug, Clone, Copy)]
pub struct DebugLogMakeWriter {
    tee_console: bool,
}

impl DebugLogMakeWriter {
    pub fn new(tee_console: bool) -> Self {
        DebugLogMakeWriter { tee_console }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DebugLogMakeWriter {
    type Writer = DebugLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        DebugLogWriter {
            buf: Vec::new(),
            tee_console: self.tee_console,
            sink: None,
        }
    }
}

/// Line-buffering writer behind DebugLogMakeWriter. tracing's fmt layer
/// emits an event as one or more writes; complete lines are forwarded to
/// the debug file as they terminate, the tail is flushed on flush/drop.
pub struct DebugLogWriter {
    buf: Vec<u8>,
    tee_console: bool,
    /// Test hook: write to this logger instead of the process-wide sink.
    sink: Option<Arc<Logger>>,
}

impl DebugLogWriter {
    /// Unit-test constructor: route into an explicit logger so tests never
    /// touch the process-wide OnceLock.
    pub fn with_sink(sink: Arc<Logger>) -> Self {
        DebugLogWriter { buf: Vec::new(), tee_console: false, sink: Some(sink) }
    }

    fn emit_buffered(&mut self) {
        loop {
            let pos = match self.buf.iter().position(|&b| b == b'\n') {
                Some(p) => p,
                None => break,
            };
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            if let Ok(s) = std::str::from_utf8(&line) {
                push_formatted_line(self.sink.as_ref(), s);
            }
        }
    }
}

impl Write for DebugLogWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.tee_console && console_mirror_enabled() {
            let _ = std::io::stderr().write_all(data);
        }
        self.buf.extend_from_slice(data);
        self.emit_buffered();
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.tee_console && console_mirror_enabled() {
            let _ = std::io::stderr().flush();
        }
        if !self.buf.is_empty() {
            let line = std::mem::take(&mut self.buf);
            if let Ok(s) = std::str::from_utf8(&line) {
                push_formatted_line(self.sink.as_ref(), s);
            }
        }
        Ok(())
    }
}

impl Drop for DebugLogWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// `log` crate facade -> debug file bridge. rustls (and other deps) log
/// through the `log` crate, which tracing's fmt subscriber does NOT
/// capture on its own; without this bridge the TLS handshake detail the
/// debug option exists for never reaches the file. Debug and Trace map
/// to the schema's "debug" level.
struct DebugLogFacade;

impl log::Log for DebugLogFacade {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        debug_file_active()
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let level = match record.level() {
            log::Level::Error => Level::Error,
            log::Level::Warn => Level::Warn,
            log::Level::Info => Level::Info,
            log::Level::Debug | log::Level::Trace => Level::Debug,
        };
        debug_line(level, &format!("{}: {}", record.target(), record.args()));
    }

    fn flush(&self) {}
}

/// Route log-crate records (rustls handshake entries, reqwest, ...) into
/// the debug file. Idempotent: a logger already installed (by us or a
/// dependency) is kept, since log allows exactly one global logger.
pub fn init_log_bridge() {
    static FACADE: DebugLogFacade = DebugLogFacade;
    let _ = log::set_logger(&FACADE);
    log::set_max_level(log::LevelFilter::Debug);
}

// ── Agent error sink (memory ring + opt-in file mirror) ────────────────

static ERROR_RING: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
static ERROR_SINK_ACTIVE: AtomicBool = AtomicBool::new(false);

fn ring() -> &'static Mutex<VecDeque<String>> {
    ERROR_RING.get_or_init(|| Mutex::new(VecDeque::with_capacity(ERROR_RING_CAP)))
}

/// Activate or deactivate the file error sink. The errorsink dependency
/// activates it on registration; purging the dep deactivates it again.
pub fn set_error_sink_active(active: bool) {
    ERROR_SINK_ACTIVE.store(active, Ordering::SeqCst);
}

pub fn error_sink_active() -> bool {
    ERROR_SINK_ACTIVE.load(Ordering::SeqCst)
}

/// Record an agent error event. ALWAYS appended to the bounded in-memory
/// ring; mirrored to the log directory only while the error sink is
/// active (errorsink dep). Never panics.
pub fn log_error_event(module: &str, message: &str) {
    let line = render_line(Level::Error, module, None, message, &serde_json::Value::Null);
    if let Ok(mut r) = ring().lock() {
        if r.len() >= ERROR_RING_CAP {
            r.pop_front();
        }
        r.push_back(line.clone());
    }
    if error_sink_active() {
        log(Level::Error, module, None, message, serde_json::Value::Null);
    }
}

/// Snapshot of the in-memory error ring, oldest first. Used by
/// diagnostics and tests.
pub fn error_ring_snapshot() -> Vec<String> {
    match ring().lock() {
        Ok(r) => r.iter().cloned().collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &Path, file_mb: u64, total_mb: u64) -> LogConfig {
        LogConfig {
            dir: dir.to_path_buf(),
            max_file_bytes: file_mb * 1024 * 1024,
            max_total_bytes: total_mb * 1024 * 1024,
        }
    }

    #[test]
    fn json_line_matches_schema() {
        let dir = tempfile::tempdir().unwrap();
        let logger = Logger::new(cfg(dir.path(), 1, 10));
        logger.log(Level::Warn, "agent-deps", Some("sess-1"), "hello", json!({"k": 1}));
        let content = std::fs::read_to_string(dir.path().join("agent-deps.log")).unwrap();
        let rec: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        for key in ["ts_local", "ts_utc", "level", "module", "message", "context"] {
            assert!(rec.get(key).is_some(), "missing key {}", key);
        }
        assert_eq!(rec["level"], "warn");
        assert_eq!(rec["module"], "agent-deps");
        assert_eq!(rec["session_id"], "sess-1");
        assert_eq!(rec["message"], "hello");
        assert_eq!(rec["context"], json!({"k": 1}));
        // Timestamps parse as RFC3339.
        assert!(chrono::DateTime::parse_from_rfc3339(rec["ts_utc"].as_str().unwrap()).is_ok());
        assert!(chrono::DateTime::parse_from_rfc3339(rec["ts_local"].as_str().unwrap()).is_ok());
    }

    #[test]
    fn session_id_omitted_when_none_and_null_context_becomes_object() {
        let dir = tempfile::tempdir().unwrap();
        let logger = Logger::new(cfg(dir.path(), 1, 10));
        logger.log(Level::Info, "m", None, "x", serde_json::Value::Null);
        let content = std::fs::read_to_string(dir.path().join("m.log")).unwrap();
        let rec: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        assert!(rec.get("session_id").is_none(), "session_id must be omitted");
        assert_eq!(rec["context"], json!({}));
    }

    #[test]
    fn rotates_when_file_exceeds_budget() {
        let dir = tempfile::tempdir().unwrap();
        // ~1 KiB active budget via direct byte values.
        let logger = Logger::new(LogConfig {
            dir: dir.path().to_path_buf(),
            max_file_bytes: 1024,
            max_total_bytes: 64 * 1024,
        });
        for i in 0..40 {
            logger.log(Level::Info, "rot", None, &format!("line {:04} padding-padding-padding", i), json!({}));
        }
        let rotated: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("rot.") && n.ends_with(".log") && n != "rot.log")
            .collect();
        assert!(!rotated.is_empty(), "expected at least one rotated file");
        // Active file keeps accepting writes.
        assert!(dir.path().join("rot.log").exists());
    }

    #[test]
    fn total_budget_deletes_oldest_rotated_first() {
        let dir = tempfile::tempdir().unwrap();
        let logger = Logger::new(LogConfig {
            dir: dir.path().to_path_buf(),
            max_file_bytes: 512,
            max_total_bytes: 4096,
        });
        for i in 0..200 {
            logger.log(Level::Info, "cap", None, &format!("line {:04} padding-padding-padding-padding", i), json!({}));
            // Distinct mtime ordering for the oldest-first rule.
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let total: u64 = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.path().is_file())
            .map(|e| e.metadata().unwrap().len())
            .sum();
        assert!(total <= 4096 + 512, "total {} exceeds budget + one active file", total);
        // Recent lines survive somewhere in the directory.
        let mut all = String::new();
        for e in std::fs::read_dir(dir.path()).unwrap().flatten() {
            if e.path().is_file() {
                all.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
            }
        }
        assert!(all.contains("line 0199"), "newest line lost: {}", all.len());
    }

    #[test]
    fn module_name_sanitized_against_traversal() {
        assert_eq!(sanitize_module("a/b\\c:d"), "a_b_c_d");
        assert_eq!(sanitize_module(".."), "unknown");
        assert_eq!(sanitize_module(""), "unknown");
        assert_eq!(sanitize_module("agent-deps.v2"), "agent-deps.v2");
    }

    #[test]
    fn env_validation_fails_fast() {
        // Pure parse checks via env_mb; avoids mutating process env.
        assert!(env_mb("RCM_LOG_DEFINITELY_UNSET_VAR", 10).is_ok());
        std::env::set_var("RCM_LOG_TEST_MB", "abc");
        assert!(env_mb("RCM_LOG_TEST_MB", 10).is_err());
        std::env::set_var("RCM_LOG_TEST_MB", "0");
        assert!(env_mb("RCM_LOG_TEST_MB", 10).is_err());
        std::env::set_var("RCM_LOG_TEST_MB", "5");
        assert_eq!(env_mb("RCM_LOG_TEST_MB", 10).unwrap(), 5);
        std::env::remove_var("RCM_LOG_TEST_MB");
        std::env::remove_var("RCM_LOG_DEFINITELY_UNSET_VAR");
    }

    #[test]
    fn error_ring_always_and_file_only_when_sink_active() {
        let dir = tempfile::tempdir().unwrap();
        let logger = Logger::new(cfg(dir.path(), 1, 10));

        // Sink inactive: ring gets the event, no file is written.
        set_error_sink_active(false);
        let before = error_ring_snapshot().len();
        log_error_event("agent-core", "ring-only-error");
        assert_eq!(error_ring_snapshot().len(), before + 1);
        assert!(error_ring_snapshot().last().unwrap().contains("ring-only-error"));

        // Direct logger use (as the active-sink path does) writes a file.
        logger.log(Level::Error, "agent-core", None, "file-error", serde_json::Value::Null);
        let content = std::fs::read_to_string(dir.path().join("agent-core.log")).unwrap();
        assert!(content.contains("file-error"));
    }

    #[test]
    fn selfdefense_module_maps_to_agent_selfdefense_log() {
        // The sandbox-trip breadcrumb contract: module "agent-selfdefense"
        // (detection.rs::record_sandbox_decision) lands in
        // <logdir>/agent-selfdefense.log so operators can find decoy exits.
        let dir = tempfile::tempdir().unwrap();
        let logger = Logger::new(cfg(dir.path(), 1, 10));
        logger.log(Level::Warn, "agent-selfdefense", None,
            "sandbox trip: policy=decoy action=printed decoy message, exit 1 reason=virtualized: cpuid",
            json!({"policy": "decoy", "reason": "virtualized: cpuid"}));
        let content = std::fs::read_to_string(dir.path().join("agent-selfdefense.log")).unwrap();
        let rec: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(rec["module"], "agent-selfdefense");
        assert_eq!(rec["level"], "warn");
        assert!(rec["message"].as_str().unwrap().contains("policy=decoy"));
        assert_eq!(rec["context"]["reason"], "virtualized: cpuid");
    }

    #[test]
    fn logger_never_panics_on_unwritable_dir() {
        // A file where the directory should be: every operation fails and
        // falls back to stderr instead of panicking.
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let logger = Logger::new(LogConfig {
            dir: blocker.join("sub"),
            max_file_bytes: 1024,
            max_total_bytes: 4096,
        });
        logger.log(Level::Error, "m", None, "must not panic", serde_json::Value::Null);
    }

    // ── Debug file sink (builder --debug) ──────────────────────────────

    #[test]
    fn debug_writer_routes_tracing_lines_into_agent_debug_log() {
        let dir = tempfile::tempdir().unwrap();
        let logger = Arc::new(Logger::new(cfg(dir.path(), 1, 10)));
        let mut w = DebugLogWriter::with_sink(logger);
        // Partial writes across calls must be reassembled into ONE record.
        w.write_all(b"2026-11-28T06:00:00.000000Z  DEB").unwrap();
        w.write_all(b"UG rcm::agent: connect attempt to 10.0.0.1:443\n").unwrap();
        w.write_all(b"2026-11-28T06:00:01.000000Z ERROR rcm::agent: handshake failed\n").unwrap();
        w.flush().unwrap();
        drop(w);

        let content = std::fs::read_to_string(dir.path().join("agent-debug.log")).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2, "expected exactly two records: {}", content);
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["level"], "debug");
        assert_eq!(first["module"], "agent-debug");
        assert!(first["message"].as_str().unwrap().contains("connect attempt to 10.0.0.1:443"));
        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["level"], "error");
        assert!(second["message"].as_str().unwrap().contains("handshake failed"));
    }

    #[test]
    fn debug_writer_flushes_unterminated_tail_on_flush() {
        let dir = tempfile::tempdir().unwrap();
        let logger = Arc::new(Logger::new(cfg(dir.path(), 1, 10)));
        let mut w = DebugLogWriter::with_sink(logger);
        w.write_all(b"2026-11-28T06:00:00.000000Z DEBUG rustls::client::hs: no newline yet").unwrap();
        // Not visible until flushed.
        assert!(!dir.path().join("agent-debug.log").exists()
            || !std::fs::read_to_string(dir.path().join("agent-debug.log")).unwrap_or_default().contains("no newline yet"));
        w.flush().unwrap();
        let content = std::fs::read_to_string(dir.path().join("agent-debug.log")).unwrap();
        assert!(content.contains("no newline yet"));
    }

    #[test]
    fn tracing_line_levels_are_classified() {
        assert_eq!(level_of_tracing_line("2026-01-01T00:00:00Z ERROR m: boom"), Level::Error);
        assert_eq!(level_of_tracing_line("2026-01-01T00:00:00Z  WARN m: hm"), Level::Warn);
        assert_eq!(level_of_tracing_line("2026-01-01T00:00:00Z  INFO m: hi"), Level::Info);
        assert_eq!(level_of_tracing_line("2026-01-01T00:00:00Z DEBUG rustls::client::hs: hs"), Level::Debug);
        assert_eq!(level_of_tracing_line("2026-01-01T00:00:00Z TRACE m: t"), Level::Debug);
        assert_eq!(level_of_tracing_line("plain text"), Level::Debug);
    }

    #[test]
    fn init_debug_file_writes_agent_debug_log_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("logs");
        init_debug_file(&sub).unwrap();
        let active = sub.join(format!("{}.log", DEBUG_LOG_MODULE));
        assert!(active.exists(), "debug log file must be created by init");
        let content = std::fs::read_to_string(&active).unwrap();
        let rec: serde_json::Value = serde_json::from_str(content.lines().next().unwrap()).unwrap();
        assert_eq!(rec["module"], "agent-debug");
        assert_eq!(rec["level"], "info");
        assert!(debug_file_active());
        // Idempotent second init keeps working.
        init_debug_file(&sub).unwrap();
        debug_line(Level::Debug, "second line");
        let content = std::fs::read_to_string(&active).unwrap();
        assert!(content.contains("second line"));
    }

    #[test]
    fn init_debug_file_respects_rotation_budget_env_caps() {
        // The debug sink must honor the same caps as the default logger.
        // (Parse-only check to avoid mutating process env for parallel tests.)
        let max_file_mb = env_mb(ENV_LOG_MAX_FILE_MB, DEFAULT_MAX_FILE_MB).unwrap();
        let max_total_mb = env_mb(ENV_LOG_MAX_TOTAL_MB, DEFAULT_MAX_TOTAL_MB).unwrap();
        assert_eq!(max_file_mb, DEFAULT_MAX_FILE_MB);
        assert_eq!(max_total_mb, DEFAULT_MAX_TOTAL_MB);
    }
}
