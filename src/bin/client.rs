#![cfg_attr(all(target_os = "windows", not(feature = "console-subsystem")), windows_subsystem = "windows")]
use rcm::agent;
use rcm::strcrypt_rt;

//: the main body is moved into async_main() so
// pre-runtime lifecycle bootstrap (daemonize double-fork, watchdog
// supervisor fork) can run BEFORE the tokio runtime spawns its worker
// threads - forking a live multi-threaded runtime is not survivable.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "windows")]
    if std::env::args().any(|a| a == "--rcm-audio-helper") {
        // Re-exec'd audio-capture child: keep it minimal (no bootstrap,
        // no tokio runtime, no self-defense) so an AUDIOSES fault can
        // never take the agent down with it.
        return agent::media::audio_helper_main();
    }
    // Fail-fast env validation + pre-runtime bootstrap (daemonize,
    // watchdog supervisor). Returns only in the process that should run
    // the agent; supervisor/first-parent processes exit here.
    agent::selfdefense::bootstrap_pre_runtime()?;

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    // Observability: the connect path (notably hibernation mode) logs via
    // tracing's warn!/debug!, which are silent no-ops until a subscriber is
    // installed. Install logging ONLY when the embedded config has
    // debug = true - release agent builds must stay quiet (OPSEC), so they
    // get no subscriber at all. When enabled, allow DEBUG so the
    // connect-path diagnostics are actually visible (WARN would hide them).
    //
    // A stderr subscriber alone is a black hole for GUI-subsystem agents
    // (no console attached), so debug builds ALWAYS get a rotating
    // JSON-lines debug log at <data_dir>/logs/agent-debug.log (budgets:
    // RCM_LOG_MAX_FILE_MB / RCM_LOG_MAX_TOTAL_MB). tracing events are
    // bridged into it through DebugLogMakeWriter; log-crate records
    // (rustls handshake entries, reqwest, ...) through init_log_bridge.
    // Console-subsystem builds additionally tee to stderr.
    if agent::config::load().debug {
        agent::init_debug_logging();
        // panic=abort turns any panic into a bare ud2 (exception
        // 0xC000001D) with no diagnostics anywhere. The hook still runs
        // before the abort, so pin payload + file:line into the debug log
        // to make agent deaths diagnosable instead of forensic guesswork.
        std::panic::set_hook(Box::new(|info| {
            rcm::logging::debug_print_stderr(&format!("PANIC (aborting): {info}"));
        }));
    }
    let result = agent::run().await;
    // Error sink: the memory ring always records the failure; the log file
    // only while the errorsink dep is active (skeleton stays opt-in).
    if let Err(ref e) = result {
        rcm::logging::log_error_event("agent-core", &format!("{}: {}", strcrypt::aes_str!("agent exited with error"), e));
    }
    result
}
