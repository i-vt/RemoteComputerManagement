// src/agent/scripting/system.rs
use rhai::Engine;
use std::time::Duration;
use crate::utils;
use crate::strcrypt_rt;
use strcrypt::aes_str;

pub fn register(engine: &mut Engine) {
    engine.register_fn(&aes_str!("internal_env"), |var: &str| -> String {
        std::env::var(var).unwrap_or_else(|_| aes_str!("Not Found"))
    });

    engine.register_fn(&aes_str!("internal_sysinfo"), || -> String {
        let hostname = sys_info::hostname().unwrap_or_default();
        let os       = sys_info::os_release().unwrap_or_default();
        format!("{}{}{}{}", aes_str!("Host: "), hostname, aes_str!("\nOS: "), os)
    });

    engine.register_fn(&aes_str!("internal_procs"), || -> String {
        utils::get_process_list()
    });

    engine.register_fn(&aes_str!("internal_sleep"), |ms: i64| {
        std::thread::sleep(Duration::from_millis(ms.max(0) as u64));
    });
}

// ── dep-ps gate ─────────────────────────────────────────────────────────
// exec_os / exec_os_timeout are the scripting front of
// utils::spawn_shell: on Windows every call is a hidden
// `powershell -Command`, elsewhere `sh -c`. With dep-ps OFF (skeleton) the
// names stay registered but answer with the DEP_MISSING stub (dep id
// "psrunner"), so scripts fail at call time, never at load.

/// Register the PowerShell exec group: the real natives when the group
/// is active (compiled-in feature or the psrunner dep installed -
/// fix/dep-chunk-stage), otherwise DEP_MISSING stubs.
pub fn register_ps(engine: &mut Engine) {
    #[cfg(feature = "dep-ps")]
    if super::depstub::group_active(super::depstub::GROUP_PS) {
        return register_ps_real(engine);
    }
    register_ps_stub(engine);
}

/// The real exec_os / exec_os_timeout natives. Only compiled with the
/// dep-ps feature .
#[cfg(feature = "dep-ps")]
pub fn register_ps_real(engine: &mut Engine) {
    engine.register_fn(&aes_str!("exec_os"), |cmd: &str| -> String {
        let (out, err, _) = utils::execute_shell_command(cmd);
        if !out.is_empty() { out } else { err }
    });

    engine.register_fn(&aes_str!("exec_os_timeout"), |cmd: &str, secs: i64| -> String {
        let dur         = Duration::from_secs(secs.max(1) as u64);
        let (out, err, _) = utils::execute_shell_command_timeout(cmd, dur);
        if !out.is_empty() { out } else { err }
    });
}

fn register_ps_stub(engine: &mut Engine) {
    super::depstub::register_dep_stub(engine, super::depstub::DEP_PSRUNNER, &aes_str!("exec_os"));
    super::depstub::register_dep_stub(engine, super::depstub::DEP_PSRUNNER, &aes_str!("exec_os_timeout"));
}