// src/agent/scripting/mod.rs
//
// Entry point for the Rhai extension engine.
// Each sub-module owns a focused slice of the API surface and exposes one
// `register(engine)` call. Adding a new capability = new file + one line here.

mod win_ffi;
mod helpers;

// ── Original modules ───────────────────────────────────────────────────────
mod fs;
pub use fs::fs_wipe;
mod system;
mod network;
mod crypto;
// ── Skeleton gates ─────────────────────────────────────────────────────────
// The gated modules keep ALL their code compiled (helpers stay available
// for tests and sibling modules); only the Rhai registration switches
// between the real impl (feature ON) and a DEP_MISSING stub (feature OFF).
// The allow(dead_code) attr silences the helpers the stub build does not
// call.
#[cfg_attr(not(feature = "dep-media"), allow(dead_code, unused_imports))]
mod media;
mod process;
mod memory;
#[cfg_attr(not(feature = "dep-cred-native"), allow(dead_code, unused_imports))]
mod dpapi;
#[cfg_attr(not(feature = "dep-cred-native"), allow(dead_code, unused_imports))]
mod browser;
mod search;
mod keylogger;
#[cfg_attr(not(feature = "dep-injection"), allow(dead_code, unused_imports))]
mod injection;
mod artifacts;
mod pipes;

// ── Skeleton stub layer (shared by every dep capability gate) ────────────
pub mod depstub;

// ── Round 2 additions ──────────────────────────────────────────────────────
mod io;
mod compress;
mod dns;
mod sysinfo;
mod evasion;
mod procinfo;
mod state;
mod loader;
#[cfg_attr(not(feature = "dep-cred-native"), allow(dead_code, unused_imports))]
mod credential;
mod registry;
mod winext;
mod python;
// ── A6: hidden task scheduler + persist naming ──
mod tasksched;

// ── Dependency layer ───────────────────────────────────────────────────
mod deps;
// ── fix/dep-content: dep host layer (pragma scan + DEP_MISSING retry) ──
// No engine registrations here; deps_host owns the load-time contract
// (// requires: dep:<id>) and the gated-native retry catcher used by the
// loader, the ext:load handler and the internal_dep_call stub.
pub(crate) mod deps_host;
// ── end fix/dep-content ────────────────────────────────────────────────
// ── feat/a3-credcrypto ─────────────────────────────────────────────────────
// Native browser-credential crypto: Chromium v10/v11 AES-GCM + master key,
// Login Data/History/Bookmarks parsers, Firefox NSS chain, locked-SQLite
// snapshot reader. Registration is gated on dep-cred-native (skeleton:
// DEP_MISSING stubs, dep id "credpack").
#[cfg_attr(not(feature = "dep-cred-native"), allow(dead_code, unused_imports))]
mod crednative;
// ── end feat/a3-credcrypto ─────────────────────────────────────────────────
mod input;

// Re-export for agent/mod.rs file browser.
pub use helpers::get_directory_json;
// Re-export for the dependency dispatcher (kind "py").
pub use python::exec_code as python_exec_code;

use rhai::{Engine, Scope, Dynamic};
use std::sync::{Arc, Mutex};
use std::collections::HashMap;
use crate::strcrypt_rt;
use strcrypt::aes_str;

/// Agent-side Rhai limits. The engine runs under a global mutex on a
/// blocking thread; without limits one infinite loop or runaway string
/// wedges every extension on the agent. The per-script wall-clock budget
/// is enforced through on_progress (the only way to abort an eval).
const MAX_SCRIPT_OPS: u64 = 5_000_000;
const MAX_SCRIPT_CALL_DEPTH: usize = 64;
const MAX_SCRIPT_STRING: usize = 16 * 1024 * 1024;
const SCRIPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

pub struct ExtensionManager {
    engine: Engine,
    scope:  Scope<'static>,
    // Shared KV store - all state::register closures hold an Arc clone.
    state:  Arc<Mutex<HashMap<String, String>>>,
    // Per-script wall-clock deadline consumed by the on_progress handler.
    deadline: Arc<Mutex<Option<std::time::Instant>>>,
    /// Dep-surface revision this engine was last synced to
    /// (fix/dep-chunk-stage; see depstub::publish_surface). run_script
    /// re-syncs when the published rev moved.
    pub(crate) dep_rev: u64,
}

impl ExtensionManager {
    pub fn new() -> Self {
        let mut engine = Engine::new();
        let state: Arc<Mutex<HashMap<String, String>>> =
            Arc::new(Mutex::new(HashMap::new()));

        // Resource limits: a runaway script fails with a script error
        // instead of taking the whole extension subsystem with it.
        engine.set_max_operations(MAX_SCRIPT_OPS);
        engine.set_max_call_levels(MAX_SCRIPT_CALL_DEPTH);
        engine.set_max_string_size(MAX_SCRIPT_STRING);

        let deadline: Arc<Mutex<Option<std::time::Instant>>> = Arc::new(Mutex::new(None));
        engine.on_progress({
            let deadline = deadline.clone();
            move |_ops| {
                let expired = deadline.lock()
                    .map(|d| d.map(|t| std::time::Instant::now() > t).unwrap_or(false))
                    .unwrap_or(false);
                // Returning Some aborts evaluation with ErrorTerminated.
                if expired { Some(Dynamic::UNIT) } else { None }
            }
        });

        // ── Original ──────────────────────────────────────────────────────
        fs::register(&mut engine);
        system::register(&mut engine);
        // ── dep-ps gate (skeleton) ────────────────────────────────────────
        // PowerShell-backed exec natives (exec_os / exec_os_timeout, the
        // scripting front of utils::spawn_shell). Feature OFF: same names
        // registered as DEP_MISSING stubs (dep id "psrunner").
        system::register_ps(&mut engine);
        // ── end dep-ps gate ───────────────────────────────────────────────
        network::register(&mut engine);
        crypto::register(&mut engine);
        // ── dep-media gate (skeleton) ─────────────────────────────────────
        // Screenshot / clipboard / mic natives. Feature OFF: DEP_MISSING
        // stubs (dep id "mediapack").
        media::register(&mut engine);
        // ── end dep-media gate ────────────────────────────────────────────
        process::register(&mut engine);
        memory::register(&mut engine);
        // ── dep-cred-native gate (skeleton) ───────────────────────────────
        // DPAPI + browser vault + credential-file natives. Feature OFF:
        // DEP_MISSING stubs (dep id "credpack").
        dpapi::register(&mut engine);
        browser::register(&mut engine);
        // ── end dep-cred-native gate ──────────────────────────────────────
        search::register(&mut engine);
        keylogger::register(&mut engine);
        // ── dep-injection gate (skeleton) ─────────────────────────────────
        // native_inject_* family. Feature OFF: DEP_MISSING stubs (dep id
        // "injectionpack"). The inmem:pe handler is gated in
        // src/agent/handlers/execution.rs.
        injection::register(&mut engine);
        // ── end dep-injection gate ────────────────────────────────────────
        artifacts::register(&mut engine);
        pipes::register(&mut engine);

        // ── Round 2 ───────────────────────────────────────────────────────
        io::register(&mut engine);
        compress::register(&mut engine);
        dns::register(&mut engine);
        sysinfo::register(&mut engine);
        evasion::register(&mut engine);
        procinfo::register(&mut engine);
        state::register(&mut engine, state.clone());
        loader::register(&mut engine);
        // credential-file readers ride the dep-cred-native gate above.
        credential::register(&mut engine);
        registry::register(&mut engine);
        winext::register(&mut engine);

        // crypto and network round-2 extensions live in their own pub fn
        // to avoid a single 400-line file; call them here.
        crypto::register_crypto_ext(&mut engine);
        network::register_network_ext(&mut engine);

        // ── A5 grabber/recon enrichment ─────────────
        // internal_sysinfo_ex (av_edr/domain/uptime/drives/boot/env) and
        // internal_ps_ex (rich process list). Kept in a delimited block so
        // other feature branches can register their own natives without
        // touching this hunk.
        sysinfo::register_ex(&mut engine);
        process::register_ex(&mut engine);
        // ── end A5 ───────────────────────────────────────────────────────────

        python::register(&mut engine);
        input::register(&mut engine);

        // Dependency system bridge: static stub layer. Dynamic per-dep
        // functions (dep_<id>_run) are added later via register_dep_layer.
        deps::register(&mut engine);
        // ── feat/a3-credcrypto (dep-cred-native gate) ─────────────────────
        // Feature OFF: same names registered as DEP_MISSING stubs
        // (dep id "credpack").
        crednative::register(&mut engine);
        // ── end feat/a3-credcrypto ────────────────────────────────────────
        // ── A6 ───────────────────────────────────
        tasksched::register(&mut engine);
        // ── end A6 ──────────────────────────────────────────────────────

        let mut mgr = Self { engine, scope: Scope::new(), state, deadline, dep_rev: 0 };
        // Pull the current dep surface (installed dep layers, capability
        // activation, rules state) before the engine is first used.
        mgr.sync_dep_surface();
        mgr
    }

    /// Sync this engine to the published dep surface :
    /// every dep-gated group registers its REAL natives when active
    /// (compiled-in feature or providing dep installed) and its DEP_MISSING
    /// stubs otherwise; each installed dep id gets its dynamic
    /// `dep_<id>_run` layer; rules-kind payloads land in engine state.
    /// Idempotent (rhai replaces same-signature registrations) and cheap;
    /// it runs at engine build and whenever the surface rev moves.
    pub fn sync_dep_surface(&mut self) {
        let surf = depstub::surface_snapshot();
        system::register_ps(&mut self.engine);
        media::register(&mut self.engine);
        dpapi::register(&mut self.engine);
        browser::register(&mut self.engine);
        credential::register(&mut self.engine);
        crednative::register(&mut self.engine);
        crypto::register_cred_group(&mut self.engine);
        injection::register(&mut self.engine);
        for id in &surf.layers {
            self.register_dep_layer(id);
        }
        for (key, rules) in &surf.rules {
            self.state_put(key, rules);
        }
        self.dep_rev = surf.rev;
    }

    pub fn run_script(&mut self, script_content: &str, args: Vec<String>) -> String {
        // If the dep surface moved since this engine last ran (a dep was
        // installed or purged), pull the new layer/activation/rules state
        // BEFORE the script runs - this is what makes the auto-fetch retry
        // of a dep-gated job see the real natives .
        let rev = depstub::surface_rev();
        if rev != self.dep_rev {
            self.sync_dep_surface();
        }
        let rhai_args: Vec<Dynamic> = args.into_iter().map(|s| s.into()).collect();
        self.scope.set_or_push(&*aes_str!("args"), rhai_args);

        *self.deadline.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(std::time::Instant::now() + SCRIPT_TIMEOUT);
        let result = self.engine.eval_with_scope::<String>(&mut self.scope, script_content);
        *self.deadline.lock().unwrap_or_else(|e| e.into_inner()) = None;

        match result {
            Ok(result) => result,
            Err(e) => {
                let budget_hit = matches!(*e,
                    rhai::EvalAltResult::ErrorTerminated(_, _)
                    | rhai::EvalAltResult::ErrorTooManyOperations(_));
                if budget_hit {
                    // Wall-clock deadline or operation budget; either way
                    // the subsystem stays live for the next script.
                    format!("{}execution budget exceeded (timeout {}s or {} ops)",
                        aes_str!("[Script Aborted]: "), SCRIPT_TIMEOUT.as_secs(), MAX_SCRIPT_OPS)
                } else {
                    format!("{}{}", aes_str!("[Script Exception]: "), e)
                }
            }
        }
    }

    // ── Dynamic dependency layer ───────────────────────────────────────

    /// Register the dynamic function layer for one dep: stub functions
    /// named dep_<id>_run (id sanitized to a valid Rhai identifier;
    /// contract registry prefix "dep:<id>_" maps to "dep_<id>_").
    /// The stubs resolve at CALL time through the dep manager, so a
    /// purged or never-installed dep takes the auto-fetch/error path
    /// instead of failing with "function not found".
    pub fn register_dep_layer(&mut self, dep_id: &str) {
        let fn_name = format!(
            "dep_{}_run",
            deps::sanitize_dep_fn_part(dep_id)
        );
        let id1 = dep_id.to_string();
        self.engine.register_fn(&fn_name, move |args_json: &str| -> String {
            crate::agent::deps::script_dep_call(&id1, "run", args_json)
        });
        let id2 = dep_id.to_string();
        self.engine.register_fn(&fn_name, move || -> String {
            crate::agent::deps::script_dep_call(&id2, "run", "")
        });
    }

    /// Insert one key into the shared engine state map. Used by the dep
    /// manager to hand rules-kind payloads to scripts.
    pub fn state_put(&self, key: &str, value: &str) {
        if let Ok(mut s) = self.state.lock() {
            s.insert(key.to_string(), value.to_string());
        }
    }
}