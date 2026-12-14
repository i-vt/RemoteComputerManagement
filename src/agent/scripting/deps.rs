// src/agent/scripting/deps.rs
//
// Rhai bridge for the dependency system. This module registers the STATIC
// stub layer (always present): dep_list / dep_has / dep_call / dep_purge /
// dep_rules. The dynamic per-dep layer (dep_<id>_run functions) is added
// to the engine by ExtensionManager::register_dep_layer when a dep
// completes installation; those stubs resolve at call time, so a missing
// dep triggers the auto-fetch path in the dep manager.
//
// Rhai function names cannot contain ':' (the lexer rejects it), so the
// contract registry prefix "dep:<id>_" maps to the script-callable name
// "dep_<id>_" with the id sanitized to [a-z0-9_].

use rhai::Engine;
use crate::strcrypt_rt;
use strcrypt::aes_str;

/// Map a dep id to a valid Rhai identifier fragment.
pub fn sanitize_dep_fn_part(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub fn register(engine: &mut Engine) {

    // List installed and cached deps as a JSON object.
    engine.register_fn(&aes_str!("internal_dep_list"), || -> String {
        crate::agent::deps::script_dep_list()
    });

    // Whether a dep is installed and dispatchable.
    engine.register_fn(&aes_str!("internal_dep_has"), |id: &str| -> bool {
        crate::agent::deps::script_dep_has(id)
    });

    // Call a dep entry point. Missing deps go through the auto-fetch stub
    // (bounded blocking wait, jittered retries) before this returns. The
    // result is additionally screened for the DEP_MISSING:<id> marker
    //: a dep whose payload hits a gated native is
    // fetched and the call retried once.
    engine.register_fn(&aes_str!("internal_dep_call"), |id: &str, args_json: &str| -> String {
        let (id, args_json) = (id.to_string(), args_json.to_string());
        super::deps_host::call_with_dep_retry(
            &crate::agent::deps::global_manager(),
            move || crate::agent::deps::script_dep_call(&id, "run", &args_json),
        )
    });
    engine.register_fn(&aes_str!("internal_dep_call"), |id: &str| -> String {
        let id = id.to_string();
        super::deps_host::call_with_dep_retry(
            &crate::agent::deps::global_manager(),
            move || crate::agent::deps::script_dep_call(&id, "run", ""),
        )
    });

    // Purge one dep (or "all").
    engine.register_fn(&aes_str!("internal_dep_purge"), |id: &str| -> String {
        crate::agent::deps::script_dep_purge(id)
    });

    // Rules payload of a rules-kind dep (empty string when absent).
    engine.register_fn(&aes_str!("internal_dep_rules"), |id: &str| -> String {
        crate::agent::deps::script_dep_rules(id)
    });
}
