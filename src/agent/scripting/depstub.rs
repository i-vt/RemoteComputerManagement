// src/agent/scripting/depstub.rs
//
// Skeleton-build stubs for the dep-gated high-risk natives.
//
// BLUF: when a dep capability group (dep-ps, dep-cred-native,
// dep-injection, dep-media) is compiled out, the script-facing natives of
// that group STAY REGISTERED, but every call returns one structured
// DEP_MISSING error. Extension scripts therefore parse and load unchanged
// and fail only at CALL time, with a stable machine-readable marker the
// dep auto-fetch layer can hook later.
//
// Contract (do not change the shape):
// DEP_MISSING:<dep_id>: <fn_name>: capability <cap> unavailable in
// skeleton build; fetch dep <dep_id> or rebuild with --deps <flag>
// Example:
// DEP_MISSING:psrunner: exec_os: capability ps unavailable in skeleton
// build; fetch dep psrunner or rebuild with --deps ps

use rhai::Engine;
use crate::strcrypt_rt;
use strcrypt::aes_str;

/// Stable machine marker prefix. Every stubbed native's return string
/// starts with "DEP_MISSING:<dep id>"; automation keys on that prefix.
pub const DEP_MISSING_PREFIX: &str = "DEP_MISSING:";

/// Dep id for the PowerShell exec group (cargo feature `dep-ps`).
pub const DEP_PSRUNNER: &str = "psrunner";
/// Dep id for the credential/browser-vault group (`dep-cred-native`).
pub const DEP_CREDPACK: &str = "credpack";
/// Dep id for the injection group (`dep-injection`).
pub const DEP_INJECTIONPACK: &str = "injectionpack";
/// Dep id for the media group (`dep-media`).
pub const DEP_MEDIAPACK: &str = "mediapack";

/// Human capability word and builder `--deps` flag for one dep id.
/// Unknown ids degrade to a generic hint instead of failing.
fn dep_info(dep_id: &str) -> (&'static str, &'static str) {
    match dep_id {
        DEP_PSRUNNER      => ("ps", "ps"),
        DEP_CREDPACK      => ("cred", "cred-native"),
        DEP_INJECTIONPACK => ("injection", "injection"),
        DEP_MEDIAPACK     => ("media", "media"),
        _                 => ("unknown", "full"),
    }
}

/// Structured error returned by every stubbed native. Starts with the
/// "DEP_MISSING:<dep_id>:" marker and names the called function so logs
/// point at the exact missing capability.
pub fn dep_missing_error(dep_id: &str, fn_name: &str) -> String {
    let (cap, flag) = dep_info(dep_id);
    format!(
        "{}{}: {}: {} {} {} {} {} {}",
        aes_str!("DEP_MISSING:"), dep_id, fn_name,
        aes_str!("capability"), cap,
        aes_str!("unavailable in skeleton build; fetch dep"), dep_id,
        aes_str!("or rebuild with --deps"), flag
    )
}

/// Build the Rhai stub closure for one gated native: ignores the call and
/// returns the DEP_MISSING error. Used for the 0-arity registration; the
/// wider arities in register_dep_stub follow the same shape.
pub fn dep_missing_stub(
    dep_id: &'static str,
    fn_name: String,
) -> impl Fn() -> String + Send + Sync + Clone + 'static {
    move || dep_missing_error(dep_id, &fn_name)
}

/// Register `fn_name` as a DEP_MISSING stub for arities 0..=3. Rhai
/// dispatches on name + arity, so every arity the real impls expose must
/// exist here too (the widest gated native, internal_firefox_nss_decrypt,
/// takes 3 args). Registrations stay unconditional in the engine; only the
/// impl behind the name changes with the feature.
pub fn register_dep_stub(engine: &mut Engine, dep_id: &'static str, fn_name: &str) {
    let name = fn_name.to_string();
    engine.register_fn(name.clone(), dep_missing_stub(dep_id, name.clone()));
    let m1 = dep_missing_error(dep_id, fn_name);
    engine.register_fn(name.clone(), move |_a: rhai::Dynamic| -> String { m1.clone() });
    let m2 = dep_missing_error(dep_id, fn_name);
    engine.register_fn(name.clone(), move |_a: rhai::Dynamic, _b: rhai::Dynamic| -> String { m2.clone() });
    let m3 = dep_missing_error(dep_id, fn_name);
    engine.register_fn(name, move |_a: rhai::Dynamic, _b: rhai::Dynamic, _c: rhai::Dynamic| -> String { m3.clone() });
}

// ── Capability-group activation surface ──────────────────────────────────
//
// installing a dep ACTIVATES the capability natives
// it provides. Skeleton builds register the gated natives as DEP_MISSING
// stubs; when the providing dep completes installation the dep manager
// publishes the new surface here (lock-free for readers: one RwLock, never
// held across any other lock), and every Rhai engine self-syncs at the
// next run_script call (see ExtensionManager::sync_dep_surface). This is
// what lets a dep-gated extension job complete: the retry after the
// auto-fetch finds the REAL native behind the previously stubbed name.
//
// Lock-order law (the dep-chunk-stage deadlock): the dep manager lock and
// the extension engine lock are NEVER held together. The install path
// publishes the surface under the manager lock (a brief SURFACE write),
// signals fetch waiters, and never touches an engine; engines pull the
// surface while their own lock is already held by the runner thread.

/// Capability group bits.
pub const GROUP_PS: u8 = 1;
pub const GROUP_MEDIA: u8 = 2;
pub const GROUP_CRED: u8 = 4;
pub const GROUP_INJECTION: u8 = 8;

/// Groups whose real natives are compiled in AND registered from the start
/// (feature ON). Those never need dep activation.
pub const fn compiled_group_mask() -> u8 {
    (if cfg!(feature = "dep-ps") { GROUP_PS } else { 0 })
        | (if cfg!(feature = "dep-media") { GROUP_MEDIA } else { 0 })
        | (if cfg!(feature = "dep-cred-native") { GROUP_CRED } else { 0 })
        | (if cfg!(feature = "dep-injection") { GROUP_INJECTION } else { 0 })
}

/// Map one installed dep (id + declared capabilities) to the capability
/// groups it activates. Capability names are the primary key (any dep may
/// provide them); the canonical pack ids are a drift-proof fallback.
pub fn group_mask_for_dep(dep_id: &str, capabilities: &[String]) -> u8 {
    let has = |n: &str| capabilities.iter().any(|c| c == n);
    let mut m = 0u8;
    if dep_id == DEP_PSRUNNER || has("powershell") || has("ps") {
        m |= GROUP_PS;
    }
    if dep_id == DEP_MEDIAPACK
        || has("media") || has("screenshot") || has("clipboard") || has("microphone")
    {
        m |= GROUP_MEDIA;
    }
    if dep_id == DEP_CREDPACK || has("creds") || has("credentials") {
        m |= GROUP_CRED;
    }
    if dep_id == DEP_INJECTIONPACK || has("injection") {
        m |= GROUP_INJECTION;
    }
    m
}

/// The engine-visible dep surface: which capability groups are active
/// (beyond the compiled-in ones), which dep ids need a dynamic
/// `dep_<id>_run` layer, and the rules-kind payloads engines must see in
/// their shared state. `rev` is bumped on every publish; engines sync when
/// their stored rev lags.
#[derive(Default)]
pub struct DepSurface {
    pub mask: u8,
    pub layers: std::collections::BTreeSet<String>,
    pub rules: std::collections::BTreeMap<String, String>,
    pub rev: u64,
}

static SURFACE: std::sync::RwLock<DepSurface> = std::sync::RwLock::new(DepSurface {
    mask: 0,
    layers: std::collections::BTreeSet::new(),
    rules: std::collections::BTreeMap::new(),
    rev: 0,
});

/// Publish a freshly computed surface (called by the dep manager while it
/// holds its own lock; this write is brief and touches no other lock).
pub fn publish_surface(
    mask: u8,
    layers: std::collections::BTreeSet<String>,
    rules: std::collections::BTreeMap<String, String>,
) {
    if let Ok(mut s) = SURFACE.write() {
        s.mask = mask;
        s.layers = layers;
        s.rules = rules;
        s.rev = s.rev.wrapping_add(1);
    }
}

/// Current surface revision (cheap read for the run_script fast path).
pub fn surface_rev() -> u64 {
    SURFACE.read().map(|s| s.rev).unwrap_or(0)
}

/// Full snapshot for an engine sync.
pub fn surface_snapshot() -> DepSurface {
    SURFACE
        .read()
        .map(|s| DepSurface {
            mask: s.mask,
            layers: s.layers.clone(),
            rules: s.rules.clone(),
            rev: s.rev,
        })
        .unwrap_or_default()
}

/// Whether one capability group's REAL natives should be registered right
/// now: compiled-in groups are always active; the rest follow the
/// published surface.
pub fn group_active(group: u8) -> bool {
    if compiled_group_mask() & group != 0 {
        return true;
    }
    SURFACE
        .read()
        .map(|s| s.mask & group != 0)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dep_missing_error_contract_shape() {
        let e = dep_missing_error(DEP_PSRUNNER, "exec_os");
        // Stable machine marker first, then the human remediation text.
        assert!(e.starts_with("DEP_MISSING:psrunner"), "marker prefix: {}", e);
        assert!(e.contains("exec_os"), "fn name present: {}", e);
        assert!(e.contains(
            "capability ps unavailable in skeleton build; fetch dep psrunner or rebuild with --deps ps"
        ), "remediation sentence: {}", e);
    }

    #[test]
    fn dep_missing_error_covers_every_group() {
        for (id, cap, flag) in [
            (DEP_PSRUNNER, "ps", "ps"),
            (DEP_CREDPACK, "cred", "cred-native"),
            (DEP_INJECTIONPACK, "injection", "injection"),
            (DEP_MEDIAPACK, "media", "media"),
        ] {
            let e = dep_missing_error(id, "f");
            assert!(e.starts_with(&format!("{}{}:", DEP_MISSING_PREFIX, id)));
            assert!(e.contains(&format!("capability {} unavailable", cap)));
            assert!(e.contains(&format!("--deps {}", flag)));
        }
    }

    #[test]
    fn register_dep_stub_covers_arities_0_to_3() {
        let mut engine = Engine::new();
        register_dep_stub(&mut engine, DEP_MEDIAPACK, "internal_clipboard_get");
        for call in [
            "internal_clipboard_get()",
            r#"internal_clipboard_get("a")"#,
            r#"internal_clipboard_get("a", "b")"#,
            r#"internal_clipboard_get("a", "b", "c")"#,
        ] {
            let out: String = engine.eval(call).expect("stub must eval");
            assert!(out.starts_with("DEP_MISSING:mediapack"), "{}: {}", call, out);
        }
        // Arity 4 is beyond every gated native: honestly unregistered.
        assert!(engine.eval::<String>(r#"internal_clipboard_get("a","b","c","d")"#).is_err());
    }
}
