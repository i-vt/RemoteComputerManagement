// src/bin/server.rs
use rcm::server;
use rcm::server::deps;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // [NEW] Initialize Logging & Cleanup
    // The _guard must stay in scope for the duration of the program!
    let _guard = server::logging::init()?;

    tracing::info!("Starting SecureC2 Server...");

    // Depot management subcommands run without starting listeners:
    // server dep-add <dir> - add the dep in <dir> (manifest.json + payload)
    // server dep-list - print the depot index
    // server dep-info <id> - print all versions of one dep
    // server dep-bootstrap [src] - package the default depot packs from
    // the extensions dir (default "extensions")
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("dep-add") => {
            let dir = args.get(1).ok_or("usage: server dep-add <dir>")?;
            return dep_add(std::path::Path::new(dir));
        }
        Some("dep-list") => return dep_list(),
        Some("dep-info") => {
            let id = args.get(1).ok_or("usage: server dep-info <id>")?;
            return dep_info(id);
        }
        Some("dep-bootstrap") => {
            let src = args.get(1).map(String::as_str).unwrap_or("extensions");
            return dep_bootstrap(std::path::Path::new(src));
        }
        Some(other) => return Err(format!("unknown subcommand: {}", other).into()),
        None => {}
    }

    if let Err(e) = server::run().await {
        tracing::error!("Server crashed: {}", e);
        // Fatal main-loop errors also land in the JSON error log.
        rcm::logging::log(rcm::logging::Level::Error,
            "server", None,
            "server main loop exited with error",
            serde_json::json!({"error": e.to_string()}),
        );
        return Err(e);
    }

    Ok(())
}

/// Open the depot with the same settings resolution as the running server.
fn open_depot() -> Result<std::sync::Arc<deps::Depot>, Box<dyn std::error::Error>> {
    deps::validate_env()?;
    let settings = deps::settings()?;
    let depot = deps::Depot::open(&settings)?;
    Ok(depot)
}

/// dep-add <dir>: <dir>/manifest.json carries the unsigned manifest fields
/// (id, version, kind, platforms, capabilities, min_agent_abi, min_server);
/// <dir>/payload is the plaintext dep. The server hashes, encrypts, signs
/// and stores it, then prints the resulting manifest.
fn dep_add(dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    #[derive(serde::Deserialize)]
    struct ManifestInput {
        id: String,
        version: String,
        kind: String,
        platforms: Vec<String>,
        #[serde(default)]
        capabilities: Vec<String>,
        #[serde(default = "default_min_abi")]
        min_agent_abi: String,
        #[serde(default = "default_min_server")]
        min_server: String,
    }
    fn default_min_abi() -> String { deps::DEP_ABI.to_string() }
    fn default_min_server() -> String { "0.1.0".to_string() }

    let manifest_path = dir.join("manifest.json");
    let payload_path = dir.join("payload");
    let input: ManifestInput = serde_json::from_slice(
        &std::fs::read(&manifest_path)
            .map_err(|e| format!("cannot read {}: {}", manifest_path.display(), e))?,
    )?;
    let plaintext = std::fs::read(&payload_path)
        .map_err(|e| format!("cannot read {}: {}", payload_path.display(), e))?;

    let depot = open_depot()?;
    let manifest = depot.add(
        &input.id,
        &input.version,
        &input.kind,
        input.platforms,
        input.capabilities,
        &input.min_agent_abi,
        &input.min_server,
        &plaintext,
        "cli:dep-add",
    )?;
    println!("{}", serde_json::to_string_pretty(&manifest)?);
    Ok(())
}

/// dep-bootstrap [src]: package the default depot packs (psrunner,
/// credpack, injectionpack, mediapack, persistpack) from the extensions
/// dir into the depot. Idempotent (same id@version is replaced in place).
fn dep_bootstrap(src: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let depot = open_depot()?;
    let outcomes = rcm::server::depot_build::build_default_depot(&depot, src)?;
    println!("{}", serde_json::to_string_pretty(&outcomes)?);
    Ok(())
}

/// dep-list: print every depot entry plus stats.
fn dep_list() -> Result<(), Box<dyn std::error::Error>> {
    let depot = open_depot()?;
    let out = serde_json::json!({
        "dep_abi": deps::DEP_ABI,
        "cipher": depot.cipher().as_str(),
        "signing_pubkey": depot.verifying_key_hex(),
        "stats": depot.stats(),
        "deps": depot.list(),
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// dep-info <id>: print every version of one dep.
fn dep_info(id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let depot = open_depot()?;
    let versions: Vec<deps::DepEntry> = depot
        .list()
        .into_iter()
        .filter(|e| e.manifest.id == id)
        .collect();
    if versions.is_empty() {
        return Err(format!("dep {} not found", id).into());
    }
    println!("{}", serde_json::to_string_pretty(&versions)?);
    Ok(())
}
