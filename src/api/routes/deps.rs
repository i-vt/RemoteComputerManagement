// src/api/routes/deps.rs
//
// REST surface for the dependency depot (dep_abi 1.0.0, server half).
//
// Routes (all protected by the X-API-KEY middleware):
// GET /api/deps - index listing + signing pubkey
// GET /api/deps/:id - all versions of one dep
// POST /api/deps - multipart upload (field "file" plus
// text fields id, version, kind,
// platforms, capabilities,
// min_agent_abi, min_server);
// server hashes, encrypts, signs
// and stores; uploader audit-logged
// DELETE /api/deps/:id/:version - tombstone one version
// GET /api/sessions/:id/modules - merged dep view for a session
// (reported capabilities + cached
// deps + ledger events)
// POST /api/sessions/:id/deps/preload - {"ids":[..]} enqueue dep pushes
// POST /api/sessions/:id/deps/purge - {"ids":[..]} enqueue purge command
//
// Read routes accept any authenticated role; mutations require can_execute(),
// mirroring the iocs.rs pattern. Auth failures use the shared middleware's
// 401 {"error":"..."} shape; this file never handles auth itself.

use axum::{
    extract::{Multipart, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::api::middleware::OperatorInfo;
use crate::api::state::ApiContext;
use crate::database;
use crate::server::deps::{self, Depot};

// ── helpers ───────────────────────────────────────────────────────────────────

macro_rules! db {
    ($state:expr) => {
        match $state.db.get() {
            Ok(c)  => c,
            Err(_) => return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db pool exhausted"}))
            ).into_response(),
        }
    };
}

/// Fetch the process-wide depot or emit the shared 503 shape.
fn depot_or_503() -> Result<Arc<Depot>, Response> {
    deps::global().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "dependency depot not initialized"})),
        )
            .into_response()
    })
}

fn log_route_error(component: &str, message: &str, fields: serde_json::Value) {
    crate::logging::log(crate::logging::Level::Error,component, None, message, fields);
}

// ── DTO ───────────────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct DepEntryDto {
    id: String,
    version: String,
    sha256: String,
    size: u64,
    platforms: Vec<String>,
    min_agent_abi: String,
    min_server: String,
    capabilities: Vec<String>,
    kind: String,
    signature: String,
    deprecated: bool,
    added_at: String,
    added_by: String,
    cipher: String,
}

impl From<deps::DepEntry> for DepEntryDto {
    fn from(e: deps::DepEntry) -> Self {
        DepEntryDto {
            id: e.manifest.id,
            version: e.manifest.version,
            sha256: e.manifest.sha256,
            size: e.manifest.size,
            platforms: e.manifest.platforms,
            min_agent_abi: e.manifest.min_agent_abi,
            min_server: e.manifest.min_server,
            capabilities: e.manifest.capabilities,
            kind: e.manifest.kind,
            signature: e.manifest.signature,
            deprecated: e.deprecated,
            added_at: e.added_at,
            added_by: e.added_by,
            cipher: e.cipher,
        }
    }
}

#[derive(Deserialize)]
pub struct PreloadBody {
    pub ids: Vec<String>,
}

#[derive(Deserialize)]
pub struct PurgeBody {
    /// Empty or missing = purge every dep on the agent.
    #[serde(default)]
    pub ids: Vec<String>,
}

// ── depot CRUD ────────────────────────────────────────────────────────────────

/// GET /api/deps
pub async fn list_deps(State(_state): State<Arc<ApiContext>>) -> Response {
    let depot = match depot_or_503() {
        Ok(d) => d,
        Err(r) => return r,
    };
    let mut entries: Vec<DepEntryDto> = depot.list().into_iter().map(Into::into).collect();
    entries.sort_by(|a, b| a.id.cmp(&b.id).then(a.version.cmp(&b.version)));
    let stats = depot.stats();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "dep_abi": deps::DEP_ABI,
            "cipher": depot.cipher().as_str(),
            "signing_pubkey": depot.verifying_key_hex(),
            "stats": stats,
            "deps": entries,
        })),
    )
        .into_response()
}

/// GET /api/deps/:id
pub async fn get_dep(Path(id): Path<String>, State(_state): State<Arc<ApiContext>>) -> Response {
    let depot = match depot_or_503() {
        Ok(d) => d,
        Err(r) => return r,
    };
    let mut versions: Vec<DepEntryDto> = depot
        .list()
        .into_iter()
        .filter(|e| e.manifest.id == id)
        .map(Into::into)
        .collect();
    if versions.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": format!("dep {} not found", id)})),
        )
            .into_response();
    }
    versions.sort_by(|a, b| a.version.cmp(&b.version));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": id,
            "signing_pubkey": depot.verifying_key_hex(),
            "versions": versions,
        })),
    )
        .into_response()
}

/// POST /api/deps (multipart/form-data)
///
/// Parts: "file" (plaintext dep bytes) plus text fields id, version, kind,
/// platforms (comma-separated), capabilities (comma-separated, optional),
/// min_agent_abi (optional, default dep_abi floor), min_server (optional).
pub async fn upload_dep(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    mut multipart: Multipart,
) -> Response {
    if !operator.can_execute() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "Insufficient permissions"})),
        )
            .into_response();
    }
    let depot = match depot_or_503() {
        Ok(d) => d,
        Err(r) => return r,
    };

    let mut file_bytes: Option<Vec<u8>> = None;
    let mut fields: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": format!("multipart parse: {}", e)})),
                )
                    .into_response()
            }
        };
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            match field.bytes().await {
                Ok(b) => file_bytes = Some(b.to_vec()),
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": format!("file part: {}", e)})),
                    )
                        .into_response()
                }
            }
        } else if !name.is_empty() {
            match field.text().await {
                Ok(t) => {
                    fields.insert(name, t);
                }
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": format!("field {}: {}", name, e)})),
                    )
                        .into_response()
                }
            }
        }
    }

    let plaintext = match file_bytes {
        Some(b) if !b.is_empty() => b,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "multipart field \"file\" with the plaintext dep is required"})),
            )
                .into_response()
        }
    };
    let split_csv = |key: &str| -> Vec<String> {
        fields
            .get(key)
            .map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default()
    };
    let id = fields.get("id").cloned().unwrap_or_default();
    let version = fields.get("version").cloned().unwrap_or_default();
    let kind = fields.get("kind").cloned().unwrap_or_default();
    let platforms = split_csv("platforms");
    let capabilities = split_csv("capabilities");
    let min_agent_abi = fields
        .get("min_agent_abi")
        .cloned()
        .unwrap_or_else(|| deps::DEP_ABI.to_string());
    let min_server = fields
        .get("min_server")
        .cloned()
        .unwrap_or_else(|| "0.1.0".to_string());

    let result = depot.add(
        &id,
        &version,
        &kind,
        platforms,
        capabilities,
        &min_agent_abi,
        &min_server,
        &plaintext,
        &operator.username,
    );
    match result {
        Ok(manifest) => {
            let conn = db!(state);
            database::audit_log(
                &conn,
                operator.id,
                &operator.username,
                "dep_add",
                None,
                Some(&format!("{}@{} ({} bytes, kind {})", manifest.id, manifest.version, manifest.size, manifest.kind)),
            );
            (StatusCode::CREATED, Json(serde_json::json!(manifest))).into_response()
        }
        Err(e) => {
            log_route_error(
                "deps.upload",
                "dep upload failed",
                serde_json::json!({"id": id, "version": version, "error": e}),
            );
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": e})),
            )
                .into_response()
        }
    }
}

/// DELETE /api/deps/:id/:version (tombstone; blob and entry stay for audit)
pub async fn deprecate_dep(
    Path((id, version)): Path<(String, String)>,
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
) -> Response {
    if !operator.can_execute() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "Insufficient permissions"})),
        )
            .into_response();
    }
    let depot = match depot_or_503() {
        Ok(d) => d,
        Err(r) => return r,
    };
    match depot.deprecate(&id, &version) {
        Ok(()) => {
            let conn = db!(state);
            database::audit_log(
                &conn,
                operator.id,
                &operator.username,
                "dep_deprecate",
                None,
                Some(&format!("{}@{}", id, version)),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({"deprecated": format!("{}@{}", id, version)})),
            )
                .into_response()
        }
        Err(e) => {
            log_route_error(
                "deps.deprecate",
                "dep deprecate failed",
                serde_json::json!({"id": id, "version": version, "error": e}),
            );
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": e})),
            )
                .into_response()
        }
    }
}

// ── session dep views and actions ─────────────────────────────────────────────

/// GET /api/sessions/:id/modules - merged dep view: what the agent reported
/// at check-in (capabilities + cached deps) plus every ledger event.
pub async fn session_modules(
    Path(session_id): Path<u32>,
    State(state): State<Arc<ApiContext>>,
) -> Response {
    let live = state.sessions.get(&session_id).map(|s| {
        serde_json::json!({
            "online": true,
            "dep_abi": s.dep_abi,
            "platform": s.platform,
            "capabilities": s.capabilities,
            "cached_deps": s.cached_deps,
        })
    });
    let conn = db!(state);
    let ledger = database::list_session_dep_events(&conn, session_id);
    match live {
        Some(live) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "session_id": session_id,
                "live": live,
                "ledger": ledger,
            })),
        )
            .into_response(),
        None => (
            StatusCode::OK,
            Json(serde_json::json!({
                "session_id": session_id,
                "live": null,
                "ledger": ledger,
            })),
        )
            .into_response(),
    }
}

/// POST /api/sessions/:id/deps/preload {"ids":[..]} - resolve each id against
/// the session's reported abi/platform and enqueue grant + blob staging.
pub async fn preload_deps(
    Path(session_id): Path<u32>,
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Json(body): Json<PreloadBody>,
) -> Response {
    if !operator.can_execute() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "Insufficient permissions"})),
        )
            .into_response();
    }
    let depot = match depot_or_503() {
        Ok(d) => d,
        Err(r) => return r,
    };
    if !state.sessions.contains_key(&session_id) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "Session not found"})),
        )
            .into_response();
    }
    let (abi, platform) = {
        let s = state.sessions.get(&session_id).expect("checked above");
        (s.dep_abi.clone(), s.platform.clone())
    };

    let mut enqueued: Vec<String> = Vec::new();
    let mut skipped: Vec<serde_json::Value> = Vec::new();
    for item in &body.ids {
        let (id, version) = match item.split_once('@') {
            Some((i, v)) => (i.to_string(), Some(v.to_string())),
            None => (item.clone(), None),
        };
        match depot.resolve_id(&id, version.as_deref(), &abi, &platform) {
            Ok(entry) => {
                match deps::push_dep_to_session(
                    &depot,
                    &state.sessions,
                    &state.db,
                    session_id,
                    &entry,
                    "preload",
                ) {
                    Ok(()) => enqueued.push(format!("{}@{}", entry.manifest.id, entry.manifest.version)),
                    Err(e) => skipped.push(serde_json::json!({"id": item, "reason": e})),
                }
            }
            Err(e) => skipped.push(serde_json::json!({"id": item, "reason": e})),
        }
    }

    let conn = db!(state);
    database::audit_log(
        &conn,
        operator.id,
        &operator.username,
        "dep_preload",
        Some(session_id),
        Some(&format!("enqueued {:?}, skipped {}", enqueued, skipped.len())),
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({"enqueued": enqueued, "skipped": skipped})),
    )
        .into_response()
}

/// POST /api/sessions/:id/deps/purge {"ids":[..]} - enqueue F1 "dep_purge"
/// commands (one per id; an empty id list sends "dep_purge all").
pub async fn purge_deps(
    Path(session_id): Path<u32>,
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    body: Option<Json<PurgeBody>>,
) -> Response {
    if !operator.can_execute() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "Insufficient permissions"})),
        )
            .into_response();
    }
    let ids = body.map(|b| b.0.ids).unwrap_or_default();
    let tx = match state.sessions.get(&session_id) {
        Some(s) => s.tx.clone(),
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "Session not found"})),
            )
                .into_response()
        }
    };
    // F1 wire: "dep_purge <id>" per id, or "dep_purge all" for everything.
    let cmds: Vec<String> = if ids.is_empty() {
        vec!["dep_purge all".to_string()]
    } else {
        let mut v = Vec::with_capacity(ids.len());
        for id in &ids {
            if deps::validate_dep_component(id).is_err() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": format!("invalid dep id: {}", id)})),
                )
                    .into_response();
            }
            v.push(format!("dep_purge {}", id));
        }
        v
    };
    for cmd in cmds {
        if !crate::common::try_send_session_command(session_id, &tx, cmd, None) {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "session command queue rejected command"})),
            )
                .into_response();
        }
    }
    let conn = db!(state);
    for id in &ids {
        let _ = database::record_dep_event(&conn, session_id, id, "", None, "purge");
    }
    if ids.is_empty() {
        let _ = database::record_dep_event(&conn, session_id, "*", "", None, "purge");
    }
    database::audit_log(
        &conn,
        operator.id,
        &operator.username,
        "dep_purge",
        Some(session_id),
        Some(&format!("ids {:?}", ids)),
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({"purge_enqueued": true, "ids": ids})),
    )
        .into_response()
}
