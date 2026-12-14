// src/api/routes/toolpacks.rs
//
// Arsenal toolpack registry (server half). A toolpack is a deployable tool
// bundle (exe/script/pyvenv/wordlist) stored on the panel and pushed to
// agents on demand - the "all tools, any agent" half of the AD-testing
// arsenal. Payloads are opaque bytes (callers may pre-encrypt E2E; the
// server stores and relays without inspecting).
//
// Routes (X-API-KEY middleware):
// GET /api/toolpacks - index (name/ver/size/sha256/kind)
// GET /api/toolpacks/:name/:version - raw bytes (agent pull / download)
// POST /api/toolpacks - chunked JSON upload, 8MB slices
// DELETE /api/toolpacks/:name/:version - remove
//
// Storage: <data_dir>/toolpacks/ flat dir + index.json. Chunks are staged in
// <data_dir>/toolpacks/.staging/<uuid>/ and assembled on the last chunk.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::api::middleware::OperatorInfo;
use crate::api::state::ApiContext;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ToolpackMeta {
    pub name: String,
    pub version: String,
    pub kind: String,     // exe | script | pyvenv | wordlist | dll | data
    pub platform: String, // linux | windows | any
    pub entry: String,    // primary file inside the tpk (relative)
    pub size: u64,
    pub sha256: String,
    pub encrypted: bool,  // E2E pre-encrypted payload (server cannot read it)
    pub uploaded_by: String,
    pub uploaded_at: String,
}

fn tp_dir() -> std::path::PathBuf {
    if let Ok(d) = std::env::var("RCM_TOOLPACK_DIR") { return std::path::PathBuf::from(d); }
    // default: alongside the depot
    let base = std::env::var("RCM_DEPOT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/srv/rcm"));
    base.join("toolpacks")
}

fn index_path() -> std::path::PathBuf { tp_dir().join("index.json") }

fn load_index() -> Vec<ToolpackMeta> {
    std::fs::read_to_string(index_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_index(v: &[ToolpackMeta]) -> Result<(), String> {
    std::fs::create_dir_all(tp_dir()).map_err(|e| e.to_string())?;
    std::fs::write(index_path(), serde_json::to_string_pretty(v).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

fn tpk_file(name: &str, version: &str) -> std::path::PathBuf {
    let safe = |s: &str| s.chars().map(|c| if c.is_alphanumeric() || c=='.' || c=='_' || c=='-' { c } else { '_' }).collect::<String>();
    tp_dir().join(format!("{}__{}.tpk", safe(name), safe(version)))
}

pub async fn list(
    State(_state): State<Arc<ApiContext>>,
    Extension(op): Extension<OperatorInfo>,
) -> Response {
    if op.role.is_empty() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"auth"}))).into_response();
    }
    (StatusCode::OK, Json(serde_json::json!({"toolpacks": load_index()}))).into_response()
}

pub async fn get(
    State(_state): State<Arc<ApiContext>>,
    Extension(op): Extension<OperatorInfo>,
    Path((name, version)): Path<(String, String)>,
) -> Response {
    if op.role.is_empty() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"auth"}))).into_response();
    }
    let f = tpk_file(&name, &version);
    match std::fs::read(&f) {
        Ok(bytes) => (
            StatusCode::OK,
            [("content-type", "application/octet-stream")],
            bytes,
        ).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"not found"}))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct TpUpload {
    pub name: String,
    pub version: String,
    pub kind: String,
    pub platform: String,
    pub entry: String,
    pub encrypted: bool,
    pub total_chunks: u32,
    pub chunk_idx: u32,
    pub batch_ts: String,
    pub data_b64: String,
}

pub async fn upload(
    State(_state): State<Arc<ApiContext>>,
    Extension(op): Extension<OperatorInfo>,
    Json(p): Json<TpUpload>,
) -> Response {
    if !op.can_execute() {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error":"Insufficient permissions"}))).into_response();
    }
    let dir = tp_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"mkdir failed"}))).into_response();
    }
    let data = match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &p.data_b64) {
        Ok(d) => d,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"bad b64"}))).into_response(),
    };
    let staging = dir.join(".staging").join(format!("{}_{}", sanitize(&p.name), p.batch_ts));
    let part = staging.join(format!("part_{:05}", p.chunk_idx));
    if std::fs::create_dir_all(&staging).is_err() || std::fs::write(&part, &data).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"stage write failed"}))).into_response();
    }
    let done = (p.chunk_idx + 1) >= p.total_chunks;
    if !done {
        return (StatusCode::OK, Json(serde_json::json!({
            "status":"chunk_staged","chunk_idx":p.chunk_idx,"total_chunks":p.total_chunks}))).into_response();
    }
    // assemble
    let mut payload = Vec::new();
    for i in 0..p.total_chunks {
        match std::fs::read(staging.join(format!("part_{:05}", i))) {
            Ok(b) => payload.extend_from_slice(&b),
            Err(_) => {
                let _ = std::fs::remove_dir_all(&staging);
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"missing chunk"}))).into_response();
            }
        }
    }
    let _ = std::fs::remove_dir_all(&staging);
    let sha = sha256_hex(&payload);
    let final_path = tpk_file(&p.name, &p.version);
    if std::fs::write(&final_path, &payload).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"store failed"}))).into_response();
    }
    let mut idx = load_index();
    idx.retain(|m| !(m.name == p.name && m.version == p.version));
    idx.push(ToolpackMeta {
        name: p.name.clone(),
        version: p.version.clone(),
        kind: p.kind.clone(),
        platform: p.platform.clone(),
        entry: p.entry.clone(),
        size: payload.len() as u64,
        sha256: sha.clone(),
        encrypted: p.encrypted,
        uploaded_by: op.username.clone(),
        uploaded_at: chrono::Utc::now().to_rfc3339(),
    });
    if save_index(&idx).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"index failed"}))).into_response();
    }
    (StatusCode::OK, Json(serde_json::json!({
        "status":"stored","name":p.name,"version":p.version,"sha256":sha,"size":payload.len()}))).into_response()
}

pub async fn delete(
    State(_state): State<Arc<ApiContext>>,
    Extension(op): Extension<OperatorInfo>,
    Path((name, version)): Path<(String, String)>,
) -> Response {
    if !op.can_execute() {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error":"Insufficient permissions"}))).into_response();
    }
    let _ = std::fs::remove_file(tpk_file(&name, &version));
    let mut idx = load_index();
    idx.retain(|m| !(m.name == name && m.version == version));
    let _ = save_index(&idx);
    (StatusCode::OK, Json(serde_json::json!({"status":"deleted"}))).into_response()
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_alphanumeric() || c=='.' || c=='_' || c=='-' { c } else { '_' }).collect()
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{:02x}", x)).collect()
}
