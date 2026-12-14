// src/api/routes/extensions.rs
//
// CRUD for `.rhai` script files in two directories:
//
// extensions (agent-side, pushed via ext:load):
// GET /api/extensions -> list names
// GET /api/extensions/:name -> read content
// PUT /api/extensions/:name -> create / overwrite
// DELETE /api/extensions/:name -> delete
//
// modules (server-side Rhai, run on session connect or via /api/hosts/:id/modules/:name):
// GET /api/modules/:name -> read content (list is still /api/modules in modules.rs)
// PUT /api/modules/:name -> create / overwrite
// DELETE /api/modules/:name -> delete

use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use std::sync::Arc;

use crate::api::middleware::OperatorInfo;
use crate::api::state::ApiContext;

// Script directories come from the typed config
// (server.extensions_dir / server.modules_dir, defaults ./extensions and ./modules).
fn ext_dir() -> &'static str { crate::config::config().server.extensions_dir.as_str() }
fn mod_dir() -> &'static str { crate::config::config().server.modules_dir.as_str() }

/// Upper bound on a single uploaded script (bytes).
const MAX_SCRIPT_BYTES: usize = 256 * 1024;

/// Parse-check a script body before accepting it. Empty bodies and scripts
/// that do not parse as Rhai are rejected so broken uploads fail here
/// instead of at task time.
fn script_body_error(content: &str) -> Option<String> {
    if content.trim().is_empty() {
        return Some("script body is empty".to_string());
    }
    if content.len() > MAX_SCRIPT_BYTES {
        return Some(format!("script exceeds {} byte limit", MAX_SCRIPT_BYTES));
    }
    if let Err(e) = rhai::Engine::new().compile(content) {
        return Some(format!("script does not parse: {}", e));
    }
    None
}

/// Reject names with path-traversal characters.
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn list_rhai_in(dir: &str) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![]; };
    let mut names: Vec<String> = rd
        .filter_map(|e| {
            let e = e.ok()?;
            if !e.file_type().ok()?.is_file() { return None; }
            let raw = e.file_name().into_string().ok()?;
            raw.ends_with(".rhai")
                .then(|| raw.trim_end_matches(".rhai").to_string())
        })
        .collect();
    names.sort();
    names
}

// ─────────────────────────────────────────────────────────────────────────────
// Extensions (/api/extensions[/:name])
// ─────────────────────────────────────────────────────────────────────────────

pub async fn list_extensions() -> impl IntoResponse {
    let names = tokio::task::spawn_blocking(|| list_rhai_in(ext_dir()))
        .await.unwrap_or_default();
    Json(serde_json::json!({ "extensions": names }))
}

pub async fn get_extension(Path(name): Path<String>) -> Response {
    get_script(ext_dir(), &name).await
}

#[derive(Deserialize)]
pub struct ScriptBody { pub content: String }

pub async fn put_extension(
    State(state): State<Arc<ApiContext>>,
    Extension(op): Extension<OperatorInfo>,
    Path(name): Path<String>,
    Json(body): Json<ScriptBody>,
) -> Response {
    write_script(&state, op, "extension", ext_dir(), &name, body.content).await
}

pub async fn delete_extension(
    State(state): State<Arc<ApiContext>>,
    Extension(op): Extension<OperatorInfo>,
    Path(name): Path<String>,
) -> Response {
    delete_script(&state, op, "extension", ext_dir(), &name).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Modules (/api/modules/:name)
// ─────────────────────────────────────────────────────────────────────────────

// Note: GET /api/modules (list) lives in modules.rs; we only add per-file CRUD.

pub async fn get_module(Path(name): Path<String>) -> Response {
    get_script(mod_dir(), &name).await
}

pub async fn put_module(
    State(state): State<Arc<ApiContext>>,
    Extension(op): Extension<OperatorInfo>,
    Path(name): Path<String>,
    Json(body): Json<ScriptBody>,
) -> Response {
    write_script(&state, op, "module", mod_dir(), &name, body.content).await
}

pub async fn delete_module(
    State(state): State<Arc<ApiContext>>,
    Extension(op): Extension<OperatorInfo>,
    Path(name): Path<String>,
) -> Response {
    delete_script(&state, op, "module", mod_dir(), &name).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared helpers
// ─────────────────────────────────────────────────────────────────────────────

async fn get_script(dir: &str, name: &str) -> Response {
    if !safe_name(name) {
        return (StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error":"invalid name"}))).into_response();
    }
    let path = format!("{}/{}.rhai", dir, name);
    match tokio::fs::read_to_string(&path).await {
        Ok(content) => Json(serde_json::json!({ "name": name, "content": content })).into_response(),
        Err(_)      => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn write_script(state: &Arc<ApiContext>, op: OperatorInfo, kind: &str, dir: &str, name: &str, content: String) -> Response {
    if !op.can_execute() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !safe_name(name) {
        return (StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error":"invalid name"}))).into_response();
    }
    if let Some(err) = script_body_error(&content) {
        return (StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"error": err}))).into_response();
    }
    let _ = tokio::fs::create_dir_all(dir).await;
    let path = format!("{}/{}.rhai", dir, name);
    match tokio::fs::write(&path, content.as_bytes()).await {
        Ok(_)  => {
            // Live code pushed to agents - audit the mutation.
            if let Ok(conn) = state.db.get() {
                let detail = format!("{} {} ({} bytes)", kind, name, content.len());
                crate::database::audit_log(&conn, op.id, &op.username, "script_write",
                    None, Some(&detail));
            }
            (StatusCode::OK,
                   Json(serde_json::json!({"saved": name}))).into_response()
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR,
                   Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

async fn delete_script(state: &Arc<ApiContext>, op: OperatorInfo, kind: &str, dir: &str, name: &str) -> Response {
    if !op.can_execute() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !safe_name(name) {
        return (StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error":"invalid name"}))).into_response();
    }
    let path = format!("{}/{}.rhai", dir, name);
    match tokio::fs::remove_file(&path).await {
        Ok(_)  => {
            if let Ok(conn) = state.db.get() {
                let detail = format!("{} {}", kind, name);
                crate::database::audit_log(&conn, op.id, &op.username, "script_delete",
                    None, Some(&detail));
            }
            StatusCode::NO_CONTENT.into_response()
        },
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Unit tests - safe_name validator
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod unit {
    use super::safe_name;

    #[test]
    fn accepts_plain_names() {
        for name in ["auto_persist", "recon", "a", "A-Z_09", "my-script-v2"] {
            assert!(safe_name(name), "expected safe: {}", name);
        }
    }

    #[test]
    fn rejects_empty() {
        assert!(!safe_name(""));
    }

    #[test]
    fn rejects_dot_dot() {
        for bad in ["..", "../etc/passwd", "foo/../bar", "..\\windows"] {
            assert!(!safe_name(bad), "expected unsafe: {}", bad);
        }
    }

    #[test]
    fn rejects_slashes() {
        assert!(!safe_name("sub/script"));
        assert!(!safe_name("sub\\script"));
    }

    #[test]
    fn rejects_null_byte() {
        assert!(!safe_name("foo\0bar"));
    }
}