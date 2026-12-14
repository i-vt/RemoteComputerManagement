// src/api/routes/builds.rs - persistent build registry API.
//
// Backed by data/builds/builds.jsonl (see builds_registry.rs). Unlike the
// in-memory /api/builder/jobs list, these records survive server restarts.
//
// GET /api/builds -> [BuildRecord] newest-first (any role)
// GET /api/builds/:id/download -> streams the recorded artifact
// (operator+ with execute permission)
// DELETE /api/builds/:id -> tombstones the record (operator+)

use axum::{
    body::StreamBody,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    Json, Extension,
};
use std::sync::Arc;

use crate::api::state::ApiContext;
use crate::api::middleware::OperatorInfo;
use crate::builds_registry as registry;

/// The registry is CWD-relative, matching dist/payload_links.json and the
/// build_keys sqlite DB (c2_audit.db).
fn registry_root() -> std::path::PathBuf {
    std::path::PathBuf::from(".")
}

/// GET /api/builds - list every recorded build, newest-first.
pub async fn list_builds(
    State(_state): State<Arc<ApiContext>>,
    Extension(_op): Extension<OperatorInfo>,
) -> Response {
    (StatusCode::OK, Json(registry::read_records(&registry_root()))).into_response()
}

/// GET /api/builds/:id/download - stream the artifact recorded for a build.
///
/// The JS side uses fetch()+blob so the X-API-KEY header is sent; direct
/// browser navigation cannot authenticate (same convention as
/// /api/builder/jobs/:id/download).
pub async fn download_build(
    State(_state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(build_id): Path<String>,
) -> Response {
    // Compiled agents/shellcode are payloads - operator+ only.
    if !operator.can_execute() {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "Insufficient permissions"}))).into_response();
    }
    if !registry::valid_build_id(&build_id) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Invalid build id"}))).into_response();
    }
    let rec = registry::read_records(&registry_root())
        .into_iter()
        .find(|r| r.build_id == build_id);
    let Some(rec) = rec else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "Build not found"}))).into_response();
    };
    let Some(exe_path) = rec.exe_path else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "No artifact recorded for this build"}))).into_response();
    };

    // Path-traversal defense: the JSONL is server-written, but a tampered
    // registry line must not turn this route into an arbitrary file read.
    // The recorded path must resolve to a file UNDER the server root.
    let Some(full) = resolve_artifact_path(std::path::Path::new(&exe_path)) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "Artifact not found on disk"}))).into_response();
    };

    let file_name = full
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "agent".into());
    let safe_name: String = file_name.chars()
        .filter(|c| c.is_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect();

    match tokio::fs::File::open(&full).await {
        Ok(file) => {
            let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
            // StreamBody (http-body 0.4) streams without buffering the whole
            // artifact in RAM; same pattern as downloads::serve_download.
            let stream = tokio_util::io::ReaderStream::new(file);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", safe_name)),
                    (header::CONTENT_LENGTH, len.to_string()),
                ],
                StreamBody::new(stream),
            ).into_response()
        }
        Err(_) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "Artifact not found on disk"}))).into_response(),
    }
}

/// DELETE /api/builds/:id - tombstone the registry record. The artifact
/// file itself is left on disk (other records/links may reference it).
pub async fn delete_build(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(build_id): Path<String>,
) -> Response {
    if !operator.can_execute() {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "Insufficient permissions"}))).into_response();
    }
    if !registry::valid_build_id(&build_id) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Invalid build id"}))).into_response();
    }
    match registry::tombstone_record(&registry_root(), &build_id, &operator.username) {
        Ok(true) => {
            if let Ok(conn) = state.db.get() {
                crate::database::audit_log(
                    &conn, operator.id, &operator.username, "build_record_delete", None,
                    Some(&format!("build_id={}", build_id)),
                );
            }
            (StatusCode::OK, Json(serde_json::json!({"ok": true, "build_id": build_id}))).into_response()
        }
        Ok(false) =>
            (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "Build not found"}))).into_response(),
        Err(e) =>
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": format!("Registry write failed: {}", e)}))).into_response(),
    }
}

/// Canonicalize the recorded artifact path and confirm it stays under the
/// server working directory (same root the builder writes dist/ into).
/// Returns None when the path escapes the root or does not exist.
pub fn resolve_artifact_path(exe_path: &std::path::Path) -> Option<std::path::PathBuf> {
    let canon_root = std::path::Path::new(".").canonicalize().ok()?;
    let canon_full = exe_path.canonicalize().ok()?;
    if canon_full.is_file() && canon_full.starts_with(&canon_root) {
        Some(canon_full)
    } else {
        None
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_artifact_rejects_missing_and_outside() {
        // Nonexistent path -> None.
        assert!(resolve_artifact_path(std::path::Path::new("dist/definitely-not-here.exe")).is_none());
        // Absolute path outside the server root -> None.
        assert!(resolve_artifact_path(std::path::Path::new("/etc/hostname")).is_none());
    }

    #[test]
    fn resolve_artifact_accepts_file_under_root() {
        let dir = std::path::Path::new(".");
        let name = format!("builds-test-{}.bin", uuid::Uuid::new_v4());
        let p = dir.join(&name);
        std::fs::write(&p, b"payload").unwrap();
        let resolved = resolve_artifact_path(&p);
        let _ = std::fs::remove_file(&p);
        assert!(resolved.is_some());
        assert!(resolved.unwrap().ends_with(&name));
    }
}
