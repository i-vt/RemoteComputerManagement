//! Ticket vault: server-side store for Kerberos material (ccache/kirbi).
//! Immutability (E11/SOW-3.6) is structural: there is no update operation;
//! every fetch returns the stored bytes verbatim, and consumers work on
//! copies (bridge wrappers stage working ccaches in private files).

use axum::extract::{Path, State};
use axum::Extension;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::api::state::ApiContext;
use crate::api::middleware::OperatorInfo;
use crate::database;

#[derive(Debug, Deserialize)]
pub struct TicketImport {
    pub principal: String,
    pub realm: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub etype: Option<i32>,
    #[serde(default)]
    pub key_hex: Option<String>,
    /// base64 ccache blob (single-credential cache v4)
    #[serde(default)]
    pub ccache_b64: Option<String>,
    /// base64 KRB-CRED (kirbi) blob
    #[serde(default)]
    pub kirbi_b64: Option<String>,
    /// source label for the audit trail (e.g. "kerb_gettgt:session117")
    #[serde(default)]
    pub source: Option<String>,
    /// unix-seconds expiry hint (informational)
    #[serde(default)]
    pub expires: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct TicketMeta {
    pub id: i64,
    pub principal: String,
    pub realm: String,
    pub server: String,
    pub etype: Option<i32>,
    pub key_hex: Option<String>,
    pub has_ccache: bool,
    pub has_kirbi: bool,
    pub source: Option<String>,
    pub expires: Option<i64>,
    pub created_at: String,
    pub checkouts: i64,
}

fn b64d(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .map_err(|e| e.to_string())
}

pub async fn import(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Json(payload): Json<TicketImport>,
) -> Response {
    if !operator.can_execute() {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "Insufficient permissions"}))).into_response();
    }
    if payload.principal.is_empty() || payload.realm.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "principal and realm are required"}))).into_response();
    }
    let ccache = match payload.ccache_b64.as_deref() {
        Some(s) if !s.is_empty() => match b64d(s) { Ok(b) => Some(b), Err(e) =>
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": format!("ccache_b64: {}", e)}))).into_response() },
        _ => None,
    };
    let kirbi = match payload.kirbi_b64.as_deref() {
        Some(s) if !s.is_empty() => match b64d(s) { Ok(b) => Some(b), Err(e) =>
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": format!("kirbi_b64: {}", e)}))).into_response() },
        _ => None,
    };
    if ccache.is_none() && kirbi.is_none() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "ccache_b64 or kirbi_b64 required"}))).into_response();
    }
    if ccache.as_ref().map(|b| b.len()).unwrap_or(0) > 4 * 1024 * 1024
        || kirbi.as_ref().map(|b| b.len()).unwrap_or(0) > 4 * 1024 * 1024 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "blob too large (4MB cap)"}))).into_response();
    }

    let conn = match state.db.get() {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    match database::ticket_import(
        &conn, &payload.principal, &payload.realm, &payload.server,
        payload.etype, payload.key_hex.as_deref(), ccache.as_deref(), kirbi.as_deref(),
        payload.source.as_deref(), payload.expires, &operator.username,
    ) {
        Ok(id) => {
            database::audit_log(&conn, operator.id, &operator.username, "ticket_import", None,
                Some(&format!("{}@{} -> {}", payload.principal, payload.realm, payload.server)));
            (StatusCode::OK, Json(serde_json::json!({"status": "stored", "id": id}))).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn list(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
) -> Response {
    let conn = match state.db.get() {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    match database::ticket_list(&conn) {
        Ok(rows) => (StatusCode::OK, Json(rows)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

/// Fetch a stored blob. kind = "ccache" | "kirbi". Immutable read: bytes are
/// returned verbatim and a checkout counter is bumped for audit.
pub async fn get_blob(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path((id, kind)): Path<(i64, String)>,
) -> Response {
    if kind != "ccache" && kind != "kirbi" {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "kind must be ccache|kirbi"}))).into_response();
    }
    let conn = match state.db.get() {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    match database::ticket_get_blob(&conn, id, &kind) {
        Ok(Some((blob, principal))) => {
            let _ = database::ticket_checkout(&conn, id);
            database::audit_log(&conn, operator.id, &operator.username, "ticket_checkout", None,
                Some(&format!("{} #{} ({})", principal, id, kind)));
            let cd = format!("attachment; filename=\"ticket_{}.{}\"", id, kind);
            (StatusCode::OK, [
                (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
                (axum::http::header::CONTENT_DISPOSITION, cd.as_str()),
            ], blob).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "not found"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

pub async fn delete(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<i64>,
) -> Response {
    if !operator.can_execute() {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "Insufficient permissions"}))).into_response();
    }
    let conn = match state.db.get() {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    };
    match database::ticket_delete(&conn, id) {
        Ok(true) => {
            database::audit_log(&conn, operator.id, &operator.username, "ticket_delete", None, Some(&format!("#{}", id)));
            (StatusCode::OK, Json(serde_json::json!({"status": "deleted", "id": id}))).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "not found"}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}
