// src/api/routes/media.rs
//
// BLUF: REST surface for the non-HVNC fast-channel media streams.
//
// POST /api/sessions/:id/media/start {"stream":"audio"|"screen"}
// POST /api/sessions/:id/media/stop {"stream":"audio"|"screen"}
// GET /api/sessions/:id/media/status registry snapshot
// GET /api/sessions/:id/media/screen/stream latest screen frame JPEG
// GET /api/sessions/:id/media/audio/chunks?limit=N buffered PCM (b64)
//
// Start seeds a fast-channel ticket exactly like hvnc:start, then queues
// the media command; the producer thread on the agent picks whichever
// flow is live and drops frames otherwise.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;

use crate::api::middleware::OperatorInfo;
use crate::api::state::ApiContext;
use crate::database;
use crate::server::fastchan;
use crate::server::media as reg;

#[derive(Deserialize)]
pub struct MediaRequest {
    pub stream: String,
}

fn audit(state: &ApiContext, op: &OperatorInfo, action: &str, id: u32, detail: &str) {
    if let Ok(conn) = state.db.get() {
        database::audit_log(&conn, op.id, &op.username, action, Some(id), Some(detail));
    }
}

fn queue_fire_and_forget(state: &ApiContext, id: u32, command: String) {
    if let Some(tx) = state.sessions.get(&id).map(|s| s.tx.clone()) {
        let _ = crate::common::try_send_session_command(id, &tx, command, None);
    }
}

fn parse_stream(s: &str) -> Result<&'static str, Response> {
    match s {
        "audio" => Ok("audio"),
        "screen" => Ok("screen"),
        _ => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "stream must be \"audio\" or \"screen\""})),
        )
            .into_response()),
    }
}

pub async fn media_start(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(req): Json<MediaRequest>,
) -> Response {
    if operator.is_viewer() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "viewer role cannot control media"})),
        )
            .into_response();
    }
    let stream = match parse_stream(&req.stream) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !state.sessions.contains_key(&id) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "Session ID not found"})),
        )
            .into_response();
    }
    audit(&state, &operator, "media_start", id, stream);
    // Same seeding as hvnc:start: ticket + fastchan:setup, then the
    // producer command. No-op when the feature is disabled.
    if let Some(setup) = fastchan::issue_ticket(id) {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        let payload = BASE64.encode(setup.to_string().as_bytes());
        queue_fire_and_forget(&state, id, format!("fastchan:setup {}", payload));
    }
    queue_fire_and_forget(&state, id, format!("media:start {}", stream));
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "queued", "session_id": id, "stream": stream })),
    )
        .into_response()
}

pub async fn media_stop(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(req): Json<MediaRequest>,
) -> Response {
    if operator.is_viewer() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "viewer role cannot control media"})),
        )
            .into_response();
    }
    let stream = match parse_stream(&req.stream) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !state.sessions.contains_key(&id) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "Session ID not found"})),
        )
            .into_response();
    }
    audit(&state, &operator, "media_stop", id, stream);
    queue_fire_and_forget(&state, id, format!("media:stop {}", stream));
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "queued", "session_id": id, "stream": stream })),
    )
        .into_response()
}

pub async fn media_status(
    State(_state): State<Arc<ApiContext>>,
    Path(id): Path<u32>,
) -> Response {
    Json(reg::status_json(id)).into_response()
}

pub async fn media_screen_stream(
    State(_state): State<Arc<ApiContext>>,
    Path(id): Path<u32>,
) -> Response {
    match reg::latest_screen(id) {
        Some((_meta, jpeg)) => (
            [(axum::http::header::CONTENT_TYPE, "image/jpeg")],
            jpeg.as_ref().clone(),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "no screen frame buffered for this session"})),
        )
            .into_response(),
    }
}

pub async fn media_audio_chunks(
    State(_state): State<Arc<ApiContext>>,
    Path(id): Path<u32>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let limit: usize = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    Json(reg::audio_chunks_json(id, limit)).into_response()
}
