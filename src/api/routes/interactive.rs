// src/api/routes/interactive.rs
//
// Interactive-access routes: PTY shell sessions, live screen streams and
// remote input injection. The panel talks to these with the same
// X-API-KEY header as every other route; live data leaves as chunked
// NDJSON (browser fetch + ReadableStream), commands ride the normal
// per-session task channel to the agent.
//
// POST /api/sessions/:id/pty open a PTY session
// GET /api/sessions/:id/pty list PTY sessions
// GET /api/sessions/:id/pty?stream=1&id=. live output (chunked NDJSON)
// POST /api/sessions/:id/pty/:pty/write send input bytes
// POST /api/sessions/:id/pty/:pty/resize resize the console
// POST /api/sessions/:id/pty/:pty/close terminate the session
// GET /api/sessions/:id/screen list streams
// GET /api/sessions/:id/screen?stream=1&id=. live frames (chunked NDJSON)
// POST /api/sessions/:id/screen/start start a stream
// POST /api/sessions/:id/screen/stop stop one/all streams
// POST /api/sessions/:id/input/mouse inject one mouse event
// POST /api/sessions/:id/input/key inject one key/text event

use axum::{
    body::StreamBody,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::oneshot;

use crate::agent::input::InputEvent;
use crate::api::middleware::OperatorInfo;
use crate::api::state::ApiContext;
use crate::common::try_send_session_command;
use crate::database;
use crate::server::interactive as hub;

// ── Shared helpers ─────────────────────────────────────────────────────

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

/// Session/PTY/stream ids are embedded in pipe-delimited agent commands;
/// a strict alphabet blocks command smuggling through the id slot.
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Queue a command to a session and await the request id it was sent
/// with. Same shape as hosts::send_command (30s callback timeout).
async fn queue_command(state: &ApiContext, sess: u32, command: String) -> Result<u64, Response> {
    let tx = state.sessions.get(&sess).map(|s| s.tx.clone());
    let Some(tx) = tx else {
        return Err(json_err(StatusCode::NOT_FOUND, "Session ID not found"));
    };
    let (cb_tx, cb_rx) = oneshot::channel::<u64>();
    if !try_send_session_command(sess, &tx, command, Some(cb_tx)) {
        return Err(json_err(StatusCode::SERVICE_UNAVAILABLE, "Session command queue is full or closed"));
    }
    match tokio::time::timeout(std::time::Duration::from_secs(30), cb_rx).await {
        Ok(Ok(req_id)) => Ok(req_id),
        Ok(Err(_)) => Err(json_err(StatusCode::INTERNAL_SERVER_ERROR, "Callback dropped")),
        Err(_) => Err(json_err(StatusCode::GATEWAY_TIMEOUT, "Command callback timed out (30s)")),
    }
}

/// Fire-and-forget variant for high-frequency commands (PTY writes,
/// input events): no request-id callback, no per-command history row
/// worth waiting on.
fn push_command(state: &ApiContext, sess: u32, command: String) -> Result<(), Response> {
    let tx = state.sessions.get(&sess).map(|s| s.tx.clone());
    let Some(tx) = tx else {
        return Err(json_err(StatusCode::NOT_FOUND, "Session ID not found"));
    };
    if !try_send_session_command(sess, &tx, command, None) {
        return Err(json_err(StatusCode::SERVICE_UNAVAILABLE, "Session command queue is full or closed"));
    }
    Ok(())
}

/// Poll the results map for a command ack (browse_files pattern).
async fn await_result(
    state: &ApiContext,
    sess: u32,
    req_id: u64,
    timeout: std::time::Duration,
) -> Option<crate::common::CommandResponse> {
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() > timeout {
            return None;
        }
        {
            let results = state.results.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = results.get(&(sess, req_id)) {
                return Some(entry.response.clone());
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

fn audit(state: &ApiContext, operator: &OperatorInfo, action: &str, sess: u32, detail: &str) {
    if let Ok(conn) = state.db.get() {
        database::audit_log(&conn, operator.id, &operator.username, action, Some(sess), Some(detail));
    }
}

// ── PTY sessions ───────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct PtyOpenRequest {
    /// "cmd" or "powershell" (default), or a custom single-token binary.
    pub shell: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}

/// POST /api/sessions/:id/pty
pub async fn open_pty(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(payload): Json<PtyOpenRequest>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot open PTY sessions");
    }

    let shell = payload.shell.unwrap_or_else(|| "powershell".to_string());
    // The shell token is embedded in the agent command line; whitespace
    // or pipe characters would corrupt framing.
    if shell.is_empty() || shell.len() > 128
        || shell.chars().any(|c| c.is_whitespace() || c == '|')
    {
        return json_err(StatusCode::BAD_REQUEST, "Invalid shell token");
    }
    let cols = payload.cols.unwrap_or(120).clamp(16, 512);
    let rows = payload.rows.unwrap_or(30).clamp(8, 256);

    let pty_id = uuid::Uuid::new_v4().simple().to_string();

    if let Err(e) = hub::lock_hub().register_pty(id, &pty_id, &shell, cols, rows) {
        return json_err(StatusCode::CONFLICT, &e);
    }

    audit(&state, &operator, "pty_open", id, &format!("{} {} {}x{}", pty_id, shell, cols, rows));

    let command = format!("shell:pty_open {} {} {} {}", pty_id, shell, cols, rows);
    let req_id = match queue_command(&state, id, command).await {
        Ok(r) => r,
        Err(resp) => {
            hub::lock_hub().remove_pty(id, &pty_id);
            return resp;
        }
    };

    // Wait for the agent's ack (PTY_OPENED or an error string) so the
    // panel learns immediately when a non-Windows agent rejected it.
    match await_result(&state, id, req_id, std::time::Duration::from_secs(15)).await {
        Some(resp) if !resp.error.is_empty() => {
            hub::lock_hub().remove_pty(id, &pty_id);
            json_err(StatusCode::BAD_GATEWAY, &format!("agent: {}", resp.error))
        }
        Some(resp) if resp.output.starts_with("PTY_OPENED|") => {
            (StatusCode::OK, Json(serde_json::json!({
                "status": "open",
                "pty_id": pty_id,
                "shell": shell,
                "cols": cols,
                "rows": rows,
            }))).into_response()
        }
        Some(resp) => {
            hub::lock_hub().remove_pty(id, &pty_id);
            let _ = push_command(&state, id, format!("shell:pty_close {}", pty_id));
            json_err(StatusCode::BAD_GATEWAY, &format!("unexpected agent ack: {}", resp.output))
        }
        None => {
            // The agent may still open it late; retract best-effort so no
            // orphaned console session lingers on the target.
            hub::lock_hub().remove_pty(id, &pty_id);
            let _ = push_command(&state, id, format!("shell:pty_close {}", pty_id));
            json_err(StatusCode::GATEWAY_TIMEOUT, "Agent did not acknowledge pty open (15s)")
        }
    }
}

#[derive(Deserialize)]
pub struct PtyStreamQuery {
    pub stream: Option<String>,
    pub id: Option<String>,
}

/// GET /api/sessions/:id/pty - list, or live output when ?stream=1&id=.
/// Read-only: viewers may attach (matches the read-only GET convention).
pub async fn list_or_stream_pty(
    State(_state): State<Arc<ApiContext>>,
    Path(id): Path<u32>,
    Query(q): Query<PtyStreamQuery>,
) -> Response {
    if q.stream.as_deref() != Some("1") {
        let list = hub::lock_hub().list_ptys(id);
        return Json(list).into_response();
    }
    let Some(pty_id) = q.id.filter(|p| valid_id(p)) else {
        return json_err(StatusCode::BAD_REQUEST, "Missing or invalid pty id");
    };
    let Some(rx) = hub::lock_hub().subscribe_pty(id, &pty_id) else {
        return json_err(StatusCode::NOT_FOUND, "PTY session not found");
    };

    // NDJSON over chunked HTTP: one JSON event per line. The stream ends
    // after an exit event or when the session drops out of the hub.
    let stream = futures::stream::unfold(Some(rx), |state| async move {
        let mut rx = state?;
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let done = matches!(ev, hub::PtyEvent::Exited(_));
                    let line = format!("{}\n", hub::pty_event_line(&ev));
                    let next = if done { None } else { Some(rx) };
                    return Some((Ok::<String, std::io::Error>(line), next));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/x-ndjson"),
            (axum::http::header::CACHE_CONTROL, "no-cache"),
        ],
        StreamBody::new(stream),
    ).into_response()
}

/// POST /api/sessions/:id/pty/:pty/write
pub async fn pty_write(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path((id, pty_id)): Path<(u32, String)>,
    Json(payload): Json<serde_json::Value>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot write to PTY sessions");
    }
    if !valid_id(&pty_id) {
        return json_err(StatusCode::BAD_REQUEST, "Invalid pty id");
    }
    let Some(data_b64) = payload.get("data_b64").and_then(|v| v.as_str()) else {
        return json_err(StatusCode::BAD_REQUEST, "Missing data_b64");
    };
    if data_b64.len() > 256 * 1024
        || !crate::api::routes::hosts::is_valid_b64_alphabet(data_b64)
    {
        return json_err(StatusCode::BAD_REQUEST, "data_b64 invalid or too large");
    }
    if hub::lock_hub().pty_alive(id, &pty_id) != Some(true) {
        return json_err(StatusCode::NOT_FOUND, "PTY session not found or closed");
    }

    if let Err(resp) = push_command(&state, id, format!("shell:pty_write {} {}", pty_id, data_b64)) {
        return resp;
    }
    (StatusCode::OK, Json(serde_json::json!({ "status": "sent" }))).into_response()
}

/// POST /api/sessions/:id/pty/:pty/resize
pub async fn pty_resize(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path((id, pty_id)): Path<(u32, String)>,
    Json(payload): Json<serde_json::Value>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot resize PTY sessions");
    }
    if !valid_id(&pty_id) {
        return json_err(StatusCode::BAD_REQUEST, "Invalid pty id");
    }
    let cols = payload.get("cols").and_then(|v| v.as_u64()).unwrap_or(120).clamp(16, 512);
    let rows = payload.get("rows").and_then(|v| v.as_u64()).unwrap_or(30).clamp(8, 256);
    if hub::lock_hub().pty_alive(id, &pty_id) != Some(true) {
        return json_err(StatusCode::NOT_FOUND, "PTY session not found or closed");
    }

    if let Err(resp) = push_command(&state, id, format!("shell:pty_resize {} {} {}", pty_id, cols, rows)) {
        return resp;
    }
    (StatusCode::OK, Json(serde_json::json!({ "status": "sent", "cols": cols, "rows": rows }))).into_response()
}

/// POST /api/sessions/:id/pty/:pty/close
pub async fn pty_close(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path((id, pty_id)): Path<(u32, String)>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot close PTY sessions");
    }
    if !valid_id(&pty_id) {
        return json_err(StatusCode::BAD_REQUEST, "Invalid pty id");
    }
    if hub::lock_hub().pty_alive(id, &pty_id).is_none() {
        return json_err(StatusCode::NOT_FOUND, "PTY session not found");
    }

    audit(&state, &operator, "pty_close", id, &pty_id);
    // Mark closing now so late PTY_OUT chunks for a dead viewer are
    // ignored by the UI; the agent's PTY_EXIT finalizes the state.
    hub::lock_hub().mark_pty_closing(id, &pty_id);
    if let Err(resp) = push_command(&state, id, format!("shell:pty_close {}", pty_id)) {
        return resp;
    }
    (StatusCode::OK, Json(serde_json::json!({ "status": "closing" }))).into_response()
}

// ── Screen streams ─────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct StreamStartRequest {
    pub fps: Option<u32>,
    pub quality: Option<u8>,
    pub monitor: Option<u32>,
}

/// POST /api/sessions/:id/screen/start
pub async fn start_stream(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(payload): Json<StreamStartRequest>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot start screen streams");
    }
    let fps = payload.fps.unwrap_or(5).clamp(1, 60);
    let quality = payload.quality.unwrap_or(60).clamp(1, 100);
    let monitor = payload.monitor;
    let stream_id = uuid::Uuid::new_v4().simple().to_string();

    // Reap stale streams first: panel navigation or a crashed viewer can
    // leave entries registered (even inactive ones count toward the
    // per-session limit, and the agent may still be capturing them). A new
    // start always replaces whatever the session had.
    let stale = hub::lock_hub().remove_session_streams(id);
    for sid in &stale {
        let _ = push_command(&state, id, format!("stream:stop {}", sid));
    }

    if let Err(e) = hub::lock_hub().register_stream(id, &stream_id, fps, quality, monitor) {
        return json_err(StatusCode::CONFLICT, &e);
    }

    audit(&state, &operator, "stream_start", id,
        &format!("{} {}fps q{} {:?}", stream_id, fps, quality, monitor));

    let monitor_arg = monitor.map(|m| m.to_string()).unwrap_or_else(|| "-".to_string());
    let command = format!("stream:start {} {} {} {}", stream_id, fps, quality, monitor_arg);
    let req_id = match queue_command(&state, id, command).await {
        Ok(r) => r,
        Err(resp) => {
            hub::lock_hub().remove_stream(id, &stream_id);
            return resp;
        }
    };

    match await_result(&state, id, req_id, std::time::Duration::from_secs(15)).await {
        Some(resp) if !resp.error.is_empty() => {
            hub::lock_hub().remove_stream(id, &stream_id);
            json_err(StatusCode::BAD_GATEWAY, &format!("agent: {}", resp.error))
        }
        Some(_) => {
            (StatusCode::OK, Json(serde_json::json!({
                "status": "streaming",
                "stream_id": stream_id,
                "fps": fps,
                "quality": quality,
                "monitor": monitor,
            }))).into_response()
        }
        None => {
            // Retract best-effort: the agent may still start it late.
            hub::lock_hub().remove_stream(id, &stream_id);
            let _ = push_command(&state, id, format!("stream:stop {}", stream_id));
            json_err(StatusCode::GATEWAY_TIMEOUT, "Agent did not acknowledge stream start (15s)")
        }
    }
}

// ── Clipboard ──────────────────────────────────────────────────────────

/// GET /api/sessions/:id/clipboard
pub async fn clipboard_get(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot read the clipboard");
    }
    audit(&state, &operator, "clipboard_get", id, "");
    let req_id = match queue_command(&state, id, "clipboard:get".to_string()).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match await_result(&state, id, req_id, std::time::Duration::from_secs(15)).await {
        Some(resp) if !resp.error.is_empty() => {
            json_err(StatusCode::BAD_GATEWAY, &format!("agent: {}", resp.error))
        }
        Some(resp) => {
            use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
            let text = BASE64
                .decode(resp.output.trim())
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            (StatusCode::OK, Json(serde_json::json!({ "text": text }))).into_response()
        }
        None => json_err(StatusCode::GATEWAY_TIMEOUT, "Agent did not answer clipboard:get (15s)"),
    }
}

#[derive(Deserialize)]
pub struct ClipboardSetRequest {
    pub text: String,
}

/// POST /api/sessions/:id/clipboard
pub async fn clipboard_set(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(payload): Json<ClipboardSetRequest>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot set the clipboard");
    }
    if payload.text.len() > 1024 * 1024 {
        return json_err(StatusCode::PAYLOAD_TOO_LARGE, "Clipboard payload too large");
    }
    audit(
        &state,
        &operator,
        "clipboard_set",
        id,
        &format!("{} bytes", payload.text.len()),
    );
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    let command = format!("clipboard:set {}", BASE64.encode(payload.text.as_bytes()));
    let req_id = match queue_command(&state, id, command).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match await_result(&state, id, req_id, std::time::Duration::from_secs(15)).await {
        Some(resp) if !resp.error.is_empty() => {
            json_err(StatusCode::BAD_GATEWAY, &format!("agent: {}", resp.error))
        }
        Some(_) => (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response(),
        None => json_err(StatusCode::GATEWAY_TIMEOUT, "Agent did not answer clipboard:set (15s)"),
    }
}

#[derive(Deserialize)]
pub struct StreamStopRequest {
    /// Omit (or "all") to stop every stream on the session.
    pub stream_id: Option<String>,
}

/// POST /api/sessions/:id/screen/stop
pub async fn stop_stream(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(payload): Json<StreamStopRequest>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot stop screen streams");
    }
    let target = payload.stream_id.unwrap_or_else(|| "all".to_string());
    if target != "all" && !valid_id(&target) {
        return json_err(StatusCode::BAD_REQUEST, "Invalid stream id");
    }

    audit(&state, &operator, "stream_stop", id, &target);
    {
        let mut h = hub::lock_hub();
        if target == "all" {
            let ids: Vec<String> = h.list_streams(id).iter().map(|s| s.id.clone()).collect();
            for sid in ids { h.deactivate_stream(id, &sid); }
        } else {
            h.deactivate_stream(id, &target);
        }
    }
    if let Err(resp) = push_command(&state, id, format!("stream:stop {}", target)) {
        return resp;
    }
    (StatusCode::OK, Json(serde_json::json!({ "status": "stopping", "target": target }))).into_response()
}

/// GET /api/sessions/:id/screen - list, or live frames when ?stream=1&id=.
pub async fn list_or_stream_screen(
    State(_state): State<Arc<ApiContext>>,
    Path(id): Path<u32>,
    Query(q): Query<PtyStreamQuery>,
) -> Response {
    if q.stream.as_deref() != Some("1") {
        let list = hub::lock_hub().list_streams(id);
        return Json(list).into_response();
    }
    let Some(stream_id) = q.id.filter(|s| valid_id(s)) else {
        return json_err(StatusCode::BAD_REQUEST, "Missing or invalid stream id");
    };
    let Some(rx) = hub::lock_hub().subscribe_stream(id, &stream_id) else {
        return json_err(StatusCode::NOT_FOUND, "Stream not found");
    };

    let stream = futures::stream::unfold(Some(rx), |state| async move {
        let mut rx = state?;
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let done = matches!(ev, hub::StreamEvent::Ended { .. });
                    let line = format!("{}\n", hub::stream_event_line(&ev));
                    let next = if done { None } else { Some(rx) };
                    return Some((Ok::<String, std::io::Error>(line), next));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/x-ndjson"),
            (axum::http::header::CACHE_CONTROL, "no-cache"),
        ],
        StreamBody::new(stream),
    ).into_response()
}

// ── Input injection ────────────────────────────────────────────────────

/// Shared tail for the two input routes: validate the event shape, then
/// forward it as an `input:<channel> <json>` agent command.
fn forward_input(
    state: &ApiContext,
    sess: u32,
    channel: &str,
    event: InputEvent,
) -> Response {
    let is_mouse = matches!(event,
        InputEvent::MouseMove { .. } | InputEvent::MouseButton { .. } | InputEvent::MouseWheel { .. });
    if (channel == "mouse") != is_mouse {
        return json_err(StatusCode::BAD_REQUEST, "Event kind does not match the input channel");
    }
    if let Err(e) = crate::agent::input::validate_event(&event) {
        return json_err(StatusCode::BAD_REQUEST, &e);
    }
    let json = match serde_json::to_string(&event) {
        Ok(j) => j,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "Event does not serialize"),
    };
    if let Err(resp) = push_command(state, sess, format!("input:{} {}", channel, json)) {
        return resp;
    }
    (StatusCode::OK, Json(serde_json::json!({ "status": "sent" }))).into_response()
}

/// POST /api/sessions/:id/input/mouse - one mouse event (move/button/wheel).
pub async fn input_mouse(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(event): Json<InputEvent>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot inject input");
    }
    forward_input(&state, id, "mouse", event)
}

/// POST /api/sessions/:id/input/key - one keyboard event (key or text).
pub async fn input_key(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(event): Json<InputEvent>,
) -> Response {
    if operator.is_viewer() {
        return json_err(StatusCode::FORBIDDEN, "Viewers cannot inject input");
    }
    forward_input(&state, id, "key", event)
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_validation_matches_agent_rules() {
        assert!(valid_id("a1b2c3-simple"));
        assert!(!valid_id(""));
        assert!(!valid_id("has space"));
        assert!(!valid_id("pipe|inject"));
        assert!(!valid_id(&"x".repeat(65)));
    }

    #[test]
    fn mouse_channel_classification() {
        // The channel/kind cross-check forward_input applies before any
        // session lookup; pin the classification table.
        let mouse_ok = [
            InputEvent::MouseMove { x: 0.0, y: 0.0 },
            InputEvent::MouseButton { button: crate::agent::input::MouseButton::Left, down: true, x: 0.0, y: 0.0 },
            InputEvent::MouseWheel { delta: 120, x: 0.0, y: 0.0 },
        ];
        for ev in &mouse_ok {
            assert!(matches!(ev,
                InputEvent::MouseMove { .. } | InputEvent::MouseButton { .. } | InputEvent::MouseWheel { .. }));
        }
        for ev in [InputEvent::Key { vk: 13, down: true }, InputEvent::Text { text: "x".into() }] {
            assert!(!matches!(ev,
                InputEvent::MouseMove { .. } | InputEvent::MouseButton { .. } | InputEvent::MouseWheel { .. }));
        }
    }
}
