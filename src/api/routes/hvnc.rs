// src/api/routes/hvnc.rs
//
// BLUF: REST surface for the HVNC feature. Routes task the agent through
// the normal signed session-command channel; frames, events and clipboard
// state come from the server-side HVNC registry (crate::server::session::hvnc).
//
// POST /api/sessions/:id/hvnc/start start (seeds, fps, rect, hooks)
// POST /api/sessions/:id/hvnc/stop stop
// GET /api/sessions/:id/hvnc/status registry snapshot
// GET /api/sessions/:id/hvnc/stream ?subscribe=1 -> chunked MJPEG;
// otherwise latest frame as JPEG
// POST /api/sessions/:id/hvnc/input one input event (positional JSON)
// GET /api/sessions/:id/hvnc/clipboard last synced hidden clipboard
// POST /api/sessions/:id/hvnc/clipboard set hidden clipboard
// POST /api/sessions/:id/hvnc/rect change the view rectangle
//
// Auth and RBAC match the surrounding routes exactly: the shared auth
// middleware (API key -> OperatorInfo) runs at the router level; mutating
// routes additionally reject the viewer role and write an audit row, like
// hosts::send_command. Input events are NOT audited per-event (a mouse
// stream would flood the audit table); the start of the session is.
//
// Rate note: every input event is one signed session command
// (DB-logged). The panel coalesces mouse moves; operators scripting
// against this API should do the same.

use std::sync::Arc;

use axum::{
    Extension, Json,
    body::StreamBody,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use tokio::sync::{broadcast, oneshot};

use crate::agent::handlers::hvnc as proto;
use crate::api::middleware::OperatorInfo;
use crate::api::state::ApiContext;
use crate::common::try_send_session_command;
use crate::server::fastchan;
use crate::database;
use crate::server::session::hvnc as reg;

// ── Request DTOs ───────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
pub struct StartRequest {
    pub desktop_name: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// [x, y, w, h] in desktop pixels; omitted = full hidden desktop.
    pub rect: Option<[i64; 4]>,
    pub fps: Option<u8>,
    pub quality: Option<u8>,
    pub seed_explorer: Option<bool>,
    pub browsers: Option<Vec<String>>,
    pub apps: Option<Vec<SeedAppRequest>>,
    pub clipboard_sync: Option<bool>,
    pub auto_show: Option<bool>,
    pub install_hooks: Option<bool>,
}

#[derive(Deserialize, Default)]
pub struct SeedAppRequest {
    pub name: String,
    pub exe: String,
    #[serde(default)]
    pub args: String,
}

#[derive(Deserialize, Default)]
pub struct ClipboardSetRequest {
    pub text: String,
}

#[derive(Deserialize, Default)]
pub struct RectRequest {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

// ── Shared send helper (hosts::send_command pattern) ───────────────────

fn forbidden_viewer() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"error": "Viewers cannot control HVNC sessions"})),
    )
        .into_response()
}

/// Queue one HVNC command and wait for the session handler to confirm
/// receipt (same 30s callback pattern as hosts::send_command).
async fn queue_command(state: &ApiContext, id: u32, command: String) -> Response {
    let sender = state.sessions.get(&id).map(|s| s.tx.clone());
    let Some(tx) = sender else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "Session ID not found"})),
        )
            .into_response();
    };
    let (cb_tx, cb_rx) = oneshot::channel::<u64>();
    if !try_send_session_command(id, &tx, command, Some(cb_tx)) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "Session command queue is full or closed"})),
        )
            .into_response();
    }
    match tokio::time::timeout(std::time::Duration::from_secs(30), cb_rx).await {
        Ok(Ok(req_id)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "queued", "session_id": id, "request_id": req_id })),
        )
            .into_response(),
        Ok(Err(_)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Callback dropped"})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(serde_json::json!({"error": "Command callback timed out (30s)"})),
        )
            .into_response(),
    }
}

fn audit(state: &ApiContext, operator: &OperatorInfo, action: &str, id: u32, details: &str) {
    if let Ok(conn) = state.db.get() {
        database::audit_log(&conn, operator.id, &operator.username, action, Some(id), Some(details));
    }
}

// ── Handlers ───────────────────────────────────────────────────────────

/// Queue a session command without waiting for the request-id callback.
/// Used for fast-channel setup: the agent replies on the UDP flow once
/// the handshake completes, so a 30s TLS callback wait adds nothing.
fn queue_fire_and_forget(state: &ApiContext, id: u32, command: String) {
    if let Some(tx) = state.sessions.get(&id).map(|s| s.tx.clone()) {
        let _ = try_send_session_command(id, &tx, command, None);
    }
}

/// Throttle for ensure_fast_path: last reseed attempt per session.
static FAST_RESEED: std::sync::Mutex<Option<std::collections::HashMap<u32, std::time::Instant>>> =
    std::sync::Mutex::new(None);

/// Ensure the encrypted-UDP fast path exists before a panel-facing
/// operation needs it. The flow can die silently (agent-side 45s
/// no-inbound teardown, server-side 75s idle eviction, NAT timeout,
/// server restart) and only hvnc:start / media:start used to reseed it -
/// every input event then fell back to the signed TLS line path, whose
/// latency is one full agent checkin cycle (minutes for a hibernating
/// agent), which is exactly the "unresponsive panel" symptom.
///
/// When the flow is down: mint a fresh single-use ticket and queue
/// `fastchan:setup` for the agent, throttled to one attempt per 20s per
/// session so a mouse-move stream cannot mint a ticket flood. The
/// current event still goes out on the slow path; subsequent events ride
/// the rebuilt flow (the agent's setup handler supersedes the stale
/// client task by generation, so this is safe mid-session).
fn ensure_fast_path(state: &ApiContext, id: u32) {
    if fastchan::fast_path_available(id) {
        return;
    }
    // Degraded downlink (agent box drops inbound UDP): stay on the TLS
    // queue - reseeding would only reopen a path that loses input again.
    if fastchan::downlink_dead(id) {
        return;
    }
    let now = std::time::Instant::now();
    {
        let mut guard = FAST_RESEED.lock().unwrap();
        let map = guard.get_or_insert_with(std::collections::HashMap::new);
        if let Some(t) = map.get(&id) {
            if now.duration_since(*t) < std::time::Duration::from_secs(20) {
                return;
            }
        }
        map.insert(id, now);
    }
    if let Some(setup) = fastchan::issue_ticket(id) {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        let payload = BASE64.encode(setup.to_string().as_bytes());
        queue_fire_and_forget(state, id, format!("fastchan:setup {}", payload));
    }
}

pub async fn hvnc_start(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(req): Json<StartRequest>,
) -> Response {
    if operator.is_viewer() {
        return forbidden_viewer();
    }
    let mut cfg = proto::HvncConfig::default();
    if let Some(v) = req.desktop_name {
        cfg.desktop_name = Some(v);
    }
    if let Some(v) = req.width {
        cfg.width = v;
    }
    if let Some(v) = req.height {
        cfg.height = v;
    }
    if let Some([x, y, w, h]) = req.rect {
        cfg.rect = proto::ViewRect::new(x as i32, y as i32, w as u32, h as u32);
    }
    if let Some(v) = req.fps {
        cfg.fps = v;
    }
    if let Some(v) = req.quality {
        cfg.quality = v;
    }
    if let Some(v) = req.seed_explorer {
        cfg.seed_explorer = v;
    }
    if let Some(v) = req.browsers {
        cfg.browsers = v;
    }
    if let Some(v) = req.apps {
        cfg.apps = v
            .into_iter()
            .map(|a| proto::SeedApp { name: a.name, exe: a.exe, args: a.args })
            .collect();
    }
    if let Some(v) = req.clipboard_sync {
        cfg.clipboard_sync = v;
    }
    if let Some(v) = req.auto_show {
        cfg.auto_show = v;
    }
    if let Some(v) = req.install_hooks {
        cfg.install_hooks = v;
    }
    let cfg = cfg.sanitized();
    audit(&state, &operator, "hvnc_start", id, &format!("fps={} apps={:?}", cfg.fps, cfg.browsers));
    // Hand the agent an encrypted-UDP fast-channel ticket. Sent before
    // hvnc:start so the agent can dial while the desktop spins up; the
    // worker prefers the UDP flow once the handshake completes and falls
    // back to the TLS line path otherwise. No-op when the feature is
    // disabled (hvnc_udp_port = 0) or the listener is not up.
    if let Some(setup) = fastchan::issue_ticket(id) {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        let payload = BASE64.encode(setup.to_string().as_bytes());
        queue_fire_and_forget(&state, id, format!("fastchan:setup {}", payload));
    }
    queue_command(&state, id, proto::build_start_command(&cfg)).await
}

pub async fn hvnc_stop(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
) -> Response {
    if operator.is_viewer() {
        return forbidden_viewer();
    }
    audit(&state, &operator, "hvnc_stop", id, "");
    reg::note_stop_requested(id);
    queue_command(&state, id, "hvnc:stop".to_string()).await
}

pub async fn hvnc_status(
    State(_state): State<Arc<ApiContext>>,
    Path(id): Path<u32>,
) -> Response {
    Json(reg::status_json(id)).into_response()
}

pub async fn hvnc_input(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if operator.is_viewer() {
        return forbidden_viewer();
    }
    let ev = match proto::InputEvent::from_wire_json(&body) {
        Ok(e) => e,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": msg}))).into_response()
        }
    };
    ensure_fast_path(&state, id);
    // No audit row per event: input streams are high-rate by design.
    // Fast path: one sealed UDP datagram, acked+retransmitted by the
    // server. Falls back to the signed TLS command when no flow exists.
    if fastchan::fast_path_available(id) {
        let wire = ev.to_wire_json().to_string();
        if fastchan::send_input(id, &wire) {
            return (
                StatusCode::OK,
                Json(serde_json::json!({ "status": "queued-fast", "session_id": id })),
            )
                .into_response();
        }
    }
    queue_command(&state, id, proto::build_input_command(&ev)).await
}

pub async fn hvnc_clipboard_get(
    State(_state): State<Arc<ApiContext>>,
    Path(id): Path<u32>,
) -> Response {
    let (seq, text) = reg::clipboard_snapshot(id).unwrap_or((0, String::new()));
    Json(serde_json::json!({
        "session_id": id,
        "seq": seq,
        "text": text,
        "hvnc": reg::status_json(id)["status"],
    }))
    .into_response()
}

pub async fn hvnc_clipboard_set(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(req): Json<ClipboardSetRequest>,
) -> Response {
    if operator.is_viewer() {
        return forbidden_viewer();
    }
    if req.text.len() > 256 * 1024 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"error": "clipboard payload too large (256 KiB max)"})),
        )
            .into_response();
    }
    audit(&state, &operator, "hvnc_clipboard_set", id, &format!("{} bytes", req.text.len()));
    ensure_fast_path(&state, id);
    if fastchan::fast_path_available(id) && fastchan::send_clip(id, &req.text) {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "queued-fast", "session_id": id })),
        )
            .into_response();
    }
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    queue_command(&state, id, format!("hvnc:clip set {}", BASE64.encode(req.text.as_bytes()))).await
}

pub async fn hvnc_rect(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Path(id): Path<u32>,
    Json(req): Json<RectRequest>,
) -> Response {
    if operator.is_viewer() {
        return forbidden_viewer();
    }
    let Some(r) = proto::ViewRect::new(req.x, req.y, req.w, req.h) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "rect must be positive and non-zero"})),
        )
            .into_response();
    };
    audit(&state, &operator, "hvnc_rect", id, &format!("{},{},{}x{}", r.x, r.y, r.w, r.h));
    ensure_fast_path(&state, id);
    queue_command(&state, id, format!("hvnc:rect {} {} {} {}", r.x, r.y, r.w, r.h)).await
}

/// MJPEG stream (subscribe=1) or single latest frame. Frames come from the
/// broadcast ring; slow subscribers drop frames, never the agent.
pub async fn hvnc_stream(
    State(state): State<Arc<ApiContext>>,
    Path(id): Path<u32>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let subscribe = q.get("subscribe").map(|v| v == "1" || v == "true").unwrap_or(false);
    ensure_fast_path(&state, id);
    if !subscribe {
        return match reg::latest_frame(id) {
            Some((_meta, jpeg)) => (
                [(axum::http::header::CONTENT_TYPE, "image/jpeg")],
                jpeg.as_ref().clone(),
            )
                .into_response(),
            None => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "no HVNC frame buffered for this session"})),
            )
                .into_response(),
        };
    }
    if !state.sessions.contains_key(&id) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "Session ID not found"})),
        )
            .into_response();
    }
    let rx = reg::subscribe(id);
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(update) => {
                    if let reg::HvncUpdate::Frame { jpeg, .. } = &*update {
                        let part = reg::mjpeg_part(jpeg);
                        return Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(part)), rx));
                    }
                    // Events/clipboard are for status polling; skip here.
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "multipart/x-mixed-replace; boundary=hvncframe",
        )],
        StreamBody::new(stream),
    )
        .into_response()
}
