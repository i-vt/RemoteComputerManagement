// src/server/hvnc.rs
//
// BLUF: Server-side registry for HVNC sessions. It eats the agent's hvnc:*
// wire lines out of process_response, keeps the latest frame, clipboard
// and lifecycle state per agent session, and fans frames out to MJPEG
// stream subscribers.
//
// The wire format lives in the agent protocol layer
// (crate::agent::handlers::hvnc); this module reuses those parse
// functions so agent and server can never drift apart.
//
// The registry is a process-wide DashMap behind a OnceLock: ApiContext is
// built in one place and other feature branches edit it, so HVNC keeps
// its own state to stay merge-clean. Entries persist after disconnect so
// the panel can still show the last known state.
//
// Layout note: declared with #[path] from session.rs (merge hygiene).

use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::agent::handlers::hvnc::{self, FrameMeta};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

/// Cap on a single base64 frame payload (8 MiB decoded). Larger frames
/// are dropped: a hostile or broken agent must not fill server memory.
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Broadcast ring per session. Slow MJPEG subscribers drop frames, they
/// never block the agent pipeline.
pub const FRAME_RING: usize = 16;
pub const MJPEG_BOUNDARY: &str = "hvncframe";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvncStatus {
    Idle,
    Running,
    Error,
}

impl HvncStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running => "running",
            Self::Error => "error",
        }
    }
}

/// One frame or event delivered to stream subscribers.
#[derive(Debug, Clone)]
pub enum HvncUpdate {
    Frame {
        meta: FrameMeta,
        jpeg: Arc<Vec<u8>>,
    },
    Event {
        kind: String,
        detail: serde_json::Value,
        ts: DateTime<Utc>,
    },
    Clipboard {
        seq: u64,
        text: String,
    },
}

/// Per-agent-session HVNC state.
pub struct HvncReg {
    pub status: HvncStatus,
    pub desktop: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub frames_seen: u64,
    pub last_frame: Option<(FrameMeta, Arc<Vec<u8>>)>,
    pub clipboard: Option<String>,
    pub clip_seq: u64,
    pub updated_at: DateTime<Utc>,
    pub tx: broadcast::Sender<Arc<HvncUpdate>>,
}

impl HvncReg {
    fn new() -> Self {
        let (tx, _rx) = broadcast::channel(FRAME_RING);
        Self {
            status: HvncStatus::Idle,
            desktop: None,
            started_at: None,
            last_error: None,
            frames_seen: 0,
            last_frame: None,
            clipboard: None,
            clip_seq: 0,
            updated_at: Utc::now(),
            tx,
        }
    }
}

static REGISTRY: OnceLock<DashMap<u32, HvncReg>> = OnceLock::new();

pub fn registry() -> &'static DashMap<u32, HvncReg> {
    REGISTRY.get_or_init(DashMap::new)
}

/// Subscribe to the frame/event stream for one agent session.
pub fn subscribe(session_id: u32) -> broadcast::Receiver<Arc<HvncUpdate>> {
    registry()
        .entry(session_id)
        .or_insert_with(HvncReg::new)
        .tx
        .subscribe()
}

/// Snapshot for the status endpoint.
pub fn status_json(session_id: u32) -> serde_json::Value {
    let reg = registry();
    match reg.get(&session_id) {
        None => serde_json::json!({ "session_id": session_id, "status": "idle" }),
        Some(r) => {
            let last = r.last_frame.as_ref().map(|(m, j)| {
                serde_json::json!({
                    "seq": m.seq,
                    "ts_ms": m.ts_ms,
                    "rect": [m.rect.x, m.rect.y, m.rect.w, m.rect.h],
                    "bytes": j.len(),
                })
            });
            serde_json::json!({
                "session_id": session_id,
                "status": r.status.as_str(),
                "desktop": r.desktop,
                "started_at": r.started_at.map(|t| t.to_rfc3339()),
                "last_error": r.last_error,
                "frames_seen": r.frames_seen,
                "clip_seq": r.clip_seq,
                "clipboard_buffered": r.clipboard.is_some(),
                "updated_at": r.updated_at.to_rfc3339(),
                "last_frame": last,
            })
        }
    }
}

/// Latest clipboard text synced from the hidden desktop.
pub fn clipboard_snapshot(session_id: u32) -> Option<(u64, String)> {
    let r = registry().get(&session_id)?;
    Some((r.clip_seq, r.clipboard.clone()?))
}

/// Latest frame (for single-shot stream requests).
pub fn latest_frame(session_id: u32) -> Option<(FrameMeta, Arc<Vec<u8>>)> {
    registry().get(&session_id)?.last_frame.clone()
}

/// Mark a session stopped (server-side stop command path). The agent's
/// hvnc_stopped event confirms it; this makes the status honest even if
/// the agent died before sending the event.
pub fn note_stop_requested(session_id: u32) {
    if let Some(mut r) = registry().get_mut(&session_id) {
        r.status = HvncStatus::Idle;
        r.updated_at = Utc::now();
    }
}

/// Build the operator-facing event envelope. Matches the existing server
/// event style ({"event", "session_id", ..., "text"}) used for
/// new_session webhooks.
pub fn event_envelope(session_id: u32, kind: &str, detail: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "event": kind,
        "session_id": session_id,
        "ts": Utc::now().to_rfc3339(),
        "detail": detail,
        "text": format!("HVNC #{}: {} ({})", session_id, kind, summarize(detail)),
    })
}

fn summarize(detail: &serde_json::Value) -> String {
    if let Some(d) = detail.get("desktop").and_then(|v| v.as_str()) {
        return format!("desktop {}", d);
    }
    if let Some(r) = detail.get("reason").and_then(|v| v.as_str()) {
        return r.chars().take(120).collect();
    }
    "no detail".to_string()
}

/// Intercept `hvnc:` wire lines from a command response. Returns true
/// when at least one line parsed as a wire message (the caller then
/// returns without touching the results map, mirroring JOB_STREAM).
/// Output that starts with "hvnc:" but contains NO parseable wire line
/// returns false and falls through to the normal output path - plain
/// shell output that happens to carry the prefix must not be swallowed.
pub fn intercept_wire(sess_id: u32, output: &str) -> bool {
    if !output.starts_with("hvnc:") {
        return false;
    }
    let mut any_known = false;
    for line in output.lines() {
        if let Some((meta, b64)) = hvnc::parse_frame_line(line) {
            any_known = true;
            handle_frame(sess_id, meta, &b64);
        } else if let Some((kind, detail)) = hvnc::parse_event_line(line) {
            any_known = true;
            handle_event(sess_id, &kind, &detail);
        } else if let Some((seq, b64)) = hvnc::parse_clip_line(line) {
            any_known = true;
            handle_clip(sess_id, seq, &b64);
        } else if !line.trim().is_empty() {
            warn!(session_id = sess_id, "malformed hvnc wire line dropped");
        }
    }
    any_known
}

/// Feed ONE hvnc wire line that arrived over the fast channel into the
/// registry. Unlike intercept_wire there is no "hvnc:" prefix to strip
/// and no shell-output fall-through: unknown lines are dropped.
pub fn handle_wire_line(sess_id: u32, line: &str) {
    if let Some((meta, b64)) = hvnc::parse_frame_line(line) {
        handle_frame(sess_id, meta, &b64);
    } else if let Some((kind, detail)) = hvnc::parse_event_line(line) {
        handle_event(sess_id, &kind, &detail);
    } else if let Some((seq, b64)) = hvnc::parse_clip_line(line) {
        handle_clip(sess_id, seq, &b64);
    }
}

fn handle_frame(sess_id: u32, meta: FrameMeta, b64: &str) {
    if b64.len() > MAX_FRAME_BYTES * 2 {
        warn!(session_id = sess_id, seq = meta.seq, "hvnc frame over size cap; dropped");
        return;
    }
    let jpeg = match BASE64.decode(b64) {
        Ok(j) if j.len() <= MAX_FRAME_BYTES => j,
        _ => {
            warn!(session_id = sess_id, seq = meta.seq, "hvnc frame b64 decode failed or oversized");
            return;
        }
    };
    handle_frame_raw(sess_id, meta, &jpeg);
}

/// Ingest a raw JPEG frame that arrived over the encrypted UDP fast
/// channel (bytes are already decoded; no base64). Identical registry
/// update as the TLS wire path, minus the base64 work.
pub fn handle_frame_raw(sess_id: u32, meta: FrameMeta, jpeg: &[u8]) {
    if jpeg.len() > MAX_FRAME_BYTES {
        warn!(session_id = sess_id, seq = meta.seq, "hvnc fast frame over size cap; dropped");
        return;
    }
    let update = Arc::new(HvncUpdate::Frame { meta, jpeg: Arc::new(jpeg.to_vec()) });
    let reg = registry();
    let mut entry = reg.entry(sess_id).or_insert_with(HvncReg::new);
    entry.frames_seen += 1;
    entry.updated_at = Utc::now();
    if let HvncUpdate::Frame { jpeg, .. } = &*update {
        entry.last_frame = Some((meta, jpeg.clone()));
    }
    // No subscribers -> send fails with no receivers; that is normal.
    let _ = entry.tx.send(update);
}

fn handle_event(sess_id: u32, kind: &str, detail: &serde_json::Value) {
    let envelope = event_envelope(sess_id, kind, detail);
    let reg = registry();
    let mut entry = reg.entry(sess_id).or_insert_with(HvncReg::new);
    match kind {
        hvnc::EVENT_STARTED => {
            entry.status = HvncStatus::Running;
            entry.started_at = Some(Utc::now());
            entry.last_error = None;
            entry.desktop = detail
                .get("desktop")
                .and_then(|d| d.as_str())
                .map(str::to_string);
            println!("\n[HVNC] Session {} started on hidden desktop ({})", sess_id, summarize(detail));
        }
        hvnc::EVENT_STOPPED => {
            entry.status = HvncStatus::Idle;
            println!("\n[HVNC] Session {} stopped ({})", sess_id, summarize(detail));
        }
        hvnc::EVENT_ERROR => {
            entry.status = HvncStatus::Error;
            entry.last_error = Some(summarize(detail));
            println!("\n[HVNC] Session {} error: {}", sess_id, summarize(detail));
        }
        other => {
            info!(session_id = sess_id, event = other, "hvnc event");
        }
    }
    entry.updated_at = Utc::now();
    let _ = entry.tx.send(Arc::new(HvncUpdate::Event {
        kind: kind.to_string(),
        detail: envelope,
        ts: Utc::now(),
    }));
}

fn handle_clip(sess_id: u32, seq: u64, b64: &str) {
    let text = BASE64
        .decode(b64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok());
    let Some(text) = text else {
        warn!(session_id = sess_id, "hvnc clip payload undecodable; dropped");
        return;
    };
    let reg = registry();
    let mut entry = reg.entry(sess_id).or_insert_with(HvncReg::new);
    entry.clip_seq = seq;
    entry.clipboard = Some(text.clone());
    entry.updated_at = Utc::now();
    let _ = entry.tx.send(Arc::new(HvncUpdate::Clipboard { seq, text }));
}

/// One MJPEG multipart chunk for the stream endpoint.
pub fn mjpeg_part(jpeg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(jpeg.len() + 128);
    out.extend_from_slice(
        format!(
            "--{}\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
            MJPEG_BOUNDARY,
            jpeg.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(jpeg);
    out.extend_from_slice(b"\r\n");
    out
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::handlers::hvnc::{format_clip_line, format_event_line, format_frame_line, ViewRect};

    fn frame_line(seq: u64) -> String {
        let meta = FrameMeta {
            seq,
            ts_ms: 1_700_000_000_000,
            rect: ViewRect { x: 0, y: 0, w: 64, h: 64 },
        };
        format_frame_line(&meta, &BASE64.encode(b"\xFF\xD8\xFFjpeg"))
    }

    #[test]
    fn intercept_consumes_frames_and_updates_registry() {
        let id = 9_000_001;
        let out = frame_line(1);
        assert!(intercept_wire(id, &out));
        let (meta, jpeg) = latest_frame(id).unwrap();
        assert_eq!(meta.seq, 1);
        assert_eq!(jpeg.as_slice(), b"\xFF\xD8\xFFjpeg");
        assert_eq!(registry().get(&id).unwrap().frames_seen, 1);
    }

    #[test]
    fn intercept_ignores_non_hvnc_output() {
        assert!(!intercept_wire(9_000_002, "plain command output"));
        assert!(!intercept_wire(9_000_002, "file:data|/x|644|AAAA"));
        assert!(!intercept_wire(9_000_002, "hvncish but no colon"));
    }

    #[test]
    fn intercept_events_drive_status() {
        let id = 9_000_003;
        let started = format_event_line(
            hvnc::EVENT_STARTED,
            &serde_json::json!({ "desktop": "d1", "fps": 8 }),
        );
        assert!(intercept_wire(id, &started));
        {
            let r = registry().get(&id).unwrap();
            assert_eq!(r.status, HvncStatus::Running);
            assert_eq!(r.desktop.as_deref(), Some("d1"));
        }
        let err = format_event_line(hvnc::EVENT_ERROR, &serde_json::json!({ "reason": "boom" }));
        assert!(intercept_wire(id, &err));
        {
            let r = registry().get(&id).unwrap();
            assert_eq!(r.status, HvncStatus::Error);
            assert_eq!(r.last_error.as_deref(), Some("boom"));
        }
        let stopped = format_event_line(hvnc::EVENT_STOPPED, &serde_json::json!({ "desktop": "d1" }));
        assert!(intercept_wire(id, &stopped));
        assert_eq!(registry().get(&id).unwrap().status, HvncStatus::Idle);
    }

    #[test]
    fn intercept_clipboard_updates_snapshot() {
        let id = 9_000_004;
        let line = format_clip_line(3, &BASE64.encode("s3cret"));
        assert!(intercept_wire(id, &line));
        let (seq, text) = clipboard_snapshot(id).unwrap();
        assert_eq!(seq, 3);
        assert_eq!(text, "s3cret");
    }

    #[test]
    fn subscribers_receive_frames_and_events() {
        let id = 9_000_005;
        let mut rx = subscribe(id);
        intercept_wire(id, &frame_line(9));
        let update = rx.try_recv().unwrap();
        match &*update {
            HvncUpdate::Frame { meta, .. } => assert_eq!(meta.seq, 9),
            _ => panic!("expected frame"),
        }
    }

    #[test]
    fn malformed_hvnc_lines_fall_through_untouched() {
        let id = 9_000_006;
        // No parseable wire line -> not consumed (falls through to the
        // normal results path), and no registry state is created.
        assert!(!intercept_wire(id, "hvnc:frame|garbage"));
        assert!(registry().get(&id).is_none());
    }

    #[test]
    fn mjpeg_part_layout() {
        let part = mjpeg_part(b"JPEG");
        let text = String::from_utf8_lossy(&part);
        assert!(text.starts_with("--hvncframe\r\nContent-Type: image/jpeg\r\nContent-Length: 4\r\n\r\n"));
        assert!(part.ends_with(b"JPEG\r\n"));
    }

    #[test]
    fn status_json_shape_for_unknown_session() {
        let v = status_json(9_000_099);
        assert_eq!(v["status"], "idle");
        assert_eq!(v["session_id"], 9_000_099);
    }

    #[test]
    fn event_envelope_matches_server_event_style() {
        let env = event_envelope(7, hvnc::EVENT_STARTED, &serde_json::json!({ "desktop": "d9" }));
        assert_eq!(env["event"], "hvnc_started");
        assert_eq!(env["session_id"], 7);
        assert!(env["ts"].as_str().unwrap().contains('T'));
        assert!(env["text"].as_str().unwrap().contains("hvnc_started"));
        assert!(env["text"].as_str().unwrap().contains("desktop d9"));
    }
}
