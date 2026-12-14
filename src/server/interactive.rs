// src/server/interactive.rs
//
// Server-side hub for the interactive-access feature set (PTY shell
// sessions and live screen streams). The agent streams console output and
// screen frames upstream as CommandResponse payloads with PTY_*/STREAM_*
// wire prefixes; process_response hands those to route_agent_message
// here instead of the results map / history DB (they are high-frequency
// data for live viewers, not command results).
//
// The hub is process-global because process_response runs on both the TLS
// and the HTTP transport without access to ApiContext (same pattern as
// rcm::registry()). Viewers subscribe over tokio broadcast channels; the
// API routes in api/routes/interactive.rs turn subscriptions into
// chunked NDJSON responses.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use serde::Serialize;
use tokio::sync::broadcast;

// ── Tunables ───────────────────────────────────────────────────────────

/// Per-session caps: bound memory against a hostile agent forging ids.
const MAX_PTY_PER_SESSION: usize = 16;
const MAX_STREAMS_PER_SESSION: usize = 8;
/// Broadcast ring sizes. A lagging viewer skips ahead rather than
/// blocking the agent pipeline.
const PTY_EVENT_CAP: usize = 512;
const STREAM_EVENT_CAP: usize = 32;

// ── Events ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtyEvent {
    /// Raw console output bytes (may contain ANSI sequences).
    Output(Vec<u8>),
    /// Console process exited with this code.
    Exited(i32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// Full JPEG frame (first frame, heartbeat, resolution change).
    Full { seq: u64, width: u32, height: u32, jpeg_b64: String },
    /// Dirty-tile delta: (x, y, jpeg_b64) tiles of `tile` px edge.
    Delta { seq: u64, tile: u32, tiles: Vec<(u32, u32, String)> },
    /// Stream ended on the agent side.
    Ended { reason: String },
}

/// One NDJSON line for a PTY event (chunked HTTP stream payload).
pub fn pty_event_line(ev: &PtyEvent) -> String {
    match ev {
        PtyEvent::Output(data) => serde_json::json!({
            "type": "out", "data": BASE64.encode(data),
        }).to_string(),
        PtyEvent::Exited(code) => serde_json::json!({
            "type": "exit", "code": code,
        }).to_string(),
    }
}

/// One NDJSON line for a stream event.
pub fn stream_event_line(ev: &StreamEvent) -> String {
    match ev {
        StreamEvent::Full { seq, width, height, jpeg_b64 } => serde_json::json!({
            "type": "frame", "seq": seq, "w": width, "h": height, "jpeg": jpeg_b64,
        }).to_string(),
        StreamEvent::Delta { seq, tile, tiles } => serde_json::json!({
            "type": "delta", "seq": seq, "tile": tile,
            "tiles": tiles.iter().map(|(x, y, b64)| {
                serde_json::json!({"x": x, "y": y, "jpeg": b64})
            }).collect::<Vec<_>>(),
        }).to_string(),
        StreamEvent::Ended { reason } => serde_json::json!({
            "type": "end", "reason": reason,
        }).to_string(),
    }
}

// ── Registry entries ───────────────────────────────────────────────────

pub struct PtyEntry {
    pub id: String,
    pub shell: String,
    pub cols: u16,
    pub rows: u16,
    pub opened_at: String,
    pub alive: bool,
    pub exit_code: Option<i32>,
    tx: broadcast::Sender<PtyEvent>,
}

pub struct StreamEntry {
    pub id: String,
    pub fps: u32,
    pub quality: u8,
    pub monitor: Option<u32>,
    pub started_at: String,
    pub active: bool,
    pub last_seq: u64,
    pub end_reason: Option<String>,
    tx: broadcast::Sender<StreamEvent>,
}

/// JSON view of one PTY session for the list API.
#[derive(Serialize, Clone, Debug)]
pub struct PtyInfo {
    pub id: String,
    pub shell: String,
    pub cols: u16,
    pub rows: u16,
    pub alive: bool,
    pub exit_code: Option<i32>,
    pub opened_at: String,
}

/// JSON view of one screen stream for the list API.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct StreamInfo {
    pub id: String,
    pub fps: u32,
    pub quality: u8,
    pub monitor: Option<u32>,
    pub active: bool,
    pub last_seq: u64,
    pub started_at: String,
    pub end_reason: Option<String>,
}

// ── Hub ────────────────────────────────────────────────────────────────

#[derive(Default)]
pub struct InteractiveHub {
    ptys: HashMap<(u32, String), PtyEntry>,
    streams: HashMap<(u32, String), StreamEntry>,
}

pub fn hub() -> &'static Mutex<InteractiveHub> {
    static HUB: OnceLock<Mutex<InteractiveHub>> = OnceLock::new();
    HUB.get_or_init(|| Mutex::new(InteractiveHub::default()))
}

pub fn lock_hub() -> MutexGuard<'static, InteractiveHub> {
    hub().lock().unwrap_or_else(|e| e.into_inner())
}

impl InteractiveHub {
    // ── PTY ────────────────────────────────────────────────────────

    pub fn register_pty(
        &mut self,
        sess: u32,
        id: &str,
        shell: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(), String> {
        if self.ptys.contains_key(&(sess, id.to_string())) {
            return Err("pty id already registered".to_string());
        }
        let count = self.ptys.keys().filter(|(s, _)| *s == sess).count();
        if count >= MAX_PTY_PER_SESSION {
            return Err("pty limit reached for session".to_string());
        }
        let (tx, _rx) = broadcast::channel(PTY_EVENT_CAP);
        self.ptys.insert((sess, id.to_string()), PtyEntry {
            id: id.to_string(),
            shell: shell.to_string(),
            cols,
            rows,
            opened_at: Utc::now().to_rfc3339(),
            alive: true,
            exit_code: None,
            tx,
        });
        Ok(())
    }

    pub fn pty_output(&mut self, sess: u32, id: &str, data: Vec<u8>) {
        if let Some(e) = self.ptys.get(&(sess, id.to_string())) {
            let _ = e.tx.send(PtyEvent::Output(data));
        }
    }

    pub fn pty_exited(&mut self, sess: u32, id: &str, code: i32) {
        if let Some(e) = self.ptys.get_mut(&(sess, id.to_string())) {
            e.alive = false;
            e.exit_code = Some(code);
            let _ = e.tx.send(PtyEvent::Exited(code));
        }
    }

    pub fn mark_pty_closing(&mut self, sess: u32, id: &str) {
        if let Some(e) = self.ptys.get_mut(&(sess, id.to_string())) {
            e.alive = false;
        }
    }

    pub fn remove_pty(&mut self, sess: u32, id: &str) {
        if let Some(e) = self.ptys.remove(&(sess, id.to_string())) {
            let _ = e.tx.send(PtyEvent::Exited(-1));
        }
    }

    pub fn list_ptys(&self, sess: u32) -> Vec<PtyInfo> {
        self.ptys.iter()
            .filter(|((s, _), _)| *s == sess)
            .map(|(_, e)| PtyInfo {
                id: e.id.clone(),
                shell: e.shell.clone(),
                cols: e.cols,
                rows: e.rows,
                alive: e.alive,
                exit_code: e.exit_code,
                opened_at: e.opened_at.clone(),
            })
            .collect()
    }

    pub fn subscribe_pty(&self, sess: u32, id: &str) -> Option<broadcast::Receiver<PtyEvent>> {
        self.ptys.get(&(sess, id.to_string())).map(|e| e.tx.subscribe())
    }

    pub fn pty_alive(&self, sess: u32, id: &str) -> Option<bool> {
        self.ptys.get(&(sess, id.to_string())).map(|e| e.alive)
    }

    // ── Screen streams ─────────────────────────────────────────────

    pub fn register_stream(
        &mut self,
        sess: u32,
        id: &str,
        fps: u32,
        quality: u8,
        monitor: Option<u32>,
    ) -> Result<(), String> {
        if self.streams.contains_key(&(sess, id.to_string())) {
            return Err("stream id already registered".to_string());
        }
        let count = self.streams.keys().filter(|(s, _)| *s == sess).count();
        if count >= MAX_STREAMS_PER_SESSION {
            return Err("stream limit reached for session".to_string());
        }
        let (tx, _rx) = broadcast::channel(STREAM_EVENT_CAP);
        self.streams.insert((sess, id.to_string()), StreamEntry {
            id: id.to_string(),
            fps,
            quality,
            monitor,
            started_at: Utc::now().to_rfc3339(),
            active: true,
            last_seq: 0,
            end_reason: None,
            tx,
        });
        Ok(())
    }

    fn stream_frame(&mut self, sess: u32, id: &str, ev: StreamEvent) {
        if let Some(e) = self.streams.get_mut(&(sess, id.to_string())) {
            match &ev {
                StreamEvent::Full { seq, .. } | StreamEvent::Delta { seq, .. } => {
                    e.last_seq = *seq;
                }
                StreamEvent::Ended { reason } => {
                    // First end wins: an agent that emits a follow-up END
                    // (e.g. a loop-exit notice after an error END) must not
                    // overwrite the reason the panel already displayed.
                    e.active = false;
                    if e.end_reason.is_none() {
                        e.end_reason = Some(reason.clone());
                    }
                }
            }
            let _ = e.tx.send(ev);
        }
    }

    pub fn deactivate_stream(&mut self, sess: u32, id: &str) {
        if let Some(e) = self.streams.get_mut(&(sess, id.to_string())) {
            e.active = false;
        }
    }

    pub fn remove_stream(&mut self, sess: u32, id: &str) {
        if let Some(e) = self.streams.remove(&(sess, id.to_string())) {
            let _ = e.tx.send(StreamEvent::Ended { reason: "closed".to_string() });
        }
    }

    /// Remove every stream registered for a session (active or not) and
    /// return their ids so the caller can tell the agent to stop them.
    /// Inactive entries still count toward the per-session limit, so a
    /// fresh start must clear them instead of piling up.
    pub fn remove_session_streams(&mut self, sess: u32) -> Vec<String> {
        let ids: Vec<String> = self
            .streams
            .keys()
            .filter(|(s, _)| *s == sess)
            .map(|(_, id)| id.clone())
            .collect();
        for id in &ids {
            self.streams.remove(&(sess, id.clone()));
        }
        ids
    }

    pub fn list_streams(&self, sess: u32) -> Vec<StreamInfo> {
        self.streams.iter()
            .filter(|((s, _), _)| *s == sess)
            .map(|(_, e)| StreamInfo {
                id: e.id.clone(),
                fps: e.fps,
                quality: e.quality,
                monitor: e.monitor,
                active: e.active,
                last_seq: e.last_seq,
                started_at: e.started_at.clone(),
                end_reason: e.end_reason.clone(),
            })
            .collect()
    }

    pub fn subscribe_stream(&self, sess: u32, id: &str) -> Option<broadcast::Receiver<StreamEvent>> {
        self.streams.get(&(sess, id.to_string())).map(|e| e.tx.subscribe())
    }

    /// Drop all state for a disconnected session. Subscribers observe the
    /// channel closing, which ends their chunked responses.
    pub fn drop_session(&mut self, sess: u32) {
        self.ptys.retain(|(s, _), _| *s != sess);
        self.streams.retain(|(s, _), _| *s != sess);
    }
}

// ── Agent wire-message parsing ─────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentStreamMsg {
    PtyOut { id: String, data: Vec<u8> },
    PtyExit { id: String, code: i32 },
    StreamFrame { id: String, seq: u64, width: u32, height: u32, jpeg_b64: String },
    StreamDelta { id: String, seq: u64, tile: u32, tiles: Vec<(u32, u32, String)> },
    StreamEnd { id: String, reason: String },
}

/// Parse one interactive-access wire payload. Returns Some only when the
/// output IS a stream message (prefix anchored at the start); ordinary
/// command output falls through to the normal results path.
pub fn parse_agent_message(output: &str) -> Option<AgentStreamMsg> {
    if let Some(rest) = output.strip_prefix("PTY_OUT|") {
        let (id, b64) = rest.split_once('|')?;
        let data = BASE64.decode(b64).ok()?;
        return Some(AgentStreamMsg::PtyOut { id: id.to_string(), data });
    }
    if let Some(rest) = output.strip_prefix("PTY_EXIT|") {
        let (id, code) = rest.split_once('|')?;
        return Some(AgentStreamMsg::PtyExit {
            id: id.to_string(),
            code: code.parse().ok()?,
        });
    }
    if let Some(rest) = output.strip_prefix("STREAM_FRAME|") {
        let mut parts = rest.splitn(5, '|');
        let id = parts.next()?;
        let seq = parts.next()?.parse().ok()?;
        let width = parts.next()?.parse().ok()?;
        let height = parts.next()?.parse().ok()?;
        let jpeg_b64 = parts.next()?.to_string();
        return Some(AgentStreamMsg::StreamFrame { id: id.to_string(), seq, width, height, jpeg_b64 });
    }
    if let Some(rest) = output.strip_prefix("STREAM_DELTA|") {
        let mut parts = rest.splitn(5, '|');
        let id = parts.next()?;
        let seq = parts.next()?.parse().ok()?;
        let tile = parts.next()?.parse().ok()?;
        let body = parts.next()?;
        let mut tiles = Vec::new();
        for t in body.split(';') {
            let mut f = t.splitn(3, ',');
            let x = f.next()?.parse().ok()?;
            let y = f.next()?.parse().ok()?;
            let b64 = f.next()?.to_string();
            tiles.push((x, y, b64));
        }
        return Some(AgentStreamMsg::StreamDelta { id: id.to_string(), seq, tile, tiles });
    }
    if let Some(rest) = output.strip_prefix("STREAM_END|") {
        let (id, reason) = rest.split_once('|')?;
        return Some(AgentStreamMsg::StreamEnd {
            id: id.to_string(),
            reason: reason.to_string(),
        });
    }
    None
}

/// Intercept point for process_response: route a streamed payload into
/// the hub. Returns true when the message was an interactive stream
/// message (consumed; caller must not persist it as a command result).
pub fn route_agent_message(sess_id: u32, output: &str) -> bool {
    let Some(msg) = parse_agent_message(output) else { return false };
    let mut h = lock_hub();
    match msg {
        AgentStreamMsg::PtyOut { id, data } => h.pty_output(sess_id, &id, data),
        AgentStreamMsg::PtyExit { id, code } => h.pty_exited(sess_id, &id, code),
        AgentStreamMsg::StreamFrame { id, seq, width, height, jpeg_b64 } => {
            h.stream_frame(sess_id, &id, StreamEvent::Full { seq, width, height, jpeg_b64 });
        }
        AgentStreamMsg::StreamDelta { id, seq, tile, tiles } => {
            h.stream_frame(sess_id, &id, StreamEvent::Delta { seq, tile, tiles });
        }
        AgentStreamMsg::StreamEnd { id, reason } => {
            h.stream_frame(sess_id, &id, StreamEvent::Ended { reason });
        }
    }
    true
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pty_out_roundtrip() {
        let msg = parse_agent_message("PTY_OUT|p1|aGVsbG8=").unwrap();
        assert_eq!(msg, AgentStreamMsg::PtyOut { id: "p1".into(), data: b"hello".to_vec() });
    }

    #[test]
    fn parse_pty_exit() {
        let msg = parse_agent_message("PTY_EXIT|p1|-1").unwrap();
        assert_eq!(msg, AgentStreamMsg::PtyExit { id: "p1".into(), code: -1 });
        assert!(parse_agent_message("PTY_EXIT|p1|xx").is_none());
    }

    #[test]
    fn parse_stream_frame_and_delta() {
        let msg = parse_agent_message("STREAM_FRAME|s1|7|1920|1080|QUJD").unwrap();
        assert_eq!(msg, AgentStreamMsg::StreamFrame {
            id: "s1".into(), seq: 7, width: 1920, height: 1080, jpeg_b64: "QUJD".into(),
        });

        let msg = parse_agent_message("STREAM_DELTA|s1|8|64|0,0,AA;64,128,BB").unwrap();
        assert_eq!(msg, AgentStreamMsg::StreamDelta {
            id: "s1".into(), seq: 8, tile: 64,
            tiles: vec![(0, 0, "AA".into()), (64, 128, "BB".into())],
        });

        let msg = parse_agent_message("STREAM_END|s1|stopped").unwrap();
        assert_eq!(msg, AgentStreamMsg::StreamEnd { id: "s1".into(), reason: "stopped".into() });
    }

    #[test]
    fn plain_output_is_not_intercepted() {
        assert!(parse_agent_message("hello world").is_none());
        // Mentioning a prefix mid-string must not parse.
        assert!(parse_agent_message("note: PTY_OUT|x|AA").is_none());
        // Unknown pty-ish prefixes fall through.
        assert!(parse_agent_message("PTY_OPENED|p1|120|30").is_none());
    }

    #[test]
    fn pty_lifecycle_in_hub() {
        let mut h = InteractiveHub::default();
        h.register_pty(1, "p1", "cmd", 120, 30).unwrap();
        assert!(h.register_pty(1, "p1", "cmd", 120, 30).is_err(), "duplicate id rejected");

        let mut rx = h.subscribe_pty(1, "p1").unwrap();
        h.pty_output(1, "p1", b"out".to_vec());
        assert_eq!(rx.try_recv().unwrap(), PtyEvent::Output(b"out".to_vec()));

        h.pty_exited(1, "p1", 3);
        assert_eq!(rx.try_recv().unwrap(), PtyEvent::Exited(3));
        assert_eq!(h.pty_alive(1, "p1"), Some(false));

        let list = h.list_ptys(1);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].exit_code, Some(3));
        assert!(h.list_ptys(2).is_empty(), "sessions are isolated");

        h.remove_pty(1, "p1");
        assert!(h.subscribe_pty(1, "p1").is_none());
    }

    #[test]
    fn pty_per_session_cap() {
        let mut h = InteractiveHub::default();
        for i in 0..MAX_PTY_PER_SESSION {
            h.register_pty(1, &format!("p{}", i), "cmd", 80, 24).unwrap();
        }
        assert!(h.register_pty(1, "overflow", "cmd", 80, 24).is_err());
        // ...but another session still has room.
        assert!(h.register_pty(2, "p0", "cmd", 80, 24).is_ok());
    }

    #[test]
    fn stream_lifecycle_in_hub() {
        let mut h = InteractiveHub::default();
        h.register_stream(1, "s1", 5, 60, None).unwrap();
        let mut rx = h.subscribe_stream(1, "s1").unwrap();

        h.stream_frame(1, "s1", StreamEvent::Full { seq: 1, width: 8, height: 8, jpeg_b64: "AA".into() });
        assert_eq!(h.list_streams(1)[0].last_seq, 1);
        assert!(matches!(rx.try_recv().unwrap(), StreamEvent::Full { seq: 1, .. }));

        h.stream_frame(1, "s1", StreamEvent::Ended { reason: "stopped".into() });
        assert!(!h.list_streams(1)[0].active);

        h.remove_stream(1, "s1");
        assert!(h.subscribe_stream(1, "s1").is_none());
    }

    #[test]
    fn route_agent_message_dispatches_and_consumes() {
        let sess = 999_001;
        lock_hub().register_pty(sess, "px", "cmd", 80, 24).unwrap();
        assert!(!route_agent_message(sess, "plain output"));
        assert!(route_agent_message(sess, "PTY_OUT|px|aGk="));
        assert!(route_agent_message(sess, "PTY_EXIT|px|0"));
        assert_eq!(lock_hub().pty_alive(sess, "px"), Some(false));
        // Unknown ids are still consumed (prefix matched) - the hub drops them.
        assert!(route_agent_message(sess, "PTY_OUT|ghost|aGk="));
        lock_hub().drop_session(sess);
    }

    #[test]
    fn drop_session_clears_everything() {
        let sess = 999_002;
        lock_hub().register_pty(sess, "p", "cmd", 80, 24).unwrap();
        lock_hub().register_stream(sess, "s", 5, 60, None).unwrap();
        lock_hub().drop_session(sess);
        assert!(lock_hub().list_ptys(sess).is_empty());
        assert!(lock_hub().list_streams(sess).is_empty());
    }

    #[test]
    fn event_lines_are_single_line_json() {
        let line = pty_event_line(&PtyEvent::Output(b"hi".to_vec()));
        assert!(!line.contains('\n'));
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["type"], "out");
        assert_eq!(v["data"], "aGk=");

        let line = stream_event_line(&StreamEvent::Delta {
            seq: 2, tile: 64, tiles: vec![(0, 0, "AA".into())],
        });
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["type"], "delta");
        assert_eq!(v["tiles"][0]["x"], 0);
    }
}
