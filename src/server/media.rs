// src/server/media.rs
//
// BLUF: server-side registry for the non-HVNC fast-channel streams:
// screen recording (stream 1, JPEG frames) and audio loopback (stream 2,
// PCM chunks). The fast channel dispatch reassembles fragments and calls
// handle_*_raw here; the API layer reads snapshots for the panel.

use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::{DateTime, Utc};
use dashmap::DashMap;

use crate::agent::handlers::hvnc::{FrameMeta, ViewRect};

/// Audio buffer depth: 500 x 20 ms = 10 s of PCM per session.
const MAX_AUDIO_CHUNKS: usize = 500;

pub struct AudioChunk {
    pub seq: u64,
    pub ts_ms: i64,
    /// [channels, sample_rate, bits_per_sample, 0] from the agent.
    pub rect: [i32; 4],
    pub pcm: Arc<Vec<u8>>,
}

#[derive(Default)]
pub struct MediaReg {
    pub screen_frames: u64,
    pub screen_last: Option<(FrameMeta, Arc<Vec<u8>>)>,
    pub audio_chunks: VecDeque<AudioChunk>,
    pub audio_bytes: usize,
    pub updated_at: Option<DateTime<Utc>>,
}

fn registry() -> &'static DashMap<u32, MediaReg> {
    static REG: OnceLock<DashMap<u32, MediaReg>> = OnceLock::new();
    REG.get_or_init(DashMap::new)
}

/// One reassembled screen frame from the fast channel.
pub fn handle_screen_raw(sess_id: u32, meta: FrameMeta, jpeg: &[u8]) {
    let mut entry = registry().entry(sess_id).or_default();
    entry.screen_frames = entry.screen_frames.wrapping_add(1);
    entry.screen_last = Some((meta, Arc::new(jpeg.to_vec())));
    entry.updated_at = Some(Utc::now());
}

/// One reassembled audio frame (20 ms PCM) from the fast channel.
pub fn handle_audio_chunk(sess_id: u32, seq: u64, rect: [i32; 4], pcm: &[u8]) {
    let mut entry = registry().entry(sess_id).or_default();
    entry.audio_bytes = entry.audio_bytes.saturating_add(pcm.len());
    entry.audio_chunks.push_back(AudioChunk {
        seq,
        ts_ms: Utc::now().timestamp_millis(),
        rect,
        pcm: Arc::new(pcm.to_vec()),
    });
    while entry.audio_chunks.len() > MAX_AUDIO_CHUNKS {
        if let Some(old) = entry.audio_chunks.pop_front() {
            entry.audio_bytes = entry.audio_bytes.saturating_sub(old.pcm.len());
        }
    }
    entry.updated_at = Some(Utc::now());
}

pub fn latest_screen(sess_id: u32) -> Option<(FrameMeta, Arc<Vec<u8>>)> {
    registry()
        .get(&sess_id)
        .and_then(|e| e.screen_last.clone())
}

/// Operator-facing snapshot (status route).
pub fn status_json(sess_id: u32) -> serde_json::Value {
    match registry().get(&sess_id) {
        Some(e) => serde_json::json!({
            "session_id": sess_id,
            "screen": {
                "frames": e.screen_frames,
                "last": e.screen_last.as_ref().map(|(m, j)| serde_json::json!({
                    "seq": m.seq,
                    "ts_ms": m.ts_ms,
                    "bytes": j.len(),
                    "size": format!("{}x{}", m.rect.w, m.rect.h),
                })),
            },
            "audio": {
                "chunks": e.audio_chunks.len(),
                "bytes": e.audio_bytes,
                "format": e.audio_chunks.back().map(|c| serde_json::json!({
                    "channels": c.rect[0],
                    "sample_rate": c.rect[1],
                    "bits": c.rect[2],
                })),
            },
            "updated_at": e.updated_at,
        }),
        None => serde_json::json!({
            "session_id": sess_id,
            "screen": { "frames": 0, "last": null },
            "audio": { "chunks": 0, "bytes": 0, "format": null },
            "updated_at": null,
        }),
    }
}

/// Buffered audio chunks, oldest first, base64-encoded for JSON transit.
/// `limit` caps how many of the buffered chunks are returned.
pub fn audio_chunks_json(sess_id: u32, limit: usize) -> serde_json::Value {
    match registry().get(&sess_id) {
        Some(e) => {
            let total = e.audio_chunks.len();
            let skip = total.saturating_sub(limit);
            let chunks: Vec<serde_json::Value> = e
                .audio_chunks
                .iter()
                .skip(skip)
                .map(|c| {
                    serde_json::json!({
                        "seq": c.seq,
                        "ts_ms": c.ts_ms,
                        "channels": c.rect[0],
                        "sample_rate": c.rect[1],
                        "bits": c.rect[2],
                        "pcm_b64": BASE64.encode(c.pcm.as_slice()),
                    })
                })
                .collect();
            serde_json::json!({
                "session_id": sess_id,
                "total_buffered": total,
                "returned": chunks.len(),
                "chunks": chunks,
            })
        }
        None => serde_json::json!({
            "session_id": sess_id,
            "total_buffered": 0,
            "returned": 0,
            "chunks": [],
        }),
    }
}
