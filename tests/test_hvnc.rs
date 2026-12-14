// tests/test_hvnc.rs
//
// HVNC integration tests against the API route layer:
// - RBAC: viewer role is rejected by every mutating HVNC route
// - 404 for unknown sessions, 400 for malformed input events
// - tasking commands are queued on the session channel in the exact wire
// format the agent parses (round-tripped through the agent protocol)
// - the registry feeds status/clipboard/stream routes
//
// The auth middleware itself (API key -> OperatorInfo) is router-level and
// covered by test_w2_auth; these tests exercise the HVNC handlers directly
// with injected OperatorInfo values, same convention as the W2 suites.

use rcm::agent::handlers::hvnc as proto;
use rcm::api::middleware::OperatorInfo;
use rcm::api::routes::hvnc;
use rcm::api::state::ApiContext;
use rcm::common::{session_command_channel, Session, SessionCommandReceiver, SessionTransport, SharedSessions};
use rcm::database;
use rcm::server::listeners::ListenerManager;
use rcm::server::session::hvnc as reg;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

// ── Scaffolding ─────────────────────────────────────────────────────────────

fn temp_db() -> database::DbPool {
    let path = format!("/tmp/rcm_hvnc_{}.db", uuid::Uuid::new_v4());
    let manager = r2d2_sqlite::SqliteConnectionManager::file(&path)
        .with_init(|c| c.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;"
        ));
    let pool = r2d2::Pool::builder().max_size(2).build(manager).unwrap();
    let conn = pool.get().unwrap();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, operator_id INTEGER,
            operator_name TEXT, action TEXT NOT NULL, target_session INTEGER,
            details TEXT, timestamp TEXT NOT NULL
         );"
    ).unwrap();
    drop(conn);
    pool
}

fn test_ctx() -> Arc<ApiContext> {
    let pool = temp_db();
    let sessions: SharedSessions = Arc::new(dashmap::DashMap::new());
    let results = Arc::new(Mutex::new(HashMap::new()));
    let mgr = ListenerManager::new(
        pool.clone(), sessions.clone(), results.clone(), vec![], vec![], vec![],
    );
    Arc::new(ApiContext {
        sessions,
        db: pool,
        results,
        proxies: Arc::new(Mutex::new(HashMap::new())),
        rportfwds: Arc::new(Mutex::new(HashMap::new())),
        listener_mgr: Arc::new(tokio::sync::Mutex::new(mgr)),
        login_limiter: Arc::new(Mutex::new(HashMap::new())),
        build_jobs: Arc::new(Mutex::new(HashMap::new())),
        payload_links: Arc::new(Mutex::new(HashMap::new())),
        dl_limiter: Arc::new(Mutex::new(HashMap::new())),
    })
}

fn operator() -> OperatorInfo {
    OperatorInfo { id: 1, username: "op".into(), role: "operator".into() }
}

fn viewer() -> OperatorInfo {
    OperatorInfo { id: 2, username: "look".into(), role: "viewer".into() }
}

/// Insert a live session whose command channel the test owns.
fn insert_session(ctx: &ApiContext, id: u32) -> SessionCommandReceiver {
    let (tx, rx) = session_command_channel(8);
    ctx.sessions.insert(id, Session {
        id,
        transport: SessionTransport::Tls,
        computer_id: format!("comp-{}", id),
        addr: "127.0.0.1:4444".parse().unwrap(),
        hostname: format!("host-{}", id),
        os: "windows".into(),
        tx,
        signing_key: ed25519_dalek::SigningKey::from_bytes(&[id as u8; 32]),
        parent_id: None,
        last_seen: Arc::new(std::sync::atomic::AtomicI64::new(0)),
        interfaces: Vec::new(),
        hibernation_mode: false,
        dep_abi: String::new(),
        platform: "windows".into(),
        capabilities: Vec::new(),
        cached_deps: Vec::new(),
    });
    rx
}

/// Answer the queued command's callback the way the session handler does.
async fn answer_queued(rx: &mut SessionCommandReceiver, req_id: u64) -> String {
    let (cmd, cb) = rx.recv().await.expect("command queued");
    cb.expect("callback").send(req_id).unwrap();
    cmd
}

// ── RBAC ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn mutating_routes_reject_viewer() {
    let ctx = test_ctx();

    let r = hvnc::hvnc_start(
        State(ctx.clone()), Extension(viewer()), Path(1u32),
        Json(hvnc::StartRequest::default()),
    ).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = hvnc::hvnc_stop(State(ctx.clone()), Extension(viewer()), Path(1u32)).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = hvnc::hvnc_input(
        State(ctx.clone()), Extension(viewer()), Path(1u32),
        Json(serde_json::json!([1, 0, 0])),
    ).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = hvnc::hvnc_clipboard_set(
        State(ctx.clone()), Extension(viewer()), Path(1u32),
        Json(hvnc::ClipboardSetRequest::default()),
    ).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = hvnc::hvnc_rect(
        State(ctx.clone()), Extension(viewer()), Path(1u32),
        Json(hvnc::RectRequest::default()),
    ).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn routes_404_for_unknown_session() {
    let ctx = test_ctx();
    let r = hvnc::hvnc_stop(State(ctx.clone()), Extension(operator()), Path(999u32)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = hvnc::hvnc_input(
        State(ctx.clone()), Extension(operator()), Path(999u32),
        Json(serde_json::json!([1, 0, 0])),
    ).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

// ── Tasking wire format ──────────────────────────────────────────────────────

#[tokio::test]
async fn start_queues_command_the_agent_can_parse() {
    let ctx = test_ctx();
    let mut rx = insert_session(&ctx, 42);
    let ctx2 = ctx.clone();
    let handle = tokio::spawn(async move {
        hvnc::hvnc_start(
            State(ctx2), Extension(operator()), Path(42u32),
            Json(hvnc::StartRequest {
                fps: Some(20),
                browsers: Some(vec!["chrome".into()]),
                ..Default::default()
            }),
        ).await
    });
    let cmd = answer_queued(&mut rx, 1001).await;
    let resp = handle.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let args = cmd.strip_prefix("hvnc:start ").expect("start command prefix");
    let cfg = proto::parse_start_args(args).expect("agent parse");
    assert_eq!(cfg.fps, 20);
    assert_eq!(cfg.browsers, vec!["chrome".to_string()]);
    assert!(cfg.seed_explorer, "defaults survive a partial request body");
}

#[tokio::test]
async fn stop_queues_plain_stop_command() {
    let ctx = test_ctx();
    let mut rx = insert_session(&ctx, 43);
    let ctx2 = ctx.clone();
    let handle = tokio::spawn(async move {
        hvnc::hvnc_stop(State(ctx2), Extension(operator()), Path(43u32)).await
    });
    let cmd = answer_queued(&mut rx, 1002).await;
    assert_eq!(handle.await.unwrap().status(), StatusCode::OK);
    assert_eq!(cmd, "hvnc:stop");
}

#[tokio::test]
async fn input_validates_and_queues_events() {
    let ctx = test_ctx();
    insert_session(&ctx, 44);

    // Malformed event -> 400 before any tasking.
    let r = hvnc::hvnc_input(
        State(ctx.clone()), Extension(operator()), Path(44u32),
        Json(serde_json::json!([99, 0])),
    ).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // Valid event -> queued; the agent parse round-trips it.
    let mut rx = insert_session(&ctx, 45);
    let ctx2 = ctx.clone();
    let handle = tokio::spawn(async move {
        hvnc::hvnc_input(
            State(ctx2), Extension(operator()), Path(45u32),
            Json(serde_json::json!([4, 13, true])),
        ).await
    });
    let cmd = answer_queued(&mut rx, 1003).await;
    assert_eq!(handle.await.unwrap().status(), StatusCode::OK);
    let args = cmd.strip_prefix("hvnc:input ").unwrap();
    let ev = proto::parse_input_args(args).unwrap();
    assert_eq!(ev, proto::InputEvent::Key { vk: 13, down: true });
}

#[tokio::test]
async fn clipboard_set_carries_b64_text() {
    let ctx = test_ctx();
    let mut rx = insert_session(&ctx, 46);
    let ctx2 = ctx.clone();
    let handle = tokio::spawn(async move {
        hvnc::hvnc_clipboard_set(
            State(ctx2), Extension(operator()), Path(46u32),
            Json(hvnc::ClipboardSetRequest { text: "p@ssw0rd".into() }),
        ).await
    });
    let cmd = answer_queued(&mut rx, 1004).await;
    assert_eq!(handle.await.unwrap().status(), StatusCode::OK);
    let b64 = cmd.strip_prefix("hvnc:clip set ").unwrap();
    let text = String::from_utf8(BASE64.decode(b64).unwrap()).unwrap();
    assert_eq!(text, "p@ssw0rd");
}

#[tokio::test]
async fn rect_command_format_and_validation() {
    let ctx = test_ctx();
    // Zero-size rect -> 400.
    let r = hvnc::hvnc_rect(
        State(ctx.clone()), Extension(operator()), Path(47u32),
        Json(hvnc::RectRequest { x: 0, y: 0, w: 0, h: 10 }),
    ).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    let mut rx = insert_session(&ctx, 47);
    let ctx2 = ctx.clone();
    let handle = tokio::spawn(async move {
        hvnc::hvnc_rect(
            State(ctx2), Extension(operator()), Path(47u32),
            Json(hvnc::RectRequest { x: 10, y: 20, w: 800, h: 600 }),
        ).await
    });
    let cmd = answer_queued(&mut rx, 1005).await;
    assert_eq!(handle.await.unwrap().status(), StatusCode::OK);
    assert_eq!(cmd, "hvnc:rect 10 20 800 600");
}

// ── Registry-backed reads ────────────────────────────────────────────────────

#[tokio::test]
async fn status_and_clipboard_reflect_registry() {
    let ctx = test_ctx();
    let id = 48u32;

    // Nothing yet: idle status, empty clipboard.
    let r = hvnc::hvnc_status(State(ctx.clone()), Path(id)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = hvnc::hvnc_clipboard_get(State(ctx.clone()), Path(id)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let bytes = hyper::body::to_bytes(r.into_body()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["text"], "");

    // Feed a started event and a clipboard line as the agent would.
    let ev = proto::format_event_line(proto::EVENT_STARTED, &serde_json::json!({ "desktop": "d99" }));
    assert!(reg::intercept_wire(id, &ev));
    let clip = proto::format_clip_line(5, &BASE64.encode("hidden-clip"));
    assert!(reg::intercept_wire(id, &clip));

    let r = hvnc::hvnc_status(State(ctx.clone()), Path(id)).await;
    let bytes = hyper::body::to_bytes(r.into_body()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "running");
    assert_eq!(v["desktop"], "d99");

    let r = hvnc::hvnc_clipboard_get(State(ctx.clone()), Path(id)).await;
    let bytes = hyper::body::to_bytes(r.into_body()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["text"], "hidden-clip");
    assert_eq!(v["seq"], 5u64);
}

#[tokio::test]
async fn stream_single_frame_404_then_200() {
    let ctx = test_ctx();
    let id = 49u32;
    let q = HashMap::new();

    let r = hvnc::hvnc_stream(State(ctx.clone()), Path(id), Query(q.clone())).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Feed one frame.
    let meta = proto::FrameMeta { seq: 1, ts_ms: 0, rect: proto::ViewRect { x: 0, y: 0, w: 4, h: 4 } };
    let line = proto::format_frame_line(&meta, &BASE64.encode(b"\xFF\xD8\xFF\xD9"));
    assert!(reg::intercept_wire(id, &line));

    let r = hvnc::hvnc_stream(State(ctx.clone()), Path(id), Query(q)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers().get(axum::http::header::CONTENT_TYPE).unwrap(),
        "image/jpeg"
    );
    let bytes = hyper::body::to_bytes(r.into_body()).await.unwrap();
    assert_eq!(bytes.as_ref(), b"\xFF\xD8\xFF\xD9");
}

#[tokio::test]
async fn stream_subscribe_yields_mjpeg_parts() {
    let ctx = test_ctx();
    let id = 50u32;
    let _rx = insert_session(&ctx, id);

    let mut q = HashMap::new();
    q.insert("subscribe".to_string(), "1".to_string());
    let r = hvnc::hvnc_stream(State(ctx.clone()), Path(id), Query(q)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let ct = r.headers().get(axum::http::header::CONTENT_TYPE).unwrap().to_str().unwrap();
    assert!(ct.starts_with("multipart/x-mixed-replace"), "ct: {}", ct);

    // Feed a frame after subscribing; the first body chunk must be an
    // MJPEG part containing the JPEG bytes.
    let meta = proto::FrameMeta { seq: 2, ts_ms: 0, rect: proto::ViewRect { x: 0, y: 0, w: 8, h: 8 } };
    let line = proto::format_frame_line(&meta, &BASE64.encode(b"\xFF\xD8frame"));
    assert!(reg::intercept_wire(id, &line));

    use axum::body::HttpBody as _;
    let mut body = r.into_body();
    let chunk = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        body.data(),
    ).await.expect("chunk within 2s").expect("open stream").expect("chunk ok");
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.starts_with("--hvncframe\r\n"), "part header: {:?}", &text[..text.len().min(40)]);
    assert!(text.contains("Content-Type: image/jpeg"));
    // b"\xFF\xD8frame" is 7 bytes; window size must equal the needle
    // length or the slice comparison can never match.
    let needle = b"\xFF\xD8frame".as_slice();
    assert!(chunk.windows(needle.len()).any(|w| w == needle));
}

#[tokio::test]
async fn stream_subscribe_404_for_dead_session() {
    let ctx = test_ctx();
    let mut q = HashMap::new();
    q.insert("subscribe".to_string(), "1".to_string());
    let r = hvnc::hvnc_stream(State(ctx.clone()), Path(999u32), Query(q)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}
