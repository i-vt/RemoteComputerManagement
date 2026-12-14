// tests/test_a1_interactive.rs
//
// Integration tests for the interactive-access feature set :
// - server hub wiring: agent wire messages route into PTY/stream
// registries and reach subscribers
// - route auth: viewers are rejected from every mutating route
// - route validation: bad ids / channel mismatches / unknown sessions
//
// Route handlers are exercised directly against a real ApiContext (same
// pattern as test_w2_auth.rs). The hub is process-global, so tests use
// distinct session id ranges to stay isolated.

use rcm::agent::input::InputEvent;
use rcm::api::middleware::OperatorInfo;
use rcm::api::routes::interactive;
use rcm::api::state::ApiContext;
use rcm::database;
use rcm::server::interactive as hub;
use rcm::server::listeners::ListenerManager;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

// ── Scaffolding ─────────────────────────────────────────────────────────────

fn temp_db() -> database::DbPool {
    let path = format!("/tmp/rcm_a1int_{}.db", uuid::Uuid::new_v4());
    let manager = r2d2_sqlite::SqliteConnectionManager::file(&path)
        .with_init(|c| c.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;"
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
    let sessions: rcm::common::SharedSessions = Arc::new(dashmap::DashMap::new());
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

fn viewer() -> OperatorInfo {
    OperatorInfo { id: 2, username: "viewer".into(), role: "viewer".into() }
}

fn operator() -> OperatorInfo {
    OperatorInfo { id: 1, username: "op".into(), role: "operator".into() }
}

// ── Hub wiring ──────────────────────────────────────────────────────────────

#[test]
fn hub_routes_pty_output_to_subscriber() {
    let sess = 888_001;
    hub::lock_hub().register_pty(sess, "pt1", "cmd", 120, 30).unwrap();
    let mut rx = hub::lock_hub().subscribe_pty(sess, "pt1").unwrap();

    assert!(hub::route_agent_message(sess, "PTY_OUT|pt1|aGVsbG8="));
    let ev = rx.try_recv().unwrap();
    let line = hub::pty_event_line(&ev);
    assert!(line.contains("\"type\":\"out\""), "unexpected line: {}", line);

    // Plain command output is never intercepted.
    assert!(!hub::route_agent_message(sess, "C:\\Users> dir"));
    assert!(rx.try_recv().is_err());

    assert!(hub::route_agent_message(sess, "PTY_EXIT|pt1|0"));
    assert_eq!(hub::lock_hub().pty_alive(sess, "pt1"), Some(false));
    hub::lock_hub().drop_session(sess);
}

#[test]
fn hub_routes_stream_frames_to_subscriber() {
    let sess = 888_002;
    hub::lock_hub().register_stream(sess, "st1", 5, 60, None).unwrap();
    let mut rx = hub::lock_hub().subscribe_stream(sess, "st1").unwrap();

    assert!(hub::route_agent_message(sess, "STREAM_FRAME|st1|1|640|480|QUJD"));
    match rx.try_recv().unwrap() {
        hub::StreamEvent::Full { seq, width, .. } => {
            assert_eq!(seq, 1);
            assert_eq!(width, 640);
        }
        other => panic!("unexpected event: {:?}", other),
    }

    assert!(hub::route_agent_message(sess, "STREAM_DELTA|st1|2|64|0,0,AA"));
    assert!(matches!(rx.try_recv().unwrap(), hub::StreamEvent::Delta { seq: 2, .. }));

    assert!(hub::route_agent_message(sess, "STREAM_END|st1|stopped"));
    assert!(matches!(rx.try_recv().unwrap(), hub::StreamEvent::Ended { .. }));
    assert!(!hub::lock_hub().list_streams(sess)[0].active);
    hub::lock_hub().drop_session(sess);
}

// ── Route auth (viewers rejected) ───────────────────────────────────────────

#[tokio::test]
async fn viewer_cannot_open_pty() {
    let state = test_ctx();
    let resp = interactive::open_pty(
        State(state), Extension(viewer()), Path(1),
        Json(interactive::PtyOpenRequest { shell: None, cols: None, rows: None }),
    ).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn viewer_cannot_write_resize_close() {
    let state = test_ctx();
    let resp = interactive::pty_write(
        State(state.clone()), Extension(viewer()), Path((1, "p1".into())),
        Json(serde_json::json!({ "data_b64": "aGk=" })),
    ).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = interactive::pty_resize(
        State(state.clone()), Extension(viewer()), Path((1, "p1".into())),
        Json(serde_json::json!({ "cols": 100, "rows": 40 })),
    ).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = interactive::pty_close(
        State(state), Extension(viewer()), Path((1, "p1".into())),
    ).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn viewer_cannot_stream_or_inject() {
    let state = test_ctx();
    let resp = interactive::start_stream(
        State(state.clone()), Extension(viewer()), Path(1),
        Json(interactive::StreamStartRequest { fps: None, quality: None, monitor: None }),
    ).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = interactive::stop_stream(
        State(state.clone()), Extension(viewer()), Path(1),
        Json(interactive::StreamStopRequest { stream_id: None }),
    ).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = interactive::input_mouse(
        State(state.clone()), Extension(viewer()), Path(1),
        Json(InputEvent::MouseMove { x: 0.5, y: 0.5 }),
    ).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = interactive::input_key(
        State(state), Extension(viewer()), Path(1),
        Json(InputEvent::Key { vk: 13, down: true }),
    ).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

// ── Route validation ────────────────────────────────────────────────────────

#[tokio::test]
async fn open_pty_unknown_session_is_404() {
    let state = test_ctx();
    let resp = interactive::open_pty(
        State(state), Extension(operator()), Path(424_242),
        Json(interactive::PtyOpenRequest { shell: Some("cmd".into()), cols: None, rows: None }),
    ).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn open_pty_rejects_framing_chars_in_shell() {
    let state = test_ctx();
    let resp = interactive::open_pty(
        State(state), Extension(operator()), Path(1),
        Json(interactive::PtyOpenRequest {
            shell: Some("powershell|evil".into()), cols: None, rows: None,
        }),
    ).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn pty_write_rejects_bad_id_and_bad_b64() {
    let state = test_ctx();
    let resp = interactive::pty_write(
        State(state.clone()), Extension(operator()), Path((1, "bad|id".into())),
        Json(serde_json::json!({ "data_b64": "aGk=" })),
    ).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp = interactive::pty_write(
        State(state), Extension(operator()), Path((1, "ok-id".into())),
        Json(serde_json::json!({ "data_b64": "!!!notb64!!!" })),
    ).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn input_channel_mismatch_is_400() {
    let state = test_ctx();
    // Key event on the mouse channel.
    let resp = interactive::input_mouse(
        State(state.clone()), Extension(operator()), Path(1),
        Json(InputEvent::Key { vk: 13, down: true }),
    ).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    // Mouse event on the key channel.
    let resp = interactive::input_key(
        State(state), Extension(operator()), Path(1),
        Json(InputEvent::MouseMove { x: 0.5, y: 0.5 }),
    ).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn input_valid_event_unknown_session_is_404() {
    let state = test_ctx();
    let resp = interactive::input_mouse(
        State(state), Extension(operator()), Path(424_243),
        Json(InputEvent::MouseButton {
            button: rcm::agent::input::MouseButton::Left, down: true, x: 0.1, y: 0.2,
        }),
    ).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pty_list_and_stream_list_are_empty_for_unknown_session() {
    let state = test_ctx();
    let resp = interactive::list_or_stream_pty(
        State(state.clone()), Path(424_244),
        Query(interactive::PtyStreamQuery { stream: None, id: None }),
    ).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = interactive::list_or_stream_screen(
        State(state), Path(424_244),
        Query(interactive::PtyStreamQuery { stream: None, id: None }),
    ).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn stream_attach_unknown_id_is_404() {
    let state = test_ctx();
    let resp = interactive::list_or_stream_pty(
        State(state.clone()), Path(424_245),
        Query(interactive::PtyStreamQuery { stream: Some("1".into()), id: Some("nope".into()) }),
    ).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = interactive::list_or_stream_screen(
        State(state), Path(424_245),
        Query(interactive::PtyStreamQuery { stream: Some("1".into()), id: Some("nope".into()) }),
    ).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pty_stream_attach_streams_events_as_ndjson() {
    use axum::body::HttpBody;
    let state = test_ctx();
    let sess = 888_003;
    hub::lock_hub().register_pty(sess, "ptx", "cmd", 80, 24).unwrap();

    let resp = interactive::list_or_stream_pty(
        State(state), Path(sess),
        Query(interactive::PtyStreamQuery { stream: Some("1".into()), id: Some("ptx".into()) }),
    ).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Push an output event + exit; the chunked body must carry both lines
    // and then end.
    hub::lock_hub().pty_output(sess, "ptx", b"hello".to_vec());
    hub::lock_hub().pty_exited(sess, "ptx", 0);

    let mut body = resp.into_body();
    let mut collected = Vec::new();
    while let Some(chunk) = body.data().await {
        collected.extend_from_slice(&chunk.unwrap());
    }
    let text = String::from_utf8(collected).unwrap();
    assert!(text.contains("\"type\":\"out\""), "body: {}", text);
    assert!(text.contains("\"type\":\"exit\""), "body: {}", text);
    hub::lock_hub().drop_session(sess);
}
