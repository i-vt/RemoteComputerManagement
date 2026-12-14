// tests/test_deps_api.rs
//
// Depot API integration tests (server half of the modular dependency system):
// - /api/deps requires auth (401 without X-API-KEY, 200 with a valid key)
// - multipart upload stores a signed, encrypted dep (audited)
// - preload stages the F1 push sequence (dep_session_key, dep_key,
// dep_manifest, dep_chunk) for a live session
// - purge enqueues F1 "dep_purge <id>" and writes the ledger event
//
// The depot lives behind a process-global handle (deps::init_global keeps the
// first instance), so every test here shares one tempdir depot.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Extension, Json,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

use rcm::api::middleware::OperatorInfo;
use rcm::api::routes::deps as dep_routes;
use rcm::api::routes::operators;
use rcm::api::state::ApiContext;
use rcm::common::{session_command_channel, CachedDep, Session, SessionTransport};
use rcm::database;
use rcm::server::deps::{self, DepCipher, DepsSettings, Depot};
use rcm::server::listeners::ListenerManager;

// ── Scaffolding ─────────────────────────────────────────────────────────────

fn temp_db() -> database::DbPool {
    let path = format!("/tmp/rcm_depsapi_{}.db", uuid::Uuid::new_v4());
    let manager = r2d2_sqlite::SqliteConnectionManager::file(&path).with_init(|c| {
        c.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;",
        )
    });
    let pool = r2d2::Pool::builder().max_size(2).build(manager).unwrap();
    let conn = pool.get().unwrap();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS operators (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'operator',
            api_key TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL, last_login TEXT
         );
         CREATE TABLE IF NOT EXISTS operator_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, operator_id INTEGER NOT NULL,
            key_hash TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL,
            FOREIGN KEY(operator_id) REFERENCES operators(id) ON DELETE CASCADE
         );
         CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, operator_id INTEGER,
            operator_name TEXT, action TEXT NOT NULL, target_session INTEGER,
            details TEXT, timestamp TEXT NOT NULL
         );",
    )
    .unwrap();
    conn.execute_batch(database::SESSION_DEPS_DDL).unwrap();
    drop(conn);
    pool
}

fn test_ctx() -> Arc<ApiContext> {
    let pool = temp_db();
    let sessions: rcm::common::SharedSessions = Arc::new(dashmap::DashMap::new());
    let results = Arc::new(Mutex::new(HashMap::new()));
    let mgr = ListenerManager::new(
        pool.clone(),
        sessions.clone(),
        results.clone(),
        vec![],
        vec![],
        vec![],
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

fn seed_operator(ctx: &Arc<ApiContext>, role: &str) -> (OperatorInfo, String) {
    let conn = ctx.db.get().unwrap();
    let hash = operators::hash_password("hunter2").unwrap();
    let key = format!("key-{}", uuid::Uuid::new_v4());
    let id = database::create_operator(&conn, "op", &hash, role, &key).unwrap();
    (
        OperatorInfo { id, username: "op".to_string(), role: role.to_string() },
        key,
    )
}

/// Process-global depot for this test binary, seeded with "shot@1.0.0".
fn ensure_depot() -> Arc<Depot> {
    let dir = std::env::temp_dir().join(format!("rcm-depot-test-{}", std::process::id()));
    let settings = DepsSettings {
        depot_dir: dir,
        cipher: DepCipher::Aes256Gcm,
        master_key: [7u8; 32],
        preload: Vec::new(),
    };
    let depot = deps::init_global(&settings).expect("depot init");
    if depot.get("shot", "1.0.0").is_none() {
        depot
            .add(
                "shot",
                "1.0.0",
                "rhai",
                vec!["linux-x86_64".to_string()],
                vec!["screenshot".to_string()],
                "1.0.0",
                "0.1.0",
                b"print(\"hello from shot\")",
                "test",
            )
            .unwrap();
    }
    depot
}

fn insert_live_session(
    ctx: &Arc<ApiContext>,
    sid: u32,
) -> tokio::sync::mpsc::Receiver<(
    String,
    Option<tokio::sync::oneshot::Sender<u64>>,
)> {
    let (tx, rx) = session_command_channel(64);
    ctx.sessions.insert(
        sid,
        Session {
            id: sid,
            transport: SessionTransport::Http,
            computer_id: "cid".into(),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000),
            hostname: "h".into(),
            os: "linux".into(),
            tx,
            signing_key: ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]),
            parent_id: None,
            last_seen: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            interfaces: Vec::new(),
            hibernation_mode: false,
            dep_abi: deps::DEP_ABI.to_string(),
            platform: "linux-x86_64".into(),
            capabilities: vec!["screenshot".into()],
            cached_deps: vec![CachedDep {
                id: "old".into(),
                version: "0.1.0".into(),
                sha256: "00".repeat(32),
            }],
        },
    );
    rx
}

fn deps_app(ctx: &Arc<ApiContext>) -> axum::Router {
    axum::Router::new()
        .route("/api/deps", axum::routing::get(dep_routes::list_deps).post(dep_routes::upload_dep))
        .route_layer(axum::middleware::from_fn_with_state(
            ctx.clone(),
            rcm::api::middleware::auth,
        ))
        .with_state(ctx.clone())
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn deps_routes_require_auth_and_accept_valid_key() {
    let ctx = test_ctx();
    let (_op, key) = seed_operator(&ctx, "operator");
    ensure_depot();
    let app = deps_app(&ctx);

    // No key -> 401 (the shared middleware shape).
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/deps").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Bad key -> 401.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/deps")
                .header("X-API-KEY", "wrong")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid key -> 200 with the depot shape.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/deps")
                .header("X-API-KEY", &key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["dep_abi"], "1.0.0");
    assert_eq!(v["signing_pubkey"].as_str().unwrap().len(), 64);
    assert!(v["deps"].is_array());
}

#[tokio::test]
async fn multipart_upload_stores_signed_dep_and_audits() {
    let ctx = test_ctx();
    let (op, key) = seed_operator(&ctx, "operator");
    ensure_depot();
    let app = deps_app(&ctx);

    let boundary = "TESTBOUNDARY";
    let mut body = Vec::new();
    let mut push_field = |name: &str, value: &str| {
        body.extend_from_slice(
            format!("--{}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{}\r\n", boundary, name, value).as_bytes(),
        );
    };
    push_field("id", "updep");
    push_field("version", "2.0.0");
    push_field("kind", "py");
    push_field("platforms", "any");
    push_field("capabilities", "upload-test");
    push_field("min_agent_abi", "1.0.0");
    push_field("min_server", "0.1.0");
    body.extend_from_slice(
        format!("--{}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"p\"\r\nContent-Type: application/octet-stream\r\n\r\n", boundary).as_bytes(),
    );
    body.extend_from_slice(b"uploaded plaintext");
    body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/deps")
                .header("X-API-KEY", &key)
                .header("content-type", format!("multipart/form-data; boundary={}", boundary))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    let m: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(m["id"], "updep");
    assert_eq!(m["version"], "2.0.0");
    assert_eq!(m["kind"], "py");
    assert!(m["signature"].as_str().unwrap().len() == 128);

    // Stored, decryptable and signed.
    let depot = ensure_depot();
    let entry = depot.get("updep", "2.0.0").expect("dep stored");
    assert_eq!(depot.decrypt_entry(&entry).unwrap(), b"uploaded plaintext");
    assert_eq!(entry.added_by, "op");

    // Audit row references the uploader.
    let conn = ctx.db.get().unwrap();
    let rows = database::get_audit_log(&conn, 10);
    assert!(
        rows.iter().any(|r| r.action == "dep_add" && r.operator_name == op.username),
        "upload must be audit-logged"
    );
}

#[tokio::test]
async fn viewer_cannot_upload_or_deprecate() {
    let ctx = test_ctx();
    let (_op, _key) = seed_operator(&ctx, "viewer");
    ensure_depot();
    let op = OperatorInfo { id: 1, username: "viewer".into(), role: "viewer".into() };

    let resp = dep_routes::deprecate_dep(
        axum::extract::Path(("shot".to_string(), "1.0.0".to_string())),
        axum::extract::State(ctx.clone()),
        Extension(op),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn preload_enqueues_grant_and_chunks() {
    let ctx = test_ctx();
    let (op, _key) = seed_operator(&ctx, "operator");
    ensure_depot();
    let mut rx = insert_live_session(&ctx, 42);

    let resp = dep_routes::preload_deps(
        axum::extract::Path(42u32),
        axum::extract::State(ctx.clone()),
        Extension(op.clone()),
        Json(dep_routes::PreloadBody { ids: vec!["shot".to_string(), "missing".to_string()] }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["enqueued"][0], "shot@1.0.0");
    assert_eq!(v["skipped"][0]["id"], "missing");

    // F1 wire sequence: dep_session_key, dep_key, dep_manifest, dep_chunk.
    let (sk, _) = rx.try_recv().expect("dep_session_key enqueued");
    assert!(sk.starts_with("dep_session_key|"));
    let (dk, _) = rx.try_recv().expect("dep_key enqueued");
    assert!(dk.starts_with("dep_key|"));
    let (mf, _) = rx.try_recv().expect("dep_manifest enqueued");
    assert!(mf.starts_with("dep_manifest|"));
    let (chunk, _) = rx.try_recv().expect("dep_chunk enqueued");
    assert!(chunk.starts_with("dep_chunk|shot|1.0.0|0|1|"));

    // Ledger carries the preload event.
    let conn = ctx.db.get().unwrap();
    let rows = database::list_session_dep_events(&conn, 42);
    assert!(rows.iter().any(|r| r.event == "preload" && r.dep_id == "shot"));
}

#[tokio::test]
async fn preload_offline_session_is_404() {
    let ctx = test_ctx();
    let (op, _key) = seed_operator(&ctx, "operator");
    ensure_depot();
    let resp = dep_routes::preload_deps(
        axum::extract::Path(999u32),
        axum::extract::State(ctx.clone()),
        Extension(op),
        Json(dep_routes::PreloadBody { ids: vec!["shot".to_string()] }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn purge_enqueues_command_and_ledger() {
    let ctx = test_ctx();
    let (op, _key) = seed_operator(&ctx, "operator");
    ensure_depot();
    let mut rx = insert_live_session(&ctx, 43);

    let resp = dep_routes::purge_deps(
        axum::extract::Path(43u32),
        axum::extract::State(ctx.clone()),
        Extension(op.clone()),
        Some(Json(dep_routes::PurgeBody { ids: vec!["shot".to_string()] })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let (cmd, _) = rx.try_recv().expect("purge command enqueued");
    assert_eq!(cmd, "dep_purge shot");

    let conn = ctx.db.get().unwrap();
    let rows = database::list_session_dep_events(&conn, 43);
    assert!(rows.iter().any(|r| r.event == "purge" && r.dep_id == "shot"));

    // Offline session -> 404.
    let resp = dep_routes::purge_deps(
        axum::extract::Path(999u32),
        axum::extract::State(ctx.clone()),
        Extension(op),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn session_modules_merges_reported_state_and_ledger() {
    let ctx = test_ctx();
    let _rx = insert_live_session(&ctx, 44);
    {
        let conn = ctx.db.get().unwrap();
        database::record_dep_event(&conn, 44, "shot", "1.0.0", None, "grant").unwrap();
    }
    let resp = dep_routes::session_modules(
        axum::extract::Path(44u32),
        axum::extract::State(ctx.clone()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["live"]["dep_abi"], deps::DEP_ABI);
    assert_eq!(v["live"]["platform"], "linux-x86_64");
    assert_eq!(v["live"]["capabilities"][0], "screenshot");
    assert_eq!(v["live"]["cached_deps"][0]["id"], "old");
    assert_eq!(v["ledger"][0]["event"], "grant");

    // Offline session: live is null, ledger still returned.
    let resp = dep_routes::session_modules(
        axum::extract::Path(777u32),
        axum::extract::State(ctx.clone()),
    )
    .await;
    let body = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["live"].is_null());
}
