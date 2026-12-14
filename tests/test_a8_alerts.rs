// tests/test_a8_alerts.rs
//
// keyword-alert route tests:
// - /api/alerts requires a valid X-API-KEY (401 without one)
// - rule create requires an operator/admin role (403 for viewer)
// - create validates fields (400 on a bad regex) and round-trips
//
// The router mirrors the production wiring in api::mod: alerts routes
// behind the real auth middleware, temp SQLite for operator tables.

use rcm::api::middleware::OperatorInfo;
use rcm::api::routes::{alerts, operators};
use rcm::api::state::ApiContext;
use rcm::database;
use rcm::server::listeners::ListenerManager;

use axum::{
    extract::State,
    http::StatusCode,
    Extension, Json,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

// ── Scaffolding ─────────────────────────────────────────────────────────────

fn temp_db() -> database::DbPool {
    let path = format!("/tmp/rcm_a8alerts_{}.db", uuid::Uuid::new_v4());
    let manager = r2d2_sqlite::SqliteConnectionManager::file(&path)
        .with_init(|c| c.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;"
        ));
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

fn op_info(id: i64, username: &str, role: &str) -> OperatorInfo {
    OperatorInfo { id, username: username.to_string(), role: role.to_string() }
}

/// Alerts router behind the real auth middleware, mirroring api::mod.
fn alerts_app(ctx: &Arc<ApiContext>) -> axum::Router {
    axum::Router::new()
        .route("/api/alerts", axum::routing::get(alerts::list).post(alerts::create))
        .route_layer(axum::middleware::from_fn_with_state(
            ctx.clone(),
            rcm::api::middleware::auth,
        ))
        .with_state(ctx.clone())
}

fn seed_operator(ctx: &Arc<ApiContext>, role: &str) -> (OperatorInfo, String) {
    let conn = ctx.db.get().unwrap();
    let hash = operators::hash_password("pw-12345678").unwrap();
    let key = format!("key-{}", uuid::Uuid::new_v4());
    let name = format!("op-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    let id = database::create_operator(&conn, &name, &hash, role, &key).unwrap();
    (op_info(id, &name, role), key)
}

fn rule_body() -> alerts::RuleBody {
    alerts::RuleBody {
        name: "aws-key".to_string(),
        scope: "global".to_string(),
        session_id: None,
        source: "result".to_string(),
        pattern: r"AKIA[0-9A-Z]{16}".to_string(),
        is_regex: true,
        severity: "high".to_string(),
        webhook_url: None,
        enabled: true,
    }
}

// ── Middleware-level auth ────────────────────────────────────────────────────

#[tokio::test]
async fn alerts_routes_reject_missing_and_invalid_keys() {
    use tower::ServiceExt;
    let ctx = test_ctx();
    let (_op, _key) = seed_operator(&ctx, "operator");
    let app = alerts_app(&ctx);

    // No X-API-KEY header -> 401.
    let resp = app.clone().oneshot(
        axum::http::Request::builder()
            .uri("/api/alerts")
            .body(axum::body::Body::empty())
            .unwrap(),
    ).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Garbage key -> 401 (no operator row resolves).
    let resp = app.clone().oneshot(
        axum::http::Request::builder()
            .uri("/api/alerts")
            .header("X-API-KEY", "not-a-real-key")
            .body(axum::body::Body::empty())
            .unwrap(),
    ).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid operator key -> 200 with an empty rule list.
    let (_op, key) = seed_operator(&ctx, "operator");
    let resp = app.oneshot(
        axum::http::Request::builder()
            .uri("/api/alerts")
            .header("X-API-KEY", &key)
            .body(axum::body::Body::empty())
            .unwrap(),
    ).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

// ── Handler-level RBAC and validation ────────────────────────────────────────

#[tokio::test]
async fn create_rejects_viewer_role() {
    let ctx = test_ctx();
    let (viewer, _key) = seed_operator(&ctx, "viewer");
    let resp = alerts::create(
        State(ctx.clone()),
        Extension(viewer),
        Json(rule_body()),
    ).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn create_validates_pattern_and_round_trips() {
    let ctx = test_ctx();
    let (op, _key) = seed_operator(&ctx, "operator");

    // Bad regex -> 400, nothing stored.
    let mut bad = rule_body();
    bad.pattern = "([unclosed".to_string();
    let resp = alerts::create(
        State(ctx.clone()),
        Extension(op.clone()),
        Json(bad),
    ).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Valid rule -> 201 and listed.
    let resp = alerts::create(
        State(ctx.clone()),
        Extension(op.clone()),
        Json(rule_body()),
    ).await;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let resp = alerts::list(State(ctx.clone())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let rules = v.as_array().expect("rule list is an array");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["name"], "aws-key");
    assert_eq!(rules[0]["is_regex"], true);
}

#[tokio::test]
async fn update_and_delete_follow_create() {
    let ctx = test_ctx();
    let (op, _key) = seed_operator(&ctx, "operator");

    let resp = alerts::create(
        State(ctx.clone()),
        Extension(op.clone()),
        Json(rule_body()),
    ).await;
    let body = hyper::body::to_bytes(resp.into_body()).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let id = v["id"].as_i64().expect("id in create response");

    // Update flips severity and disables the rule.
    let mut updated = rule_body();
    updated.severity = "critical".to_string();
    updated.enabled = false;
    let resp = alerts::update(
        axum::extract::Path(id),
        State(ctx.clone()),
        Extension(op.clone()),
        Json(updated),
    ).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let conn = ctx.db.get().unwrap();
    let rule = rcm::server::alerts::get_rule(&conn, id).expect("rule exists");
    assert_eq!(rule.severity, "critical");
    assert!(!rule.enabled);
    drop(conn);

    // Unknown id -> 404 on both update and delete.
    let resp = alerts::delete(
        axum::extract::Path(9999),
        State(ctx.clone()),
        Extension(op.clone()),
    ).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = alerts::delete(
        axum::extract::Path(id),
        State(ctx.clone()),
        Extension(op),
    ).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
}
