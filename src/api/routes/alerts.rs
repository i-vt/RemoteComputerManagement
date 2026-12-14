// src/api/routes/alerts.rs
//
// CRUD routes for the keyword-alert engine (src/server/alerts.rs).
//
// Routes (all protected by X-API-KEY middleware):
// GET /api/alerts - list rules
// POST /api/alerts - create rule (operator+)
// PUT /api/alerts/:id - full update (operator+)
// DELETE /api/alerts/:id - delete rule, keep fired events (operator+)
// GET /api/alerts/active - unread count + latest unread events (bell icon)
// GET /api/alerts/events - event feed (?limit=, ?unread=1)
// POST /api/alerts/events/:id/read - mark one event read
// POST /api/alerts/events/read_all - mark every event read

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::api::middleware::OperatorInfo;
use crate::api::state::ApiContext;
use crate::server::alerts;

// ── helpers ──────────────────────────────────────────────────────────────────

macro_rules! db {
    ($state:expr) => {
        match $state.db.get() {
            Ok(c)  => c,
            Err(_) => return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db pool exhausted"}))
            ).into_response(),
        }
    };
}

fn forbid() -> Response {
    (StatusCode::FORBIDDEN,
     Json(serde_json::json!({"error": "Insufficient permissions"}))).into_response()
}

fn bad_request(msg: impl Into<String>) -> Response {
    (StatusCode::BAD_REQUEST,
     Json(serde_json::json!({"error": msg.into()}))).into_response()
}

fn internal_error(msg: impl Into<String>) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR,
     Json(serde_json::json!({"error": msg.into()}))).into_response()
}

// ── DTO ──────────────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct RuleDto {
    id: i64,
    name: String,
    scope: String,
    session_id: Option<u32>,
    source: String,
    pattern: String,
    is_regex: bool,
    severity: String,
    webhook_url: Option<String>,
    enabled: bool,
}

impl From<alerts::AlertRule> for RuleDto {
    fn from(r: alerts::AlertRule) -> Self {
        Self {
            id: r.id, name: r.name, scope: r.scope, session_id: r.session_id,
            source: r.source, pattern: r.pattern, is_regex: r.is_regex,
            severity: r.severity, webhook_url: r.webhook_url, enabled: r.enabled,
        }
    }
}

#[derive(Serialize)]
struct EventDto {
    id: i64,
    rule_id: i64,
    rule_name: String,
    session_id: u32,
    source: String,
    severity: String,
    snippet: String,
    webhook_status: String,
    created_at: i64,
    read: bool,
}

impl From<alerts::AlertEvent> for EventDto {
    fn from(e: alerts::AlertEvent) -> Self {
        Self {
            id: e.id, rule_id: e.rule_id, rule_name: e.rule_name,
            session_id: e.session_id, source: e.source, severity: e.severity,
            snippet: e.snippet, webhook_status: e.webhook_status,
            created_at: e.created_at, read: e.read,
        }
    }
}

#[derive(Deserialize)]
pub struct RuleBody {
    pub name: String,
    pub scope: String,
    pub session_id: Option<u32>,
    pub source: String,
    pub pattern: String,
    #[serde(default)]
    pub is_regex: bool,
    pub severity: String,
    pub webhook_url: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool { true }

impl RuleBody {
    fn normalized_webhook(&self) -> Option<&str> {
        self.webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
    }
}

// ── handlers ─────────────────────────────────────────────────────────────────

/// GET /api/alerts
pub async fn list(State(state): State<Arc<ApiContext>>) -> Response {
    let conn = db!(state);
    if let Err(e) = alerts::ensure_schema(&conn) {
        return internal_error(e.to_string());
    }
    let rows: Vec<RuleDto> = alerts::list_rules(&conn).into_iter().map(Into::into).collect();
    (StatusCode::OK, Json(rows)).into_response()
}

/// POST /api/alerts
pub async fn create(
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Json(body): Json<RuleBody>,
) -> Response {
    if !operator.can_execute() {
        return forbid();
    }
    let webhook = body.normalized_webhook();
    if let Err(e) = alerts::validate_rule_fields(
        &body.name, &body.scope, body.session_id, &body.source,
        &body.pattern, body.is_regex, &body.severity, webhook,
    ) {
        return bad_request(e);
    }
    let conn = db!(state);
    if let Err(e) = alerts::ensure_schema(&conn) {
        return internal_error(e.to_string());
    }
    match alerts::insert_rule(
        &conn, body.name.trim(), &body.scope, body.session_id, &body.source,
        &body.pattern, body.is_regex, &body.severity, webhook, body.enabled,
    ) {
        Ok(id) => (StatusCode::CREATED, Json(serde_json::json!({"id": id}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR,
                   Json(serde_json::json!({"error": e}))).into_response(),
    }
}

/// PUT /api/alerts/:id
pub async fn update(
    Path(id): Path<i64>,
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
    Json(body): Json<RuleBody>,
) -> Response {
    if !operator.can_execute() {
        return forbid();
    }
    let webhook = body.normalized_webhook();
    if let Err(e) = alerts::validate_rule_fields(
        &body.name, &body.scope, body.session_id, &body.source,
        &body.pattern, body.is_regex, &body.severity, webhook,
    ) {
        return bad_request(e);
    }
    let conn = db!(state);
    if let Err(e) = alerts::ensure_schema(&conn) {
        return internal_error(e.to_string());
    }
    match alerts::update_rule(
        &conn, id, body.name.trim(), &body.scope, body.session_id, &body.source,
        &body.pattern, body.is_regex, &body.severity, webhook, body.enabled,
    ) {
        Ok(0) => (StatusCode::NOT_FOUND,
                  Json(serde_json::json!({"error": "rule not found"}))).into_response(),
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR,
                   Json(serde_json::json!({"error": e}))).into_response(),
    }
}

/// DELETE /api/alerts/:id
pub async fn delete(
    Path(id): Path<i64>,
    State(state): State<Arc<ApiContext>>,
    Extension(operator): Extension<OperatorInfo>,
) -> Response {
    if !operator.can_execute() {
        return forbid();
    }
    let conn = db!(state);
    if let Err(e) = alerts::ensure_schema(&conn) {
        return internal_error(e.to_string());
    }
    match alerts::delete_rule(&conn, id) {
        Ok(0) => (StatusCode::NOT_FOUND,
                  Json(serde_json::json!({"error": "rule not found"}))).into_response(),
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR,
                   Json(serde_json::json!({"error": e}))).into_response(),
    }
}

/// GET /api/alerts/active - poll endpoint for the bell icon.
pub async fn active(State(state): State<Arc<ApiContext>>) -> Response {
    let conn = db!(state);
    if let Err(e) = alerts::ensure_schema(&conn) {
        return internal_error(e.to_string());
    }
    let unread = alerts::unread_count(&conn);
    let events: Vec<EventDto> = alerts::list_events(&conn, 20, true)
        .into_iter().map(Into::into).collect();
    (StatusCode::OK, Json(serde_json::json!({
        "unread": unread,
        "events": events,
    }))).into_response()
}

/// GET /api/alerts/events?limit=100&unread=1
pub async fn events(
    State(state): State<Arc<ApiContext>>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let conn = db!(state);
    if let Err(e) = alerts::ensure_schema(&conn) {
        return internal_error(e.to_string());
    }
    let limit: usize = params.get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .min(500);
    let unread_only = params.get("unread").map(|v| v == "1").unwrap_or(false);
    let rows: Vec<EventDto> = alerts::list_events(&conn, limit, unread_only)
        .into_iter().map(Into::into).collect();
    (StatusCode::OK, Json(rows)).into_response()
}

/// POST /api/alerts/events/:id/read
pub async fn mark_read(
    Path(id): Path<i64>,
    State(state): State<Arc<ApiContext>>,
) -> Response {
    let conn = db!(state);
    if let Err(e) = alerts::ensure_schema(&conn) {
        return internal_error(e.to_string());
    }
    alerts::mark_event_read(&conn, id);
    StatusCode::NO_CONTENT.into_response()
}

/// POST /api/alerts/events/read_all
pub async fn mark_all_read(State(state): State<Arc<ApiContext>>) -> Response {
    let conn = db!(state);
    if let Err(e) = alerts::ensure_schema(&conn) {
        return internal_error(e.to_string());
    }
    let n = alerts::mark_all_read(&conn);
    (StatusCode::OK, Json(serde_json::json!({"marked": n}))).into_response()
}
