// src/server/alerts.rs
//
// BLUF: Keyword-alert engine. Operator-defined rules match ingested task
// results, loot file paths and keylogger dumps per session. A match is
// stored as an in-app alert event (panel bell + Alerts page) and, when the
// rule carries a webhook_url, is POSTed with a timeout, retry and
// exponential backoff.
//
// Rules live in the alert_rules table; fired matches live in alert_events.
// Both tables are created lazily with CREATE TABLE IF NOT EXISTS so this
// module needs no migration edit in database.rs.
//
// Tuning is by environment variable (see .env.example):
// RCM_ALERT_DEDUP_SECS dedup window per rule+session (300)
// RCM_ALERT_WEBHOOK_TIMEOUT_SECS per-attempt HTTP timeout (5)
// RCM_ALERT_WEBHOOK_MAX_ATTEMPTS total delivery attempts (3)
// RCM_ALERT_WEBHOOK_BACKOFF_MS first backoff delay (500)
// RCM_ALERT_WEBHOOK_BACKOFF_MAX_MS backoff cap (30000)

use rusqlite::{params, Connection};
use std::time::Duration;

use crate::database::DbPool;

// ── Logging ──────────────────────────────────────────────────────────────────
// F1 logging facade (canonical: src/logging.rs). Server-side alerts log under
// module "alerts" with no session binding.
use crate::logging::{log as rlog, Level};

// ── Model constants ──────────────────────────────────────────────────────────

pub const SOURCE_RESULT: &str = "result";
pub const SOURCE_LOOT: &str = "loot";
pub const SOURCE_KEYLOG: &str = "keylog";
pub const SOURCES: [&str; 3] = [SOURCE_RESULT, SOURCE_LOOT, SOURCE_KEYLOG];

pub const SCOPE_GLOBAL: &str = "global";
pub const SCOPE_SESSION: &str = "session";

pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

/// Max characters kept from the matched text around a hit.
pub const SNIPPET_MAX_LEN: usize = 200;

// ── Model ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct AlertRule {
    pub id: i64,
    pub name: String,
    /// "global" (all sessions) or "session" (session_id must be Some).
    pub scope: String,
    pub session_id: Option<u32>,
    /// result | loot | keylog
    pub source: String,
    pub pattern: String,
    /// false = case-insensitive substring, true = regex (case-insensitive).
    pub is_regex: bool,
    pub severity: String,
    pub webhook_url: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct AlertEvent {
    pub id: i64,
    pub rule_id: i64,
    pub rule_name: String,
    pub session_id: u32,
    pub source: String,
    pub severity: String,
    pub snippet: String,
    /// none | pending | sent | failed
    pub webhook_status: String,
    /// Unix epoch seconds.
    pub created_at: i64,
    pub read: bool,
}

// ── Environment knobs ────────────────────────────────────────────────────────

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

pub fn dedup_window_secs() -> u64 { env_u64("RCM_ALERT_DEDUP_SECS", 300) }
pub fn webhook_timeout_secs() -> u64 { env_u64("RCM_ALERT_WEBHOOK_TIMEOUT_SECS", 5) }
pub fn webhook_max_attempts() -> u32 { env_u64("RCM_ALERT_WEBHOOK_MAX_ATTEMPTS", 3) as u32 }
pub fn webhook_backoff_base_ms() -> u64 { env_u64("RCM_ALERT_WEBHOOK_BACKOFF_MS", 500) }
pub fn webhook_backoff_max_ms() -> u64 { env_u64("RCM_ALERT_WEBHOOK_BACKOFF_MAX_MS", 30_000) }

// ── Schema ───────────────────────────────────────────────────────────────────

/// Create the alert tables when they are missing. Idempotent; called on
/// every entry point so the engine works on databases that pre-date it.
pub fn ensure_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS alert_rules (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT NOT NULL,
            scope       TEXT NOT NULL DEFAULT 'global',
            session_id  INTEGER,
            source      TEXT NOT NULL,
            pattern     TEXT NOT NULL,
            is_regex    INTEGER NOT NULL DEFAULT 0,
            severity    TEXT NOT NULL DEFAULT 'medium',
            webhook_url TEXT,
            enabled     INTEGER NOT NULL DEFAULT 1,
            created_at  TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS alert_events (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_id        INTEGER NOT NULL,
            rule_name      TEXT NOT NULL,
            session_id     INTEGER NOT NULL,
            source         TEXT NOT NULL,
            severity       TEXT NOT NULL,
            snippet        TEXT NOT NULL,
            webhook_status TEXT NOT NULL DEFAULT 'none',
            created_at     INTEGER NOT NULL,
            read           INTEGER NOT NULL DEFAULT 0
         );
         CREATE INDEX IF NOT EXISTS idx_alert_events_dedup
             ON alert_events(rule_id, session_id, created_at);
         CREATE INDEX IF NOT EXISTS idx_alert_events_read
             ON alert_events(read);"
    )
}

// ── Matcher ──────────────────────────────────────────────────────────────────

/// A rule pattern ready to match. Substring needles are stored lower-cased;
/// regexes are compiled case-insensitive with a program-size cap so an
/// operator-supplied pattern cannot exhaust memory.
pub enum CompiledPattern {
    Substring(String),
    Regex(regex::Regex),
}

pub fn compile_pattern(pattern: &str, is_regex: bool) -> Result<CompiledPattern, String> {
    if pattern.is_empty() {
        return Err("pattern must not be empty".to_string());
    }
    if is_regex {
        regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .size_limit(1 << 20)
            .build()
            .map(CompiledPattern::Regex)
            .map_err(|e| format!("invalid regex: {}", e))
    } else {
        Ok(CompiledPattern::Substring(pattern.to_lowercase()))
    }
}

/// Match `text` against a compiled pattern. Returns a single-line snippet
/// around the first hit, capped at SNIPPET_MAX_LEN characters.
pub fn match_snippet(compiled: &CompiledPattern, text: &str) -> Option<String> {
    match compiled {
        CompiledPattern::Substring(needle) => {
            let hay = text.to_lowercase();
            hay.find(needle.as_str())
                .map(|idx| snippet_around(text, idx, needle.len()))
        }
        CompiledPattern::Regex(re) => {
            re.find(text).map(|m| snippet_around(text, m.start(), m.end() - m.start()))
        }
    }
}

/// Extract a display window around an approximate byte range of `text`.
/// Offsets are approximate because a case-folded search index does not map
/// 1:1 onto the original text for non-ASCII input. The window is widened
/// by 40 bytes on each side, snapped DOWN to char boundaries (never across
/// the hit), flattened to one line and capped in characters so multi-byte
/// text is never cut mid-codepoint.
fn snippet_around(text: &str, approx_start: usize, approx_len: usize) -> String {
    let mut s = approx_start.saturating_sub(40).min(text.len());
    while s > 0 && !text.is_char_boundary(s) { s -= 1; }
    let mut e = (approx_start.saturating_add(approx_len).saturating_add(40)).min(text.len());
    while e > s && !text.is_char_boundary(e) { e -= 1; }
    if e < s { e = s; }
    let window: String = text[s..e].chars().take(SNIPPET_MAX_LEN).collect();
    window.replace('\n', " ").replace('\r', "")
}

/// True when the rule is enabled and covers this source and session.
pub fn rule_applies(rule: &AlertRule, source: &str, session_id: u32) -> bool {
    rule.enabled
        && rule.source == source
        && (rule.scope == SCOPE_GLOBAL || rule.session_id == Some(session_id))
}

// ── Rule CRUD (sync; routes call via spawn_blocking where needed) ────────────

fn row_to_rule(row: &rusqlite::Row) -> rusqlite::Result<AlertRule> {
    Ok(AlertRule {
        id:          row.get(0)?,
        name:        row.get(1)?,
        scope:       row.get(2)?,
        session_id:  row.get::<_, Option<i64>>(3)?.map(|v| v as u32),
        source:      row.get(4)?,
        pattern:     row.get(5)?,
        is_regex:    row.get::<_, i64>(6)? != 0,
        severity:    row.get(7)?,
        webhook_url: row.get(8)?,
        enabled:     row.get::<_, i64>(9)? != 0,
    })
}

const RULE_COLS: &str =
    "id, name, scope, session_id, source, pattern, is_regex, severity, webhook_url, enabled";

pub fn list_rules(conn: &Connection) -> Vec<AlertRule> {
    let sql = format!("SELECT {} FROM alert_rules ORDER BY id", RULE_COLS);
    let mut stmt = match conn.prepare(&sql) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], row_to_rule)
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
}

pub fn get_rule(conn: &Connection, id: i64) -> Option<AlertRule> {
    let sql = format!("SELECT {} FROM alert_rules WHERE id = ?1", RULE_COLS);
    conn.query_row(&sql, params![id], row_to_rule).ok()
}

/// Validate rule fields shared by create and update. Returns Err with an
/// operator-readable message on the first problem.
pub fn validate_rule_fields(
    name: &str,
    scope: &str,
    session_id: Option<u32>,
    source: &str,
    pattern: &str,
    is_regex: bool,
    severity: &str,
    webhook_url: Option<&str>,
) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("name must not be empty".to_string());
    }
    if name.chars().count() > 100 {
        return Err("name is too long (max 100 chars)".to_string());
    }
    if scope != SCOPE_GLOBAL && scope != SCOPE_SESSION {
        return Err("scope must be 'global' or 'session'".to_string());
    }
    if scope == SCOPE_SESSION && session_id.is_none() {
        return Err("scope 'session' requires session_id".to_string());
    }
    if !SOURCES.contains(&source) {
        return Err(format!("source must be one of: {}", SOURCES.join(", ")));
    }
    if !SEVERITIES.contains(&severity) {
        return Err(format!("severity must be one of: {}", SEVERITIES.join(", ")));
    }
    // Compiles the pattern too, so a bad regex never reaches the matcher.
    compile_pattern(pattern, is_regex)?;
    if let Some(url) = webhook_url {
        validate_webhook_url_lite(url)?;
    }
    Ok(())
}

/// Cheap string-level webhook URL check for rule save time. Delivery runs
/// the full DNS-level SSRF check; here we reject bad schemes and obvious
/// internal literals so typos fail fast.
pub fn validate_webhook_url_lite(raw: &str) -> Result<(), String> {
    let parsed = url::Url::parse(raw).map_err(|_| "invalid webhook URL".to_string())?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("webhook URL must start with http:// or https://".to_string());
    }
    let host = parsed.host_str()
        .ok_or_else(|| "webhook URL has no host".to_string())?
        .to_lowercase();
    let blocked = host == "localhost"
        || host == "127.0.0.1"
        || host == "[::1]"
        || host.ends_with(".internal")
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".corp")
        || host.contains("metadata.google");
    if blocked {
        return Err("internal webhook hosts are not allowed".to_string());
    }
    // Literal private IPs are rejected here; hostname resolution happens
    // at delivery time (DNS rebinding defense).
    if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>() {
        if !is_public_ip(&ip) {
            return Err("webhook URL must not target a private or loopback IP".to_string());
        }
    }
    Ok(())
}

/// True when the IP is neither loopback, private, link-local, unspecified
/// nor the cloud-metadata range.
fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 169 && v4.octets()[1] == 254))
        }
        std::net::IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.to_ipv4_mapped()
                    .map(|v4| v4.is_loopback() || v4.is_private() || v4.is_link_local())
                    .unwrap_or(false))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn insert_rule(
    conn: &Connection,
    name: &str,
    scope: &str,
    session_id: Option<u32>,
    source: &str,
    pattern: &str,
    is_regex: bool,
    severity: &str,
    webhook_url: Option<&str>,
    enabled: bool,
) -> Result<i64, String> {
    conn.execute(
        "INSERT INTO alert_rules
            (name, scope, session_id, source, pattern, is_regex, severity, webhook_url, enabled, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, datetime('now'))",
        params![
            name, scope, session_id.map(|v| v as i64), source, pattern,
            is_regex as i64, severity, webhook_url, enabled as i64,
        ],
    ).map_err(|e| e.to_string())?;
    Ok(conn.last_insert_rowid())
}

#[allow(clippy::too_many_arguments)]
pub fn update_rule(
    conn: &Connection,
    id: i64,
    name: &str,
    scope: &str,
    session_id: Option<u32>,
    source: &str,
    pattern: &str,
    is_regex: bool,
    severity: &str,
    webhook_url: Option<&str>,
    enabled: bool,
) -> Result<usize, String> {
    conn.execute(
        "UPDATE alert_rules SET
            name = ?2, scope = ?3, session_id = ?4, source = ?5, pattern = ?6,
            is_regex = ?7, severity = ?8, webhook_url = ?9, enabled = ?10
         WHERE id = ?1",
        params![
            id, name, scope, session_id.map(|v| v as i64), source, pattern,
            is_regex as i64, severity, webhook_url, enabled as i64,
        ],
    ).map_err(|e| e.to_string())
}

pub fn delete_rule(conn: &Connection, id: i64) -> Result<usize, String> {
    // Events keep rule_name, so fired history survives a rule delete.
    conn.execute("DELETE FROM alert_rules WHERE id = ?1", params![id])
        .map_err(|e| e.to_string())
}

// ── Event store ──────────────────────────────────────────────────────────────

fn row_to_event(row: &rusqlite::Row) -> rusqlite::Result<AlertEvent> {
    Ok(AlertEvent {
        id:             row.get(0)?,
        rule_id:        row.get(1)?,
        rule_name:      row.get(2)?,
        session_id:     row.get::<_, i64>(3)? as u32,
        source:         row.get(4)?,
        severity:       row.get(5)?,
        snippet:        row.get(6)?,
        webhook_status: row.get(7)?,
        created_at:     row.get(8)?,
        read:           row.get::<_, i64>(9)? != 0,
    })
}

const EVENT_COLS: &str =
    "id, rule_id, rule_name, session_id, source, severity, snippet, webhook_status, created_at, read";

fn insert_event(
    conn: &Connection,
    rule: &AlertRule,
    session_id: u32,
    snippet: &str,
    webhook_status: &str,
    now: i64,
) -> Result<i64, String> {
    conn.execute(
        "INSERT INTO alert_events
            (rule_id, rule_name, session_id, source, severity, snippet, webhook_status, created_at, read)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
        params![
            rule.id, rule.name, session_id as i64, rule.source,
            rule.severity, snippet, webhook_status, now,
        ],
    ).map_err(|e| e.to_string())?;
    Ok(conn.last_insert_rowid())
}

pub fn list_events(conn: &Connection, limit: usize, unread_only: bool) -> Vec<AlertEvent> {
    let sql = if unread_only {
        format!(
            "SELECT {} FROM alert_events WHERE read = 0 ORDER BY id DESC LIMIT ?1",
            EVENT_COLS
        )
    } else {
        format!("SELECT {} FROM alert_events ORDER BY id DESC LIMIT ?1", EVENT_COLS)
    };
    let mut stmt = match conn.prepare(&sql) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map(params![limit as i64], row_to_event)
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
}

pub fn unread_count(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM alert_events WHERE read = 0", [], |r| r.get(0))
        .unwrap_or(0)
}

pub fn mark_event_read(conn: &Connection, id: i64) -> usize {
    conn.execute("UPDATE alert_events SET read = 1 WHERE id = ?1", params![id])
        .unwrap_or(0)
}

pub fn mark_all_read(conn: &Connection) -> usize {
    conn.execute("UPDATE alert_events SET read = 1 WHERE read = 0", [])
        .unwrap_or(0)
}

fn set_webhook_status(conn: &Connection, event_id: i64, status: &str) {
    if let Err(e) = conn.execute(
        "UPDATE alert_events SET webhook_status = ?1 WHERE id = ?2",
        params![status, event_id],
    ) {
        rlog(Level::Error, "alerts", None, "alert webhook status update failed",
            serde_json::json!({"event_id": event_id, "error": e.to_string()}));
    }
}

/// Last time this rule fired for this session (epoch seconds), for dedup.
fn last_fired_at(conn: &Connection, rule_id: i64, session_id: u32) -> Option<i64> {
    conn.query_row(
        "SELECT MAX(created_at) FROM alert_events WHERE rule_id = ?1 AND session_id = ?2",
        params![rule_id, session_id as i64],
        |r| r.get(0),
    ).ok().flatten()
}

// ── Scan entry points ────────────────────────────────────────────────────────

/// Match one ingested text against every enabled rule of `source` and fire
/// deduped events. Synchronous: call it inside spawn_blocking. Webhook
/// delivery is handed to the tokio runtime per fired event.
pub fn scan_sync(db: &DbPool, source: &str, session_id: u32, text: &str) {
    if text.trim().is_empty() {
        return;
    }
    let conn = match db.get() {
        Ok(c) => c,
        Err(e) => {
            rlog(Level::Error, "alerts", None, "alert scan skipped: db pool exhausted",
                serde_json::json!({"error": e.to_string()}));
            return;
        }
    };
    if let Err(e) = ensure_schema(&conn) {
        rlog(Level::Error, "alerts", None, "alert schema check failed",
            serde_json::json!({"error": e.to_string()}));
        return;
    }

    let now = chrono::Utc::now().timestamp();
    let dedup = dedup_window_secs() as i64;

    for rule in list_rules(&conn) {
        if !rule_applies(&rule, source, session_id) {
            continue;
        }
        let compiled = match compile_pattern(&rule.pattern, rule.is_regex) {
            Ok(c) => c,
            Err(e) => {
                rlog(Level::Warn, "alerts", None, "alert rule skipped: pattern no longer compiles",
                    serde_json::json!({"rule_id": rule.id, "error": e.to_string()}));
                continue;
            }
        };
        let Some(snippet) = match_snippet(&compiled, text) else { continue };

        // Dedup window per rule+session: one alert per window, not one per
        // matched line of a noisy dump.
        if let Some(last) = last_fired_at(&conn, rule.id, session_id) {
            if now - last < dedup {
                continue;
            }
        }

        let webhook_status = if rule.webhook_url.is_some() { "pending" } else { "none" };
        match insert_event(&conn, &rule, session_id, &snippet, webhook_status, now) {
            Ok(event_id) => {
                tracing::info!(
                    rule_id = rule.id, rule = %rule.name, session_id,
                    source, severity = %rule.severity, "keyword alert fired"
                );
                if let Some(url) = rule.webhook_url.clone() {
                    spawn_webhook_delivery(db.clone(), event_id, rule, session_id, snippet, url);
                }
            }
            Err(e) => rlog(Level::Error, "alerts", None, "alert event insert failed",
                serde_json::json!({"rule_id": rule.id, "error": e.to_string()})),
        }
    }
}

async fn ingest(db: DbPool, source: &str, session_id: u32, text: String) {
    let src = source.to_string();
    let _ = tokio::task::spawn_blocking(move || scan_sync(&db, &src, session_id, &text)).await;
}

/// Task-result ingest: match the command output plus error text.
pub async fn ingest_result(db: DbPool, session_id: u32, text: String) {
    ingest(db, SOURCE_RESULT, session_id, text).await;
}

/// Loot ingest: match the stored file path (content is not scanned -
/// collected files can be gigabytes of binary data).
pub async fn ingest_loot(db: DbPool, session_id: u32, stored_path: String) {
    ingest(db, SOURCE_LOOT, session_id, stored_path).await;
}

/// Keylog ingest: match the raw JSONL dump (window titles + keystrokes).
pub async fn ingest_keylog(db: DbPool, session_id: u32, dump: String) {
    ingest(db, SOURCE_KEYLOG, session_id, dump).await;
}

// ── Webhook delivery ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base: Duration,
    pub max: Duration,
    pub timeout: Duration,
}

/// Delay after the attempt that just failed (0-based). Doubles from base
/// and caps at max.
pub fn backoff_delay(failed_attempt: u32, base: Duration, max: Duration) -> Duration {
    let shift = failed_attempt.min(20);
    base.saturating_mul(1u32 << shift).min(max)
}

/// Retry policy for HTTP statuses: 429 and 5xx are transient, everything
/// else is final.
pub fn is_retryable_status(status: u16) -> bool {
    status == 429 || status >= 500
}

#[derive(Debug)]
pub struct DeliveryError {
    pub retryable: bool,
    pub message: String,
}

impl DeliveryError {
    fn retryable(msg: impl Into<String>) -> Self {
        Self { retryable: true, message: msg.into() }
    }
    fn fatal(msg: impl Into<String>) -> Self {
        Self { retryable: false, message: msg.into() }
    }
}

/// POST `payload` with retry + exponential backoff. The send function is
/// injected so tests can drive the policy without a network. It takes the
/// payload by value on every attempt so the returned future owns all of
/// its inputs (no higher-ranked lifetimes).
pub async fn deliver_with_retry<F, Fut>(
    payload: &serde_json::Value,
    policy: &RetryPolicy,
    mut send: F,
) -> Result<(), String>
where
    F: FnMut(serde_json::Value) -> Fut,
    Fut: std::future::Future<Output = Result<(), DeliveryError>>,
{
    let mut attempt = 0u32;
    loop {
        match send(payload.clone()).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                if !e.retryable {
                    return Err(format!("permanent failure: {}", e.message));
                }
                attempt += 1;
                if attempt >= policy.max_attempts {
                    return Err(format!("gave up after {} attempt(s): {}", attempt, e.message));
                }
                let delay = backoff_delay(attempt - 1, policy.base, policy.max);
                rlog(Level::Warn, "alerts", None, "alert webhook attempt failed; backing off",
                    serde_json::json!({"attempt": attempt, "delay_ms": delay.as_millis() as u64,
                        "error": e.message}));
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Resolve the webhook host and reject any address that is not public.
/// Mirrors the SSRF defense of the new-session webhook: the client is then
/// pinned to the validated address so a DNS change between check and
/// connect cannot redirect the request.
async fn resolve_public_addr(host: &str, port: u16) -> Result<std::net::SocketAddr, DeliveryError> {
    let lookup = format!("{}:{}", host, port);
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(&lookup)
        .await
        .map_err(|e| DeliveryError::retryable(format!("DNS resolution failed: {}", e)))?
        .collect();
    if addrs.is_empty() {
        return Err(DeliveryError::retryable("DNS returned no addresses"));
    }
    for addr in &addrs {
        if !is_public_ip(&addr.ip()) {
            return Err(DeliveryError::fatal(format!(
                "webhook host resolves to a private/internal IP ({})", addr.ip()
            )));
        }
    }
    Ok(addrs[0])
}

/// One delivery attempt against the rule webhook URL.
async fn send_once(url: String, payload: serde_json::Value, timeout: Duration) -> Result<(), DeliveryError> {
    let parsed = url::Url::parse(&url)
        .map_err(|e| DeliveryError::fatal(format!("invalid webhook URL: {}", e)))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(DeliveryError::fatal("webhook URL must be http:// or https://"));
    }
    let host = parsed.host_str()
        .ok_or_else(|| DeliveryError::fatal("webhook URL has no host"))?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addr = resolve_public_addr(&host, port).await?;

    let client = reqwest::Client::builder()
        .resolve(&host, addr)
        .timeout(timeout)
        .build()
        .map_err(|e| DeliveryError::fatal(format!("webhook client build failed: {}", e)))?;

    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&payload)
        .send()
        .await
        .map_err(|e| DeliveryError::retryable(format!("send failed: {}", e)))?;

    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        Ok(())
    } else if is_retryable_status(status) {
        Err(DeliveryError::retryable(format!("HTTP {}", status)))
    } else {
        Err(DeliveryError::fatal(format!("HTTP {}", status)))
    }
}

fn spawn_webhook_delivery(
    db: DbPool,
    event_id: i64,
    rule: AlertRule,
    session_id: u32,
    snippet: String,
    url: String,
) {
    let payload = serde_json::json!({
        "event": "keyword_alert",
        "rule_id": rule.id,
        "rule": rule.name,
        "severity": rule.severity,
        "source": rule.source,
        "session_id": session_id,
        "matched_text": snippet,
        "text": format!("Keyword alert [{}] rule '{}' matched on session #{} ({})",
            rule.severity, rule.name, session_id, rule.source),
        "timestamp": chrono::Utc::now().to_rfc3339(),
    });
    let policy = RetryPolicy {
        max_attempts: webhook_max_attempts(),
        base: Duration::from_millis(webhook_backoff_base_ms()),
        max: Duration::from_millis(webhook_backoff_max_ms()),
        timeout: Duration::from_secs(webhook_timeout_secs()),
    };

    let handle = match tokio::runtime::Handle::try_current() {
        Ok(h) => h,
        Err(_) => {
            rlog(Level::Error, "alerts", None, "alert webhook dropped: no tokio runtime",
                serde_json::json!({"event_id": event_id}));
            return;
        }
    };
    handle.spawn(async move {
        let result = deliver_with_retry(&payload, &policy, |body| {
            send_once(url.clone(), body, policy.timeout)
        }).await;

        let status = if result.is_ok() { "sent" } else { "failed" };
        let db2 = db.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(conn) = db2.get() {
                let _ = ensure_schema(&conn);
                set_webhook_status(&conn, event_id, status);
            }
        }).await;

        if let Err(e) = result {
            rlog(Level::Error, "alerts", None, "alert webhook delivery failed",
                serde_json::json!({"event_id": event_id, "rule": rule.name, "error": e.to_string()}));
        }
    });
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_db() -> DbPool {
        let manager = r2d2_sqlite::SqliteConnectionManager::memory();
        r2d2::Pool::builder().max_size(1).build(manager).unwrap()
    }

    fn make_rule(id: i64, source: &str, pattern: &str, is_regex: bool) -> AlertRule {
        AlertRule {
            id,
            name: format!("rule-{}", id),
            scope: SCOPE_GLOBAL.to_string(),
            session_id: None,
            source: source.to_string(),
            pattern: pattern.to_string(),
            is_regex,
            severity: "high".to_string(),
            webhook_url: None,
            enabled: true,
        }
    }

    // ── matcher ──────────────────────────────────────────────────────────

    #[test]
    fn substring_match_is_case_insensitive() {
        let c = compile_pattern("Password", false).unwrap();
        assert!(match_snippet(&c, "the PASSWORD is hunter2").is_some());
        assert!(match_snippet(&c, "no secrets here").is_none());
    }

    #[test]
    fn substring_match_returns_snippet_containing_hit() {
        let c = compile_pattern("token", false).unwrap();
        let s = match_snippet(&c, "prefix TOKEN=abc suffix").unwrap();
        assert!(s.to_lowercase().contains("token"));
        assert!(!s.contains('\n'), "snippet must be single-line");
    }

    #[test]
    fn regex_match_works_and_is_case_insensitive() {
        let c = compile_pattern(r"AKIA[0-9A-Z]{16}", true).unwrap();
        assert!(match_snippet(&c, "key: akiaABCDEFGHIJKLMNOP found").is_some());
        assert!(match_snippet(&c, "key: short").is_none());
    }

    #[test]
    fn invalid_regex_is_rejected_at_compile() {
        assert!(compile_pattern("([unclosed", true).is_err());
        assert!(compile_pattern("", false).is_err());
    }

    #[test]
    fn snippet_is_capped_and_char_boundary_safe() {
        let c = compile_pattern("hit", false).unwrap();
        let mut text = "é".repeat(500);
        text.push_str("hit");
        text.push_str(&"x".repeat(500));
        let s = match_snippet(&c, &text).unwrap();
        assert!(s.chars().count() <= SNIPPET_MAX_LEN);
        assert!(s.contains("hit"));
    }

    #[test]
    fn rule_applies_respects_scope_source_and_enabled() {
        let mut r = make_rule(1, SOURCE_RESULT, "x", false);
        assert!(rule_applies(&r, SOURCE_RESULT, 7));
        assert!(!rule_applies(&r, SOURCE_LOOT, 7));
        r.scope = SCOPE_SESSION.to_string();
        assert!(!rule_applies(&r, SOURCE_RESULT, 7), "session scope without id matches nothing");
        r.session_id = Some(7);
        assert!(rule_applies(&r, SOURCE_RESULT, 7));
        assert!(!rule_applies(&r, SOURCE_RESULT, 8));
        r.enabled = false;
        assert!(!rule_applies(&r, SOURCE_RESULT, 7));
    }

    // ── dedup ────────────────────────────────────────────────────────────

    #[test]
    fn dedup_window_suppresses_repeat_fires_per_rule_and_session() {
        let pool = mem_db();
        {
            let conn = pool.get().unwrap();
            ensure_schema(&conn).unwrap();
            insert_rule(&conn, "pw", SCOPE_GLOBAL, None, SOURCE_RESULT,
                "password", false, "high", None, true).unwrap();
        }
        std::env::set_var("RCM_ALERT_DEDUP_SECS", "3600");

        scan_sync(&pool, SOURCE_RESULT, 7, "the password is x");
        scan_sync(&pool, SOURCE_RESULT, 7, "password again");
        scan_sync(&pool, SOURCE_RESULT, 8, "password on another session");

        let conn = pool.get().unwrap();
        let events = list_events(&conn, 50, false);
        assert_eq!(events.len(), 2, "same rule+session within window must dedup");
        assert!(events.iter().any(|e| e.session_id == 7));
        assert!(events.iter().any(|e| e.session_id == 8));
        std::env::remove_var("RCM_ALERT_DEDUP_SECS");
    }

    #[test]
    fn disabled_and_wrong_source_rules_do_not_fire() {
        let pool = mem_db();
        {
            let conn = pool.get().unwrap();
            ensure_schema(&conn).unwrap();
            insert_rule(&conn, "off", SCOPE_GLOBAL, None, SOURCE_RESULT,
                "password", false, "low", None, false).unwrap();
            insert_rule(&conn, "wrong-source", SCOPE_GLOBAL, None, SOURCE_KEYLOG,
                "password", false, "low", None, true).unwrap();
        }
        scan_sync(&pool, SOURCE_RESULT, 7, "the password is x");
        let conn = pool.get().unwrap();
        assert_eq!(list_events(&conn, 50, false).len(), 0);
    }

    #[test]
    fn unread_flow_marks_events() {
        let pool = mem_db();
        let conn = pool.get().unwrap();
        ensure_schema(&conn).unwrap();
        insert_rule(&conn, "pw", SCOPE_GLOBAL, None, SOURCE_RESULT,
            "password", false, "high", None, true).unwrap();
        drop(conn);
        scan_sync(&pool, SOURCE_RESULT, 7, "password hit");
        let conn = pool.get().unwrap();
        assert_eq!(unread_count(&conn), 1);
        let ev = list_events(&conn, 10, true);
        assert_eq!(ev.len(), 1);
        mark_event_read(&conn, ev[0].id);
        assert_eq!(unread_count(&conn), 0);
        scan_sync(&pool, SOURCE_LOOT, 7, "C:/loot/passwords.txt");
        // loot source: no loot rule yet, so no new event
        mark_all_read(&conn);
        assert_eq!(unread_count(&conn), 0);
    }

    // ── backoff policy ───────────────────────────────────────────────────

    #[test]
    fn backoff_doubles_from_base_and_caps_at_max() {
        let base = Duration::from_millis(100);
        let max = Duration::from_millis(1_000);
        assert_eq!(backoff_delay(0, base, max), Duration::from_millis(100));
        assert_eq!(backoff_delay(1, base, max), Duration::from_millis(200));
        assert_eq!(backoff_delay(2, base, max), Duration::from_millis(400));
        assert_eq!(backoff_delay(3, base, max), Duration::from_millis(800));
        assert_eq!(backoff_delay(4, base, max), max, "delay caps at max");
        assert_eq!(backoff_delay(30, base, max), max, "huge attempts never overflow");
    }

    #[test]
    fn retryable_status_covers_429_and_5xx_only() {
        assert!(is_retryable_status(429));
        assert!(is_retryable_status(500));
        assert!(is_retryable_status(503));
        assert!(!is_retryable_status(400));
        assert!(!is_retryable_status(403));
        assert!(!is_retryable_status(404));
        assert!(!is_retryable_status(200));
    }

    #[tokio::test]
    async fn deliver_retries_transient_failures_until_success() {
        use std::sync::{Arc, Mutex};
        let calls = Arc::new(Mutex::new(0u32));
        let calls2 = calls.clone();
        let policy = RetryPolicy {
            max_attempts: 4,
            base: Duration::from_millis(1),
            max: Duration::from_millis(4),
            timeout: Duration::from_secs(1),
        };
        let payload = serde_json::json!({"k": "v"});
        let result = deliver_with_retry(&payload, &policy, move |_body| {
            let calls = calls2.clone();
            async move {
                let mut n = calls.lock().unwrap();
                *n += 1;
                if *n < 3 {
                    Err(DeliveryError::retryable("boom"))
                } else {
                    Ok(())
                }
            }
        }).await;
        assert!(result.is_ok());
        assert_eq!(*calls.lock().unwrap(), 3, "2 failures then success");
    }

    #[tokio::test]
    async fn deliver_aborts_immediately_on_permanent_failure() {
        use std::sync::{Arc, Mutex};
        let calls = Arc::new(Mutex::new(0u32));
        let calls2 = calls.clone();
        let policy = RetryPolicy {
            max_attempts: 5,
            base: Duration::from_millis(1),
            max: Duration::from_millis(2),
            timeout: Duration::from_secs(1),
        };
        let payload = serde_json::json!({});
        let result = deliver_with_retry(&payload, &policy, move |_body| {
            let calls = calls2.clone();
            async move {
                *calls.lock().unwrap() += 1;
                Err(DeliveryError::fatal("HTTP 403"))
            }
        }).await;
        assert!(result.unwrap_err().contains("permanent"));
        assert_eq!(*calls.lock().unwrap(), 1, "4xx must not be retried");
    }

    #[tokio::test]
    async fn deliver_gives_up_after_max_attempts() {
        use std::sync::{Arc, Mutex};
        let calls = Arc::new(Mutex::new(0u32));
        let calls2 = calls.clone();
        let policy = RetryPolicy {
            max_attempts: 3,
            base: Duration::from_millis(1),
            max: Duration::from_millis(2),
            timeout: Duration::from_secs(1),
        };
        let payload = serde_json::json!({});
        let result = deliver_with_retry(&payload, &policy, move |_body| {
            let calls = calls2.clone();
            async move {
                *calls.lock().unwrap() += 1;
                Err(DeliveryError::retryable("connection refused"))
            }
        }).await;
        let msg = result.unwrap_err();
        assert!(msg.contains("3 attempt"), "{}", msg);
        assert_eq!(*calls.lock().unwrap(), 3);
    }

    // ── validation ───────────────────────────────────────────────────────

    #[test]
    fn validation_rejects_bad_fields() {
        assert!(validate_rule_fields("", SCOPE_GLOBAL, None, SOURCE_RESULT, "x", false, "high", None).is_err());
        assert!(validate_rule_fields("n", "weird", None, SOURCE_RESULT, "x", false, "high", None).is_err());
        assert!(validate_rule_fields("n", SCOPE_SESSION, None, SOURCE_RESULT, "x", false, "high", None).is_err());
        assert!(validate_rule_fields("n", SCOPE_GLOBAL, None, "weird", "x", false, "high", None).is_err());
        assert!(validate_rule_fields("n", SCOPE_GLOBAL, None, SOURCE_RESULT, "x", false, "weird", None).is_err());
        assert!(validate_rule_fields("n", SCOPE_GLOBAL, None, SOURCE_RESULT, "([bad", true, "high", None).is_err());
        assert!(validate_rule_fields("n", SCOPE_GLOBAL, None, SOURCE_RESULT, "x", false, "high",
            Some("http://127.0.0.1:9000/hook")).is_err());
        assert!(validate_rule_fields("n", SCOPE_GLOBAL, None, SOURCE_RESULT, "x", false, "high",
            Some("ftp://example.com/hook")).is_err());
        assert!(validate_rule_fields("n", SCOPE_SESSION, Some(3), SOURCE_LOOT, "x", false, "high",
            Some("https://hooks.example.com/abc")).is_ok());
    }
}
