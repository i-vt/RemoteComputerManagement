// src/database.rs
use rusqlite::{Connection, params, OptionalExtension};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use chrono::Utc;
use tracing::{warn, error, info};

pub type DbPool = Pool<SqliteConnectionManager>;

pub struct FullLogEntry {
    pub session_id: u32,
    pub request_id: u64,
    pub command: String,
    pub output: Option<String>,
    pub error: Option<String>,
    pub timestamp: String,
}

pub fn init() -> Result<DbPool, Box<dyn std::error::Error>> {
    // RCM_DB_PATH overrides the database location (docker-compose sets it
    // to a DIRECTORY bind mount such as /app/data/c2_audit.db so the WAL
    // and SHM siblings live on the host too - bind-mounting the single DB
    // file splits the WAL from the container and the server reads stale
    // data while host-side writers accumulate an invisible -wal file).
    let path = std::env::var("RCM_DB_PATH").unwrap_or_else(|_| "c2_audit.db".into());
    let manager = SqliteConnectionManager::file(path)
        .with_init(|c| c.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;"
        ));

    let pool = Pool::builder().max_size(15).build(manager)?;
    let conn = pool.get()?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY,
            session_uuid TEXT,
            exe_id TEXT,
            computer_id TEXT,
            hostname TEXT,
            os TEXT,
            ip_address TEXT,
            build_id TEXT,
            connected_at TEXT,
            is_active INTEGER DEFAULT 0,
            profile TEXT DEFAULT 'default'
         );

         CREATE TABLE IF NOT EXISTS server_config (
            key TEXT PRIMARY KEY,
            value BLOB
         );

         CREATE TABLE IF NOT EXISTS build_keys (
            build_id TEXT PRIMARY KEY,
            private_key BLOB,
            profile TEXT DEFAULT 'default',
            profile_data TEXT,
            challenge_key BLOB
         );

         CREATE TABLE IF NOT EXISTS client_outputs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER,
            request_id INTEGER,
            output TEXT,
            error TEXT,
            timestamp TEXT,
            FOREIGN KEY(session_id) REFERENCES sessions(id)
         );

         CREATE TABLE IF NOT EXISTS command_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER,
            request_id INTEGER,
            command TEXT,
            timestamp TEXT,
            FOREIGN KEY(session_id) REFERENCES sessions(id)
         );

         CREATE INDEX IF NOT EXISTS idx_outputs_req ON client_outputs(request_id);
         CREATE INDEX IF NOT EXISTS idx_cmd_req ON command_history(request_id);
         CREATE INDEX IF NOT EXISTS idx_outputs_timestamp ON client_outputs(timestamp);

         CREATE TABLE IF NOT EXISTS session_id_seq (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            next_id INTEGER NOT NULL DEFAULT 1
         );
         INSERT OR IGNORE INTO session_id_seq (id, next_id) VALUES (1, 1);

         CREATE TABLE IF NOT EXISTS operators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'operator',
            api_key TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL,
            last_login TEXT
         );

         CREATE TABLE IF NOT EXISTS operator_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operator_id INTEGER NOT NULL,
            key_hash TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(operator_id) REFERENCES operators(id) ON DELETE CASCADE
         );
         CREATE INDEX IF NOT EXISTS idx_operator_sessions_op ON operator_sessions(operator_id);

         CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operator_id INTEGER,
            operator_name TEXT,
            action TEXT NOT NULL,
            target_session INTEGER,
            details TEXT,
            timestamp TEXT NOT NULL,
            FOREIGN KEY(operator_id) REFERENCES operators(id)
         );
         CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(timestamp);

         CREATE TABLE IF NOT EXISTS listeners (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            port INTEGER NOT NULL,
            transport TEXT NOT NULL DEFAULT 'tls',
            profile_json TEXT,
            auto_start INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS auto_recon (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            command TEXT NOT NULL,
            sort_order INTEGER NOT NULL DEFAULT 0
         );

         CREATE TABLE IF NOT EXISTS session_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL,
            tag TEXT,
            note TEXT NOT NULL,
            operator TEXT NOT NULL,
            timestamp TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_notes_session ON session_notes(session_id);

         CREATE TABLE IF NOT EXISTS iocs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id  INTEGER NOT NULL,
            ioc_type    TEXT NOT NULL,   -- file | registry | service | task | crontab | other
            path        TEXT NOT NULL,   -- artifact path / key / name on the target
            detail      TEXT,            -- extra context (e.g. reg value, service binary)
            cleanup_cmd TEXT,            -- command to dispatch for automated cleanup
            operator    TEXT NOT NULL,
            created_at  TEXT NOT NULL DEFAULT (datetime('now')),
            cleaned_at  TEXT             -- NULL until the operator marks it cleaned
         );
         CREATE INDEX IF NOT EXISTS idx_iocs_session ON iocs(session_id);

         CREATE TABLE IF NOT EXISTS queued_tasks (
            task_id     TEXT PRIMARY KEY,
            session_id  INTEGER NOT NULL,
            command     TEXT NOT NULL,
            status      TEXT NOT NULL DEFAULT 'pending',
            created_at  INTEGER NOT NULL,
            claimed_at  INTEGER,
            result      TEXT,
            error       TEXT,
            finished_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS idx_tasks_session ON queued_tasks(session_id);
         CREATE INDEX IF NOT EXISTS idx_tasks_status  ON queued_tasks(status);

         CREATE TABLE IF NOT EXISTS session_deps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL,
            dep_id TEXT NOT NULL,
            version TEXT NOT NULL,
            sha256 TEXT,
            event TEXT NOT NULL,
            ts_utc TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_session_deps_session ON session_deps(session_id);"
    )?;

    // Migration: profile_data column
    let count: i32 = conn.query_row(
        "SELECT count(*) FROM pragma_table_info('build_keys') WHERE name='profile_data'",
        [], |r| r.get(0)
    ).unwrap_or(0);
    if count == 0 {
        if let Err(e) = conn.execute("ALTER TABLE build_keys ADD COLUMN profile_data TEXT", []) {
            warn!("Migration profile_data column: {}", e);
        }
    }

    // Migration: challenge_key column
    let ck_count: i32 = conn.query_row(
        "SELECT count(*) FROM pragma_table_info('build_keys') WHERE name='challenge_key'",
        [], |r| r.get(0)
    ).unwrap_or(0);
    if ck_count == 0 {
        if let Err(e) = conn.execute("ALTER TABLE build_keys ADD COLUMN challenge_key BLOB", []) {
            warn!("Migration challenge_key column: {}", e);
        }
    }

    // Migration: keep the session-id allocator ahead of any rows written by
    // older versions that used SQLite rowids for sessions.id. Without this,
    // a reused id would violate the sessions primary key and orphan the
    // session's command/output history behind FK constraints.
    if let Err(e) = conn.execute(
        "UPDATE session_id_seq SET next_id = MAX(next_id, (SELECT COALESCE(MAX(id), 0) + 1 FROM sessions)) WHERE id = 1",
        [],
    ) {
        warn!("Migration session_id_seq resync: {}", e);
    }

    // Migration: queued_tasks table (for older DBs that pre-date hibernation mode)
    let task_count: i32 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='queued_tasks'",
        [], |r| r.get(0)
    ).unwrap_or(0);
    if task_count == 0 {
        if let Err(e) = conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS queued_tasks (
                task_id TEXT PRIMARY KEY, session_id INTEGER NOT NULL,
                command TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                created_at INTEGER NOT NULL, claimed_at INTEGER,
                result TEXT, error TEXT, finished_at INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_tasks_session ON queued_tasks(session_id);
             CREATE INDEX IF NOT EXISTS idx_tasks_status  ON queued_tasks(status);"
        ) {
            warn!("Migration queued_tasks: {}", e);
        }
    }

    // Migration: session_deps table (for older DBs that pre-date the
    // dependency depot). The main batch above already creates it with
    // IF NOT EXISTS; this block mirrors the queued_tasks pattern.
    let dep_count: i32 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='session_deps'",
        [], |r| r.get(0)
    ).unwrap_or(0);
    if dep_count == 0 {
        if let Err(e) = conn.execute_batch(SESSION_DEPS_DDL) {
            warn!("Migration session_deps: {}", e);
        }
    }

    Ok(pool)
}

/// Allocate the next runtime session id. This is the ONLY session-id
/// allocator in the server: every listener and transport draws from this
/// sequence, and the same value is used as the sessions table primary key,
/// so runtime ids and FK-joined history stay in lockstep.
///
/// The UPDATE ... RETURNING runs as a single SQLite statement, so pooled
/// connections can never observe a half-incremented counter the way the
/// old UPDATE-then-SELECT pair could under concurrency.
pub fn allocate_session_id(conn: &Connection) -> Result<u32, rusqlite::Error> {
    let id: u32 = conn.query_row(
        "UPDATE session_id_seq SET next_id = next_id + 1 WHERE id = 1 RETURNING next_id - 1",
        [], |r| r.get(0)
    )?;
    Ok(id)
}

pub fn load_or_import_certs(conn: &Connection) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let cert_blob: Option<Vec<u8>> = conn.query_row(
        "SELECT value FROM server_config WHERE key='server_cert'", [], |row| row.get(0)
    ).optional()?;

    if let Some(c) = cert_blob {
        let k: Vec<u8> = conn.query_row("SELECT value FROM server_config WHERE key='server_key'", [], |row| row.get(0))?;
        let ca: Vec<u8> = conn.query_row("SELECT value FROM server_config WHERE key='ca_cert'", [], |row| row.get(0))?;
        Ok((c, k, ca))
    } else {
        info!("Importing TLS certificates from certs/ directory...");
        let c = std::fs::read("certs/server.crt")?;
        let k = std::fs::read("certs/server.key.der")?;
        let ca = std::fs::read("certs/ca.crt")?;
        conn.execute("INSERT OR REPLACE INTO server_config (key, value) VALUES (?1, ?2)", params!["server_cert", &c])?;
        conn.execute("INSERT OR REPLACE INTO server_config (key, value) VALUES (?1, ?2)", params!["server_key", &k])?;
        conn.execute("INSERT OR REPLACE INTO server_config (key, value) VALUES (?1, ?2)", params!["ca_cert", &ca])?;
        Ok((c, k, ca))
    }
}

pub fn get_build_info(conn: &Connection, build_id: &str) -> Option<(Vec<u8>, String, Option<String>, Option<Vec<u8>>)> {
    conn.query_row(
        "SELECT private_key, profile, profile_data, challenge_key FROM build_keys WHERE build_id = ?",
        [build_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    ).optional().unwrap_or(None)
}

/// Register a session row and return its runtime id. Allocation and row
/// creation both happen here so every transport stores history under the
/// same id that identifies the live session in SharedSessions.
pub fn register_session(
    conn: &Connection,
    exe_id: &str,
    computer_id: &str,
    hostname: &str,
    os: &str,
    ip: &str,
    build_id: &str,
    profile: &str,
) -> Result<u32, rusqlite::Error> {
    let session_id = allocate_session_id(conn)?;
    conn.execute(
        "INSERT INTO sessions (id, exe_id, computer_id, hostname, os, ip_address, build_id, connected_at, is_active, profile)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
        params![session_id, exe_id, computer_id, hostname, os, ip, build_id, Utc::now().to_rfc3339(), profile]
    )?;
    Ok(session_id)
}

/// Find prior sessions for the machine identity supplied by a registration.
/// computer_id is preferred because it survives hostname changes.
pub fn find_machine_session_ids(
    conn: &Connection,
    computer_id: &str,
    hostname: &str,
) -> Vec<u32> {
    let (sql, value) = if !computer_id.is_empty() {
        ("SELECT id FROM sessions WHERE computer_id = ?1 ORDER BY id DESC", computer_id)
    } else if !hostname.is_empty() {
        ("SELECT id FROM sessions WHERE hostname = ?1 ORDER BY id DESC", hostname)
    } else {
        return Vec::new();
    };
    let mut stmt = match conn.prepare(sql) {
        Ok(stmt) => stmt,
        Err(_) => return Vec::new(),
    };
    stmt.query_map(params![value], |row| row.get(0))
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

/// Refresh a prior sessions row for idempotent HTTP re-registration. Reusing
/// the primary key preserves command/output history behind existing FKs.
pub fn reregister_session(
    conn: &Connection,
    session_id: u32,
    exe_id: &str,
    computer_id: &str,
    hostname: &str,
    os: &str,
    ip: &str,
    build_id: &str,
    profile: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE sessions SET exe_id = ?2, computer_id = ?3, hostname = ?4, os = ?5,
         ip_address = ?6, build_id = ?7, connected_at = ?8, is_active = 0, profile = ?9
         WHERE id = ?1",
        params![session_id, exe_id, computer_id, hostname, os, ip, build_id, Utc::now().to_rfc3339(), profile]
    )?;
    Ok(())
}

pub fn set_session_active(conn: &Connection, session_id: u32, active: bool) {
    let val = if active { 1 } else { 0 };
    if let Err(e) = conn.execute("UPDATE sessions SET is_active = ?1 WHERE id = ?2", params![val, session_id]) {
        error!("Failed to set session {} active={}: {}", session_id, active, e);
    }
}

pub fn is_session_active(conn: &Connection, session_id: u32) -> bool {
    conn.query_row("SELECT is_active FROM sessions WHERE id = ?1", params![session_id], |r| r.get::<_, i32>(0))
        .map(|v| v == 1)
        .unwrap_or(false)
}

pub fn get_session_profile(conn: &Connection, session_id: u32) -> String {
    conn.query_row("SELECT profile FROM sessions WHERE id = ?1", params![session_id], |r| r.get(0))
        .unwrap_or_else(|_| "default".to_string())
}

pub fn redact_command_for_history(command: &str) -> String {
    let command = command.trim();
    if command.starts_with("ext:load") {
        return "ext:load <args redacted>".to_string();
    }
    if command.starts_with("module:") {
        let mut parts = command.split_whitespace();
        let name = parts.next().unwrap_or("module:");
        if parts.next().is_some() {
            return format!("{} <args redacted>", name);
        }
        return name.to_string();
    }
    command.to_string()
}

pub fn log_command(conn: &Connection, session_id: u32, request_id: u64, command: &str) {
    let command = redact_command_for_history(command);
    if let Err(e) = conn.execute(
        "INSERT INTO command_history (session_id, request_id, command, timestamp) VALUES (?1, ?2, ?3, ?4)",
        params![session_id, request_id as i64, command, Utc::now().to_rfc3339()]
    ) {
        error!("Failed to log command for session {}: {}", session_id, e);
    }
}

const MAX_STORAGE_BYTES: usize = 150 * 1024 * 1024;
const MAX_CHAR_LIMIT: usize = 3000;

pub fn save_client_output(conn: &Connection, session_id: u32, request_id: u64, output: &str, error: &str) {
    let safe_output: String = output.chars().take(MAX_CHAR_LIMIT).collect();
    let safe_error: String = error.chars().take(MAX_CHAR_LIMIT).collect();

    let res = conn.execute(
        "INSERT INTO client_outputs (session_id, request_id, output, error, timestamp) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![session_id, request_id as i64, safe_output, safe_error, Utc::now().to_rfc3339()]
    );
    if let Err(e) = res {
        error!("DB insert failed for session {} req {}: {}", session_id, request_id, e);
        return;
    }
    if let Err(e) = enforce_storage_limit(conn) {
        warn!("DB cleanup failed: {}", e);
    }
}

fn enforce_storage_limit(conn: &Connection) -> Result<(), rusqlite::Error> {
    let current_size: i64 = conn.query_row(
        "SELECT COALESCE(SUM(LENGTH(output) + LENGTH(error)), 0) FROM client_outputs", [], |row| row.get(0)
    )?;

    if (current_size as usize) > MAX_STORAGE_BYTES {
        let target = MAX_STORAGE_BYTES.saturating_sub(1024 * 1024);
        let mut attempts = 0;
        loop {
            let count = conn.execute(
                "DELETE FROM client_outputs WHERE id IN (SELECT id FROM client_outputs ORDER BY timestamp ASC LIMIT 50)", []
            )?;
            if count == 0 { break; }
            attempts += 1;
            if attempts > 100 { break; }
            let remaining: i64 = conn.query_row(
                "SELECT COALESCE(SUM(LENGTH(output) + LENGTH(error)), 0) FROM client_outputs", [], |row| row.get(0)
            )?;
            if (remaining as usize) <= target { break; }
        }
    }
    Ok(())
}

pub fn get_global_full_history(conn: &Connection, limit: usize) -> Result<Vec<FullLogEntry>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT ch.session_id, ch.request_id, ch.command, co.output, co.error, ch.timestamp
         FROM command_history ch
         LEFT JOIN client_outputs co ON ch.session_id = co.session_id AND ch.request_id = co.request_id
         ORDER BY ch.timestamp DESC LIMIT ?1"
    )?;
    let rows = stmt.query_map([limit as i64], |row| {
        Ok(FullLogEntry {
            session_id: row.get(0)?,
            request_id: row.get::<_, i64>(1)? as u64,
            command: row.get(2)?,
            output: row.get(3)?,
            error: row.get(4)?,
            timestamp: row.get(5)?,
        })
    })?;
    let mut history = Vec::new();
    for row in rows { history.push(row?); }
    Ok(history)
}

pub fn get_session_full_history(conn: &Connection, session_id: u32, limit: usize) -> Result<Vec<FullLogEntry>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT ch.session_id, ch.request_id, ch.command, co.output, co.error, ch.timestamp
         FROM command_history ch
         LEFT JOIN client_outputs co ON ch.session_id = co.session_id AND ch.request_id = co.request_id
         WHERE ch.session_id = ?1 ORDER BY ch.timestamp DESC LIMIT ?2"
    )?;
    let rows = stmt.query_map(params![session_id, limit as i64], |row| {
        Ok(FullLogEntry {
            session_id: row.get(0)?,
            request_id: row.get::<_, i64>(1)? as u64,
            command: row.get(2)?,
            output: row.get(3)?,
            error: row.get(4)?,
            timestamp: row.get(5)?,
        })
    })?;
    let mut history = Vec::new();
    for row in rows { history.push(row?); }
    history.reverse();
    Ok(history)
}

/// Return the last `limit` history entries for a host across all sessions
/// that share the same computer_id. This preserves history across agent
/// reconnects so the terminal never shows "No previous history" on re-open.
pub fn get_host_full_history(
    conn: &Connection,
    session_id: u32,
    limit: usize,
) -> Result<Vec<FullLogEntry>, rusqlite::Error> {
    let computer_id: String = conn.query_row(
        "SELECT computer_id FROM sessions WHERE id = ?1",
        params![session_id],
        |r| r.get(0),
    ).unwrap_or_default();

    if computer_id.is_empty() {
        return get_session_full_history(conn, session_id, limit);
    }

    let mut stmt = conn.prepare(
        "SELECT ch.session_id, ch.request_id, ch.command,
                co.output, co.error, ch.timestamp
         FROM command_history ch
         LEFT JOIN client_outputs co
               ON ch.session_id = co.session_id
              AND ch.request_id  = co.request_id
         JOIN sessions s ON ch.session_id = s.id
         WHERE s.computer_id = ?1
         ORDER BY ch.timestamp DESC
         LIMIT ?2"
    )?;
    let rows = stmt.query_map(params![computer_id, limit as i64], |row| {
        Ok(FullLogEntry {
            session_id:  row.get(0)?,
            request_id:  row.get::<_, i64>(1)? as u64,
            command:     row.get(2)?,
            output:      row.get(3)?,
            error:       row.get(4)?,
            timestamp:   row.get(5)?,
        })
    })?;
    let mut history = Vec::new();
    for row in rows { history.push(row?); }
    history.reverse();
    Ok(history)
}

// ── Operator Management ────────────────────────────────────────────────

#[derive(Debug, Clone, serde::Serialize)]
pub struct Operator {
    pub id: i64,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: String,
    pub api_key: String,
    pub created_at: String,
    pub last_login: Option<String>,
}

pub fn hash_api_key(raw_key: &str) -> String {
    use sha2::Sha256;
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(b"rcm-api-key-v1").expect("HMAC key");
    mac.update(raw_key.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn create_operator(conn: &Connection, username: &str, password_hash: &str, role: &str, api_key: &str) -> Result<i64, rusqlite::Error> {
    let key_hash = hash_api_key(api_key);
    conn.execute(
        "INSERT INTO operators (username, password_hash, role, api_key, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![username, password_hash, role, key_hash, Utc::now().to_rfc3339()],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn regenerate_api_key(conn: &Connection, operator_id: i64) -> Option<String> {
    let raw_key = uuid::Uuid::new_v4().to_string();
    let key_hash = hash_api_key(&raw_key);
    match conn.execute(
        "UPDATE operators SET api_key = ?1 WHERE id = ?2",
        params![key_hash, operator_id],
    ) {
        Ok(n) if n > 0 => Some(raw_key),
        _ => None,
    }
}

pub fn get_operator_by_key(conn: &Connection, api_key: &str) -> Option<Operator> {
    let key_hash = hash_api_key(api_key);
    conn.query_row(
        "SELECT id, username, password_hash, role, api_key, created_at, last_login FROM operators WHERE api_key = ?1",
        [&key_hash],
        |r| Ok(Operator {
            id: r.get(0)?, username: r.get(1)?, password_hash: r.get(2)?,
            role: r.get(3)?, api_key: r.get(4)?, created_at: r.get(5)?, last_login: r.get(6)?,
        })
    ).optional().unwrap_or(None)
}

// ── Per-session API keys ─────────────────────────────────────────────────────
// Every login mints a row in operator_sessions, so concurrent sessions of the
// same operator no longer kick each other out. The legacy operators.api_key
// column (the primary key issued at operator creation) keeps working through
// get_operator_by_key for backward compatibility with keys already handed out.

/// Issue a new session-scoped API key. The raw key is returned once; only
/// its HMAC is stored. Other sessions of the operator are unaffected.
pub fn create_operator_session(conn: &Connection, operator_id: i64) -> Option<String> {
    let raw_key = uuid::Uuid::new_v4().to_string();
    let key_hash = hash_api_key(&raw_key);
    match conn.execute(
        "INSERT INTO operator_sessions (operator_id, key_hash, created_at) VALUES (?1, ?2, ?3)",
        params![operator_id, key_hash, Utc::now().to_rfc3339()],
    ) {
        Ok(_) => Some(raw_key),
        Err(e) => {
            warn!("Failed to create operator session for {}: {}", operator_id, e);
            None
        }
    }
}

/// Resolve an operator through a session key. Returns None when the key is
/// not a live session key (the caller then tries the legacy primary key).
pub fn get_operator_by_session_key(conn: &Connection, api_key: &str) -> Option<Operator> {
    let key_hash = hash_api_key(api_key);
    conn.query_row(
        "SELECT o.id, o.username, o.password_hash, o.role, o.api_key, o.created_at, o.last_login
         FROM operators o JOIN operator_sessions s ON s.operator_id = o.id
         WHERE s.key_hash = ?1",
        [&key_hash],
        |r| Ok(Operator {
            id: r.get(0)?, username: r.get(1)?, password_hash: r.get(2)?,
            role: r.get(3)?, api_key: r.get(4)?, created_at: r.get(5)?, last_login: r.get(6)?,
        })
    ).optional().unwrap_or(None)
}

/// Delete the single session row for a key hash (logout of one session).
pub fn delete_operator_session_by_hash(conn: &Connection, key_hash: &str) -> bool {
    conn.execute("DELETE FROM operator_sessions WHERE key_hash = ?1", [key_hash])
        .unwrap_or(0) > 0
}

/// Delete every session row for an operator (admin revoke, admin reset).
pub fn delete_operator_sessions(conn: &Connection, operator_id: i64) -> usize {
    conn.execute("DELETE FROM operator_sessions WHERE operator_id = ?1", [operator_id])
        .unwrap_or(0)
}

/// Delete every session row except the caller's own (self password change
/// revokes the operator's other sessions but keeps the current one alive).
pub fn delete_other_operator_sessions(conn: &Connection, operator_id: i64, keep_hash: &str) -> usize {
    conn.execute(
        "DELETE FROM operator_sessions WHERE operator_id = ?1 AND key_hash != ?2",
        params![operator_id, keep_hash],
    ).unwrap_or(0)
}

pub fn count_operator_sessions(conn: &Connection, operator_id: i64) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM operator_sessions WHERE operator_id = ?1",
        [operator_id], |r| r.get(0),
    ).unwrap_or(0)
}

pub fn get_operator_by_username(conn: &Connection, username: &str) -> Option<Operator> {
    conn.query_row(
        "SELECT id, username, password_hash, role, api_key, created_at, last_login FROM operators WHERE username = ?1",
        [username],
        |r| Ok(Operator {
            id: r.get(0)?, username: r.get(1)?, password_hash: r.get(2)?,
            role: r.get(3)?, api_key: r.get(4)?, created_at: r.get(5)?, last_login: r.get(6)?,
        })
    ).optional().unwrap_or(None)
}

pub fn list_operators(conn: &Connection) -> Vec<Operator> {
    let mut stmt = match conn.prepare(
        "SELECT id, username, password_hash, role, api_key, created_at, last_login FROM operators ORDER BY id"
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let x = match stmt.query_map([], |r| Ok(Operator {
        id: r.get(0)?, username: r.get(1)?, password_hash: r.get(2)?,
        role: r.get(3)?, api_key: r.get(4)?, created_at: r.get(5)?, last_login: r.get(6)?,
    })) {
        Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }; x
}

pub fn delete_operator(conn: &Connection, id: i64) -> bool {
    conn.execute("DELETE FROM operators WHERE id = ?1", [id]).unwrap_or(0) > 0
}

pub fn update_operator_login(conn: &Connection, id: i64) {
    if let Err(e) = conn.execute("UPDATE operators SET last_login = ?1 WHERE id = ?2", params![Utc::now().to_rfc3339(), id]) {
        warn!("Failed to update login timestamp for operator {}: {}", id, e);
    }
}

pub fn update_operator_password(conn: &Connection, id: i64, new_hash: &str) {
    if let Err(e) = conn.execute("UPDATE operators SET password_hash = ?1 WHERE id = ?2", params![new_hash, id]) {
        error!("Failed to update password for operator {}: {}", id, e);
    }
}

pub fn operator_count(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM operators", [], |r| r.get(0)).unwrap_or(0)
}

// ── Audit Log ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub operator_name: String,
    pub action: String,
    pub target_session: Option<u32>,
    pub details: Option<String>,
    pub timestamp: String,
}

pub fn audit_log(conn: &Connection, operator_id: i64, operator_name: &str, action: &str, target_session: Option<u32>, details: Option<&str>) {
    if let Err(e) = conn.execute(
        "INSERT INTO audit_log (operator_id, operator_name, action, target_session, details, timestamp) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![operator_id, operator_name, action, target_session.map(|s| s as i64), details, Utc::now().to_rfc3339()],
    ) {
        error!("Failed to write audit log [{}:{}]: {}", operator_name, action, e);
    }
}

pub fn get_audit_log(conn: &Connection, limit: usize) -> Vec<AuditEntry> {
    let mut stmt = match conn.prepare(
        "SELECT id, operator_name, action, target_session, details, timestamp FROM audit_log ORDER BY timestamp DESC LIMIT ?1"
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let x = match stmt.query_map([limit as i64], |r| Ok(AuditEntry {
        id: r.get(0)?,
        operator_name: r.get(1)?,
        action: r.get(2)?,
        target_session: r.get::<_, Option<i64>>(3)?.map(|v| v as u32),
        details: r.get(4)?,
        timestamp: r.get(5)?,
    })) {
        Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }; x
}

// ── Listener Management ────────────────────────────────────────────────

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ListenerConfig {
    pub id: i64,
    pub name: String,
    pub port: u16,
    pub transport: String,
    pub profile_json: Option<String>,
    pub auto_start: bool,
    pub created_at: String,
}

pub fn create_listener(conn: &Connection, name: &str, port: u16, transport: &str, profile_json: Option<&str>) -> Result<i64, rusqlite::Error> {
    conn.execute(
        "INSERT INTO listeners (name, port, transport, profile_json, auto_start, created_at) VALUES (?1, ?2, ?3, ?4, 1, ?5)",
        params![name, port as i64, transport, profile_json, Utc::now().to_rfc3339()],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn list_listeners(conn: &Connection) -> Vec<ListenerConfig> {
    let mut stmt = match conn.prepare(
        "SELECT id, name, port, transport, profile_json, auto_start, created_at FROM listeners ORDER BY id"
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let x = match stmt.query_map([], |r| Ok(ListenerConfig {
        id: r.get(0)?,
        name: r.get(1)?,
        port: r.get::<_, i64>(2)? as u16,
        transport: r.get(3)?,
        profile_json: r.get(4)?,
        auto_start: r.get::<_, i64>(5)? != 0,
        created_at: r.get(6)?,
    })) {
        Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }; x
}

pub fn get_listener(conn: &Connection, id: i64) -> Option<ListenerConfig> {
    conn.query_row(
        "SELECT id, name, port, transport, profile_json, auto_start, created_at FROM listeners WHERE id = ?1",
        [id],
        |r| Ok(ListenerConfig {
            id: r.get(0)?, name: r.get(1)?, port: r.get::<_, i64>(2)? as u16,
            transport: r.get(3)?, profile_json: r.get(4)?,
            auto_start: r.get::<_, i64>(5)? != 0, created_at: r.get(6)?,
        })
    ).optional().unwrap_or(None)
}

pub fn delete_listener(conn: &Connection, id: i64) -> bool {
    conn.execute("DELETE FROM listeners WHERE id = ?1", [id]).unwrap_or(0) > 0
}

// ── Webhook Configuration ──────────────────────────────────────────────

pub fn get_webhook_url(conn: &Connection) -> Option<String> {
    conn.query_row(
        "SELECT value FROM server_config WHERE key = 'webhook_url'",
        [], |r| r.get::<_, Vec<u8>>(0)
    ).optional().unwrap_or(None)
     .and_then(|bytes| String::from_utf8(bytes).ok())
     .filter(|s| !s.is_empty())
}

/// Shared secret used to HMAC-SHA256-sign webhook payloads. Generated once
/// (256-bit, URL-safe base64) and persisted in server_config so receivers
/// can verify `X-RCM-Signature` headers.
pub fn get_or_create_webhook_secret(conn: &Connection) -> Option<String> {
    if let Ok(v) = conn.query_row(
        "SELECT value FROM server_config WHERE key = 'webhook_secret'",
        [], |r| r.get::<_, String>(0),
    ) {
        return Some(v);
    }
    use rand::Rng;
    let mut rng = rand::rngs::OsRng;
    let mut bytes = [0u8; 32];
    for b in bytes.iter_mut() { *b = rng.gen(); }
    let secret = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes);
    match conn.execute(
        "INSERT OR IGNORE INTO server_config (key, value) VALUES ('webhook_secret', ?1)",
        params![&secret],
    ) {
        Ok(_) => Some(secret),
        Err(e) => {
            error!("Failed to persist webhook secret: {}", e);
            None
        }
    }
}

pub fn set_webhook_url(conn: &Connection, url: &str) {
    if let Err(e) = conn.execute(
        "INSERT OR REPLACE INTO server_config (key, value) VALUES ('webhook_url', ?1)",
        params![url.as_bytes()],
    ) {
        error!("Failed to set webhook URL: {}", e);
    }
}

// ── Auto-Recon Commands ────────────────────────────────────────────────

pub fn get_auto_recon(conn: &Connection) -> Vec<String> {
    let mut stmt = match conn.prepare("SELECT command FROM auto_recon ORDER BY sort_order, id") {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let x = match stmt.query_map([], |r| r.get(0)) {
        Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }; x
}

pub fn add_auto_recon(conn: &Connection, command: &str) -> Result<i64, rusqlite::Error> {
    let max_order: i64 = conn.query_row(
        "SELECT COALESCE(MAX(sort_order), 0) FROM auto_recon", [], |r| r.get(0)
    ).unwrap_or(0);
    conn.execute(
        "INSERT INTO auto_recon (command, sort_order) VALUES (?1, ?2)",
        params![command, max_order + 1],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn remove_auto_recon(conn: &Connection, id: i64) -> bool {
    conn.execute("DELETE FROM auto_recon WHERE id = ?1", [id]).unwrap_or(0) > 0
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AutoReconEntry {
    pub id: i64,
    pub command: String,
    pub sort_order: i64,
}

pub fn list_auto_recon(conn: &Connection) -> Vec<AutoReconEntry> {
    let mut stmt = match conn.prepare(
        "SELECT id, command, sort_order FROM auto_recon ORDER BY sort_order, id"
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let x = match stmt.query_map([], |r| Ok(AutoReconEntry {
        id: r.get(0)?,
        command: r.get(1)?,
        sort_order: r.get(2)?,
    })) {
        Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }; x
}

// ── Session Tags & Notes ───────────────────────────────────────────────

#[derive(Debug, Clone, serde::Serialize)]
pub struct SessionNote {
    pub id: i64,
    pub session_id: u32,
    pub tag: Option<String>,
    pub note: String,
    pub operator: String,
    pub timestamp: String,
}

pub fn add_session_note(conn: &Connection, session_id: u32, tag: Option<&str>, note: &str, operator: &str) -> Result<i64, rusqlite::Error> {
    conn.execute(
        "INSERT INTO session_notes (session_id, tag, note, operator, timestamp) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![session_id, tag, note, operator, Utc::now().to_rfc3339()],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get_session_notes(conn: &Connection, session_id: u32) -> Vec<SessionNote> {
    let mut stmt = match conn.prepare(
        "SELECT id, session_id, tag, note, operator, timestamp FROM session_notes WHERE session_id = ?1 ORDER BY timestamp DESC"
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let x = match stmt.query_map([session_id], |r| Ok(SessionNote {
        id: r.get(0)?, session_id: r.get::<_, i64>(1)? as u32,
        tag: r.get(2)?, note: r.get(3)?, operator: r.get(4)?, timestamp: r.get(5)?,
    })) {
        Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }; x
}

pub fn get_session_tags(conn: &Connection, session_id: u32) -> Vec<String> {
    let mut stmt = match conn.prepare(
        "SELECT DISTINCT tag FROM session_notes WHERE session_id = ?1 AND tag IS NOT NULL AND tag != ''"
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let x = match stmt.query_map([session_id], |r| r.get(0)) {
        Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }; x
}

pub fn delete_session_note(conn: &Connection, session_id: u32, note_id: i64) -> bool {
    conn.execute(
        "DELETE FROM session_notes WHERE id = ?1 AND session_id = ?2",
        params![note_id, session_id],
    ).unwrap_or(0) > 0
}

// ── Queued Tasks (Hibernation Mode) ───────────────────────────────────────

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QueuedTask {
    pub task_id: String,
    pub session_id: i64,
    pub command: String,
    pub status: String,
    pub created_at: i64,
    pub claimed_at: Option<i64>,
    pub result: Option<String>,
    pub error: Option<String>,
    pub finished_at: Option<i64>,
}

pub fn queue_task(conn: &Connection, session_id: i64, command: &str) -> Result<String, rusqlite::Error> {
    let task_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().timestamp();
    conn.execute(
        "INSERT INTO queued_tasks (task_id, session_id, command, status, created_at)
         VALUES (?1, ?2, ?3, 'pending', ?4)",
        params![task_id, session_id, command, now],
    )?;
    Ok(task_id)
}

pub fn poll_and_claim_tasks(conn: &Connection, session_id: i64, limit: usize) -> Vec<QueuedTask> {
    let now = chrono::Utc::now().timestamp();

    // Claim atomically in ONE statement: the guarded UPDATE can only flip
    // rows that are still 'pending', and RETURNING hands back exactly the
    // rows THIS caller claimed. The previous select-then-update-then-select
    // used second-resolution claimed_at as the ownership discriminator, so
    // two pollers in the same second could both believe they owned the same
    // task (duplicate execution).
    let mut stmt = match conn.prepare(
        "UPDATE queued_tasks
            SET status = 'running', claimed_at = ?2
          WHERE task_id IN (
                SELECT task_id FROM queued_tasks
                 WHERE session_id = ?1 AND status = 'pending'
                 ORDER BY created_at ASC LIMIT ?3)
            AND status = 'pending'
        RETURNING task_id, session_id, command, status, created_at,
                  claimed_at, result, error, finished_at"
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };

    let mut tasks: Vec<QueuedTask> = Vec::new();
    if let Ok(rows) = stmt.query_map(params![session_id, now, limit as i64], |r| {
        Ok(QueuedTask {
            task_id: r.get(0)?, session_id: r.get(1)?, command: r.get(2)?,
            status: r.get(3)?, created_at: r.get(4)?, claimed_at: r.get(5)?,
            result: r.get(6)?, error: r.get(7)?, finished_at: r.get(8)?,
        })
    }) {
        for row in rows.flatten() {
            tasks.push(row);
        }
    }
    tasks
}

pub fn requeue_task(conn: &Connection, task_id: &str) {
    if let Err(e) = conn.execute(
        "UPDATE queued_tasks SET status = 'pending', claimed_at = NULL
         WHERE task_id = ?1 AND status = 'running'",
        params![task_id],
    ) { error!("requeue_task {}: {}", task_id, e); }
}

pub fn fail_stale_running_tasks(conn: &Connection, max_running_secs: i64) -> usize {
    let cutoff = chrono::Utc::now().timestamp() - max_running_secs;
    conn.execute(
        "UPDATE queued_tasks SET status = 'failed', error = 'hibernation response deadline expired',
         finished_at = ?1 WHERE status = 'running' AND claimed_at < ?2",
        params![chrono::Utc::now().timestamp(), cutoff],
    ).unwrap_or(0)
}

pub fn max_command_request_id(conn: &Connection, session_id: u32) -> u64 {
    conn.query_row(
        "SELECT COALESCE(MAX(request_id), 0) FROM command_history WHERE session_id = ?1",
        params![session_id],
        |row| row.get::<_, i64>(0),
    ).ok().and_then(|v| u64::try_from(v).ok()).unwrap_or(0)
}

/// Highest command request_id ever issued to ANY session of this computer.
/// The agent's replay guard keeps a process-lifetime `last_counter` and
/// silently drops commands with counter <= last_counter, so a fresh session
/// (reconnect, C2 fallback, or server restart - the session-scoped counter
/// used to restart at 1) must resume above everything the agent already
/// saw, or every subsequent command is discarded as a replay.
pub fn max_command_request_id_for_computer(conn: &Connection, computer_id: &str) -> u64 {
    conn.query_row(
        "SELECT COALESCE(MAX(ch.request_id), 0)
           FROM command_history ch
           JOIN sessions s ON ch.session_id = s.id
          WHERE s.computer_id = ?1",
        params![computer_id],
        |row| row.get::<_, i64>(0),
    ).ok().and_then(|v| u64::try_from(v).ok()).unwrap_or(0)
}

pub fn complete_task(conn: &Connection, task_id: &str, result: &str) {
    let now = chrono::Utc::now().timestamp();
    if let Err(e) = conn.execute(
        "UPDATE queued_tasks SET status = 'completed', result = ?1, finished_at = ?2 WHERE task_id = ?3",
        params![result, now, task_id],
    ) { error!("complete_task {}: {}", task_id, e); }
}

pub fn fail_task(conn: &Connection, task_id: &str, error_msg: &str) {
    let now = chrono::Utc::now().timestamp();
    if let Err(e) = conn.execute(
        "UPDATE queued_tasks SET status = 'failed', error = ?1, finished_at = ?2 WHERE task_id = ?3",
        params![error_msg, now, task_id],
    ) { error!("fail_task {}: {}", task_id, e); }
}

pub fn list_tasks(conn: &Connection, session_id: i64) -> Vec<QueuedTask> {
    let mut stmt = match conn.prepare(
        "SELECT task_id, session_id, command, status, created_at,
                claimed_at, result, error, finished_at
           FROM queued_tasks WHERE session_id = ?1 ORDER BY created_at DESC LIMIT 100"
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let x = match stmt.query_map([session_id], |r| {
        Ok(QueuedTask {
            task_id: r.get(0)?, session_id: r.get(1)?, command: r.get(2)?,
            status: r.get(3)?, created_at: r.get(4)?, claimed_at: r.get(5)?,
            result: r.get(6)?, error: r.get(7)?, finished_at: r.get(8)?,
        })
    }) {
        Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }; x
}

pub fn clear_tasks(conn: &Connection, session_id: i64) {
    if let Err(e) = conn.execute("DELETE FROM queued_tasks WHERE session_id = ?1", [session_id]) {
        warn!("clear_tasks session {}: {}", session_id, e);
    }
}

// ── Session Dep Ledger (Dependency Depot) ───────────────────────────────────

/// DDL kept in one const so init, migrations and tests can never drift apart.
pub const SESSION_DEPS_DDL: &str =
    "CREATE TABLE IF NOT EXISTS session_deps (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id INTEGER NOT NULL,
        dep_id TEXT NOT NULL,
        version TEXT NOT NULL,
        sha256 TEXT,
        event TEXT NOT NULL,
        ts_utc TEXT NOT NULL
     );
     CREATE INDEX IF NOT EXISTS idx_session_deps_session ON session_deps(session_id);";

/// One session dep ledger row. `event` is either server-side ("request",
/// "grant", "denied", "preload", "purge") or agent-reported via dep_event
/// ("installed", "failed", ... free-form, capped at 64 chars by the caller).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct SessionDepEvent {
    pub id: i64,
    pub session_id: u32,
    pub dep_id: String,
    pub version: String,
    pub sha256: Option<String>,
    pub event: String,
    pub ts_utc: String,
}

/// Append one dep ledger entry for a session. Returns the row id.
pub fn record_dep_event(
    conn: &Connection,
    session_id: u32,
    dep_id: &str,
    version: &str,
    sha256: Option<&str>,
    event: &str,
) -> Result<i64, rusqlite::Error> {
    conn.execute(
        "INSERT INTO session_deps (session_id, dep_id, version, sha256, event, ts_utc)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![session_id, dep_id, version, sha256, event, Utc::now().to_rfc3339()],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Every ledger entry for a session, oldest first.
pub fn list_session_dep_events(conn: &Connection, session_id: u32) -> Vec<SessionDepEvent> {
    let mut stmt = match conn.prepare(
        "SELECT id, session_id, dep_id, version, sha256, event, ts_utc
           FROM session_deps WHERE session_id = ?1 ORDER BY id ASC"
    ) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let x = match stmt.query_map([session_id], |r| {
        Ok(SessionDepEvent {
            id: r.get(0)?,
            session_id: r.get::<_, i64>(1)? as u32,
            dep_id: r.get(2)?,
            version: r.get(3)?,
            sha256: r.get(4)?,
            event: r.get(5)?,
            ts_utc: r.get(6)?,
        })
    }) {
        Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    };
    x
}

// ── Tests ─────────────────────────────────────────────────────────────────



// ── Ticket vault (SOW-3.3/3.6) ──────────────────────────────────────────
const TICKETS_DDL: &str = "
CREATE TABLE IF NOT EXISTS tickets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    principal   TEXT NOT NULL,
    realm       TEXT NOT NULL,
    server      TEXT NOT NULL DEFAULT '',
    etype       INTEGER,
    key_hex     TEXT,
    ccache      BLOB,
    kirbi       BLOB,
    source      TEXT,
    expires     INTEGER,
    created_by  TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    checkouts   INTEGER NOT NULL DEFAULT 0
);";

pub fn ticket_import(
    conn: &Connection,
    principal: &str,
    realm: &str,
    server: &str,
    etype: Option<i32>,
    key_hex: Option<&str>,
    ccache: Option<&[u8]>,
    kirbi: Option<&[u8]>,
    source: Option<&str>,
    expires: Option<i64>,
    created_by: &str,
) -> Result<i64, String> {
    conn.execute(TICKETS_DDL, []).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO tickets (principal, realm, server, etype, key_hex, ccache, kirbi, source, expires, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        rusqlite::params![
            principal, realm, server, etype, key_hex, ccache, kirbi, source, expires, created_by
        ],
    ).map_err(|e| e.to_string())?;
    Ok(conn.last_insert_rowid())
}

#[derive(serde::Serialize)]
pub struct TicketRow {
    pub id: i64,
    pub principal: String,
    pub realm: String,
    pub server: String,
    pub etype: Option<i32>,
    pub key_hex: Option<String>,
    pub has_ccache: bool,
    pub has_kirbi: bool,
    pub source: Option<String>,
    pub expires: Option<i64>,
    pub created_at: String,
    pub checkouts: i64,
}

pub fn ticket_list(conn: &Connection) -> Result<Vec<TicketRow>, String> {
    conn.execute(TICKETS_DDL, []).map_err(|e| e.to_string())?;
    let mut stmt = conn.prepare(
        "SELECT id, principal, realm, server, etype, key_hex,
                CASE WHEN ccache IS NULL THEN 0 ELSE 1 END,
                CASE WHEN kirbi IS NULL THEN 0 ELSE 1 END,
                source, expires, created_at, checkouts
         FROM tickets ORDER BY id DESC"
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
        Ok(TicketRow {
            id: r.get(0)?,
            principal: r.get(1)?,
            realm: r.get(2)?,
            server: r.get(3)?,
            etype: r.get(4)?,
            key_hex: r.get(5)?,
            has_ccache: r.get::<_, i64>(6)? != 0,
            has_kirbi: r.get::<_, i64>(7)? != 0,
            source: r.get(8)?,
            expires: r.get(9)?,
            created_at: r.get(10)?,
            checkouts: r.get(11)?,
        })
    }).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

pub fn ticket_get_blob(conn: &Connection, id: i64, kind: &str) -> Result<Option<(Vec<u8>, String)>, String> {
    let col = if kind == "ccache" { "ccache" } else { "kirbi" };
    let sql = format!("SELECT {}, principal FROM tickets WHERE id = ?1", col);
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let mut rows = stmt.query(rusqlite::params![id]).map_err(|e| e.to_string())?;
    if let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let blob: Option<Vec<u8>> = row.get(0).map_err(|e| e.to_string())?;
        let principal: String = row.get(1).map_err(|e| e.to_string())?;
        Ok(blob.map(|b| (b, principal)))
    } else {
        Ok(None)
    }
}

pub fn ticket_checkout(conn: &Connection, id: i64) -> Result<(), String> {
    conn.execute("UPDATE tickets SET checkouts = checkouts + 1 WHERE id = ?1", rusqlite::params![id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn ticket_delete(conn: &Connection, id: i64) -> Result<bool, String> {
    conn.execute(TICKETS_DDL, []).map_err(|e| e.to_string())?;
    let n = conn.execute("DELETE FROM tickets WHERE id = ?1", rusqlite::params![id])
        .map_err(|e| e.to_string())?;
    Ok(n > 0)
}

#[cfg(test)]
mod queued_task_tests {
    use super::*;
    use rusqlite::Connection;

    fn in_memory_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE queued_tasks (
                task_id TEXT PRIMARY KEY,
                session_id INTEGER NOT NULL,
                command TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at INTEGER NOT NULL,
                claimed_at INTEGER,
                result TEXT,
                error TEXT,
                finished_at INTEGER
             );
             CREATE INDEX idx_tasks_session ON queued_tasks(session_id);
             CREATE INDEX idx_tasks_status  ON queued_tasks(status);"
        ).unwrap();
        conn
    }

    #[test]
    fn queue_task_returns_uuid_string() {
        let conn = in_memory_db();
        let id = queue_task(&conn, 1, "whoami").unwrap();
        assert!(!id.is_empty());
        assert!(uuid::Uuid::parse_str(&id).is_ok());
    }

    #[test]
    fn queue_and_poll_roundtrip() {
        let conn = in_memory_db();
        let id = queue_task(&conn, 1, "id").unwrap();
        let tasks = poll_and_claim_tasks(&conn, 1, 10);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].task_id, id);
        assert_eq!(tasks[0].command, "id");
        assert_eq!(tasks[0].status, "running");
    }

    #[test]
    fn poll_claims_correct_session_only() {
        let conn = in_memory_db();
        queue_task(&conn, 1, "cmd1").unwrap();
        queue_task(&conn, 2, "cmd2").unwrap();
        let tasks = poll_and_claim_tasks(&conn, 1, 10);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].session_id, 1);
    }

    #[test]
    fn poll_respects_batch_limit() {
        let conn = in_memory_db();
        for i in 0..5 { queue_task(&conn, 1, &format!("cmd{}", i)).unwrap(); }
        let tasks = poll_and_claim_tasks(&conn, 1, 3);
        assert_eq!(tasks.len(), 3);
    }

    #[test]
    fn poll_empty_when_no_pending() {
        let conn = in_memory_db();
        assert!(poll_and_claim_tasks(&conn, 1, 10).is_empty());
    }

    #[test]
    fn poll_does_not_return_already_claimed_tasks() {
        let conn = in_memory_db();
        queue_task(&conn, 1, "cmd").unwrap();
        let first = poll_and_claim_tasks(&conn, 1, 10);
        assert_eq!(first.len(), 1);
        let second = poll_and_claim_tasks(&conn, 1, 10);
        assert!(second.is_empty());
    }

    #[test]
    fn complete_task_sets_status_and_result() {
        let conn = in_memory_db();
        let id = queue_task(&conn, 1, "whoami").unwrap();
        poll_and_claim_tasks(&conn, 1, 1);
        complete_task(&conn, &id, "root");
        let all = list_tasks(&conn, 1);
        assert_eq!(all[0].status, "completed");
        assert_eq!(all[0].result.as_deref(), Some("root"));
        assert!(all[0].finished_at.is_some());
    }

    #[test]
    fn fail_task_sets_status_and_error() {
        let conn = in_memory_db();
        let id = queue_task(&conn, 1, "bad_cmd").unwrap();
        poll_and_claim_tasks(&conn, 1, 1);
        fail_task(&conn, &id, "command not found");
        let all = list_tasks(&conn, 1);
        assert_eq!(all[0].status, "failed");
        assert_eq!(all[0].error.as_deref(), Some("command not found"));
    }

    #[test]
    fn list_tasks_returns_all_for_session() {
        let conn = in_memory_db();
        queue_task(&conn, 1, "a").unwrap();
        queue_task(&conn, 1, "b").unwrap();
        queue_task(&conn, 2, "c").unwrap();
        let tasks = list_tasks(&conn, 1);
        assert_eq!(tasks.len(), 2);
        assert!(tasks.iter().all(|t| t.session_id == 1));
    }

    #[test]
    fn clear_tasks_removes_all_for_session() {
        let conn = in_memory_db();
        queue_task(&conn, 1, "a").unwrap();
        queue_task(&conn, 1, "b").unwrap();
        queue_task(&conn, 2, "c").unwrap();
        clear_tasks(&conn, 1);
        assert!(list_tasks(&conn, 1).is_empty());
        assert_eq!(list_tasks(&conn, 2).len(), 1);
    }

    #[test]
    fn poll_returns_tasks_in_created_at_order() {
        let conn = in_memory_db();
        let now = chrono::Utc::now().timestamp();
        conn.execute(
            "INSERT INTO queued_tasks (task_id, session_id, command, status, created_at) VALUES ('id-1', 1, 'first', 'pending', ?1)",
            [now - 10],
        ).unwrap();
        conn.execute(
            "INSERT INTO queued_tasks (task_id, session_id, command, status, created_at) VALUES ('id-2', 1, 'second', 'pending', ?1)",
            [now],
        ).unwrap();
        let tasks = poll_and_claim_tasks(&conn, 1, 2);
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].task_id, "id-1");
    }
}

// ── IOC (Indicator of Compromise) tracker ─────────────────────────────────────
// Stores artifacts that the operator has deliberately left on a target host:
// files dropped, registry keys written, scheduled tasks, services, crontabs, etc.
// Operators mark entries as cleaned once the artifact is removed; unclean IOCs
// at end-of-engagement are a data-quality issue to flag in the debrief report.

#[derive(serde::Serialize, Debug, Clone)]
pub struct IocRow {
    pub id:          i64,
    pub session_id:  i64,
    pub ioc_type:    String,   // file | registry | service | task | crontab | other
    pub path:        String,
    pub detail:      Option<String>,
    pub cleanup_cmd: Option<String>,
    pub operator:    String,
    pub created_at:  String,
    pub cleaned_at:  Option<String>,
}

pub fn add_ioc(
    conn:        &Connection,
    session_id:  u32,
    ioc_type:    &str,
    path:        &str,
    detail:      Option<&str>,
    cleanup_cmd: Option<&str>,
    operator:    &str,
) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO iocs (session_id, ioc_type, path, detail, cleanup_cmd, operator)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![session_id, ioc_type, path, detail, cleanup_cmd, operator],
    )?;
    Ok(conn.last_insert_rowid())
}

fn map_ioc(row: &rusqlite::Row<'_>) -> rusqlite::Result<IocRow> {
    Ok(IocRow {
        id:          row.get(0)?,
        session_id:  row.get(1)?,
        ioc_type:    row.get(2)?,
        path:        row.get(3)?,
        detail:      row.get(4)?,
        cleanup_cmd: row.get(5)?,
        operator:    row.get(6)?,
        created_at:  row.get(7)?,
        cleaned_at:  row.get(8)?,
    })
}

pub fn list_iocs_for_session(conn: &Connection, session_id: u32) -> Vec<IocRow> {
    conn.prepare(
        "SELECT id, session_id, ioc_type, path, detail, cleanup_cmd, operator,
                created_at, cleaned_at
         FROM iocs WHERE session_id = ?1 ORDER BY created_at DESC"
    )
    .and_then(|mut s| s.query_map([session_id], map_ioc)
        .map(|rows| rows.filter_map(|r| r.ok()).collect()))
    .unwrap_or_default()
}

pub fn list_all_iocs(conn: &Connection) -> Vec<IocRow> {
    conn.prepare(
        "SELECT id, session_id, ioc_type, path, detail, cleanup_cmd, operator,
                created_at, cleaned_at
         FROM iocs ORDER BY cleaned_at IS NULL DESC, created_at DESC"
    )
    .and_then(|mut s| s.query_map([], map_ioc)
        .map(|rows| rows.filter_map(|r| r.ok()).collect()))
    .unwrap_or_default()
}

pub fn mark_ioc_cleaned(conn: &Connection, ioc_id: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE iocs SET cleaned_at = datetime('now') WHERE id = ?1 AND cleaned_at IS NULL",
        [ioc_id],
    )
}

pub fn delete_ioc(conn: &Connection, ioc_id: i64) -> rusqlite::Result<usize> {
    conn.execute("DELETE FROM iocs WHERE id = ?1", [ioc_id])
}

#[cfg(test)]
mod session_deps_tests {
    use super::*;

    fn in_memory_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SESSION_DEPS_DDL).unwrap();
        conn
    }

    #[test]
    fn record_and_query_roundtrip() {
        let conn = in_memory_db();
        let sha = "aa".repeat(32);
        let id = record_dep_event(&conn, 7, "shot", "1.0.0", Some(&sha), "grant").unwrap();
        assert!(id > 0);
        let rows = list_session_dep_events(&conn, 7);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].session_id, 7);
        assert_eq!(rows[0].dep_id, "shot");
        assert_eq!(rows[0].version, "1.0.0");
        assert_eq!(rows[0].sha256.as_deref(), Some(sha.as_str()));
        assert_eq!(rows[0].event, "grant");
        assert!(!rows[0].ts_utc.is_empty());
    }

    #[test]
    fn query_scopes_to_session_and_orders_oldest_first() {
        let conn = in_memory_db();
        record_dep_event(&conn, 1, "a", "1.0.0", None, "request").unwrap();
        record_dep_event(&conn, 2, "b", "2.0.0", None, "grant").unwrap();
        record_dep_event(&conn, 1, "a", "1.0.0", None, "installed").unwrap();
        let rows = list_session_dep_events(&conn, 1);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].event, "request");
        assert_eq!(rows[1].event, "installed");
        assert!(rows[1].id > rows[0].id);
    }

    #[test]
    fn sha256_is_nullable() {
        let conn = in_memory_db();
        record_dep_event(&conn, 3, "a", "1.0.0", None, "denied").unwrap();
        let rows = list_session_dep_events(&conn, 3);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].sha256.is_none());
    }

    #[test]
    fn ddl_is_idempotent_for_migrations() {
        let conn = in_memory_db();
        // Second application must be a no-op (migration path).
        conn.execute_batch(SESSION_DEPS_DDL).unwrap();
        record_dep_event(&conn, 1, "a", "1.0.0", None, "request").unwrap();
        assert_eq!(list_session_dep_events(&conn, 1).len(), 1);
    }
}
