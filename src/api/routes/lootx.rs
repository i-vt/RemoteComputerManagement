// src/api/routes/lootx.rs
//
// GET /api/sessions/:id/loot?dedup=1
// Session-scoped loot listing with optional hash-based dedup (master
// list entry 67: "aggregate credential/loot dedup view"). Without
// `dedup=1` this is a plain recursive listing of the session package.
// With it, files are hashed (sha256, files > 256 MiB skipped) and
// content-identical copies are collapsed into one entry carrying the
// duplicate paths - a grabber run that pulls the same wallet/profile
// tree twice shows one logical file, not N.
//
// Auth: X-API-KEY middleware (router layer) + operator-or-admin role,
// identical to the existing /api/loot handlers in downloads.rs.

use axum::{
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
    http::StatusCode,
    Extension, Json,
};
use serde::Serialize;
use std::{collections::HashMap, path::Path as FsPath, sync::Arc};
use crate::api::state::ApiContext;
use crate::api::middleware::OperatorInfo;

/// Files larger than this are never hashed (and therefore never deduped):
/// hashing a multi-GB memory dump per listing request would stall the API.
const DEDUP_HASH_CAP: u64 = 256 * 1024 * 1024;

/// One file found in the session package (pre-dedup record).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct LootFile {
    pub path: String,          // package-relative, '/' separators
    pub size: u64,
    pub modified: u64,
    pub sha256: Option<String>,
}

/// One entry of the deduplicated view.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct DedupEntry {
    pub path: String,
    pub size: u64,
    pub modified: u64,
    pub sha256: Option<String>,
    pub dup_count: u32,            // 0 = unique
    pub dup_paths: Vec<String>,    // content-identical copies
}

/// Collapse content-identical files. Pure - unit tested.
///
/// Grouping key: (sha256, size). Files without a hash (over the cap or
/// unreadable) are NEVER grouped. The canonical entry of a group is the
/// lexicographically smallest path, which keeps the view stable across
/// runs. Returns (entries, duplicates_removed).
pub(crate) fn dedup_loot(files: &[LootFile]) -> (Vec<DedupEntry>, usize) {
    let mut groups: HashMap<(String, u64), Vec<&LootFile>> = HashMap::new();
    let mut singles: Vec<&LootFile> = Vec::new();
    for f in files {
        match &f.sha256 {
            Some(h) => groups.entry((h.clone(), f.size)).or_default().push(f),
            None    => singles.push(f),
        }
    }

    let mut entries: Vec<DedupEntry> = Vec::new();
    let mut removed = 0usize;

    for f in singles {
        entries.push(DedupEntry {
            path: f.path.clone(), size: f.size, modified: f.modified,
            sha256: f.sha256.clone(), dup_count: 0, dup_paths: vec![],
        });
    }
    for (_key, mut group) in groups {
        // Stable canonical: smallest path wins.
        group.sort_by(|a, b| a.path.cmp(&b.path));
        let first = group[0];
        let dups: Vec<String> = group[1..].iter().map(|f| f.path.clone()).collect();
        removed += dups.len();
        entries.push(DedupEntry {
            path: first.path.clone(), size: first.size, modified: first.modified,
            sha256: first.sha256.clone(),
            dup_count: dups.len() as u32,
            dup_paths: dups,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    (entries, removed)
}

/// Recursively collect files under `dir`, returning package-relative paths.
fn walk_loot(dir: &FsPath, prefix: &str, out: &mut Vec<LootFile>, hash: bool) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = if prefix.is_empty() { name.clone() } else { format!("{}/{}", prefix, name) };
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            walk_loot(&path, &rel, out, hash);
            continue;
        }
        if !meta.is_file() { continue; }
        let modified = meta.modified().ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let sha256 = if hash && meta.len() <= DEDUP_HASH_CAP {
            std::fs::read(&path).ok().map(|bytes| {
                use sha2::Digest as _;
                format!("{:x}", sha2::Sha256::digest(&bytes))
            })
        } else {
            None
        };
        out.push(LootFile { path: rel, size: meta.len(), modified, sha256 });
    }
}

/// GET /api/sessions/:id/loot?dedup=1
pub async fn session_loot(
    Path(session_id): Path<u32>,
    State(state): State<Arc<ApiContext>>,
    Query(params): Query<HashMap<String, String>>,
    Extension(operator): Extension<OperatorInfo>,
) -> Response {
    // Loot contents are operationally sensitive - same bar as /api/loot.
    if !operator.can_execute() {
        return (StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "Insufficient permissions"}))).into_response();
    }
    let dedup = params.get("dedup").map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let result = tokio::task::spawn_blocking(move || {
        let (hostname, computer_id) = state
            .db
            .get()
            .ok()
            .and_then(|conn| {
                conn.query_row(
                    "SELECT hostname, computer_id FROM sessions WHERE id = ?1",
                    rusqlite::params![session_id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .ok()
            })
            .unwrap_or_default();
        if hostname.is_empty() && computer_id.is_empty() {
            return None;
        }
        // Non-creating lookup: a GET must not mint package dirs.
        let pkg = crate::server::session::package_if_exists(&hostname, &computer_id)?;
        let root_name = pkg.root_name();
        let mut files = Vec::new();
        walk_loot(pkg.root(), "", &mut files, dedup);
        Some((root_name, files))
    })
    .await
    .unwrap_or(None);

    let Some((root_name, files)) = result else {
        return (StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session or loot package not found"}))).into_response();
    };

    if dedup {
        let total = files.len();
        let (entries, removed) = dedup_loot(&files);
        Json(serde_json::json!({
            "session_id": session_id,
            "root": root_name,
            "dedup": true,
            "total_files": total,
            "unique_files": entries.len(),
            "duplicates_removed": removed,
            "entries": entries,
        })).into_response()
    } else {
        let total = files.len();
        Json(serde_json::json!({
            "session_id": session_id,
            "root": root_name,
            "dedup": false,
            "total_files": total,
            "entries": files,
        })).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get, body::Body, http::Request};
    use tower::ServiceExt;

    fn lf(path: &str, size: u64, sha: Option<&str>) -> LootFile {
        LootFile {
            path: path.to_string(),
            size,
            modified: 0,
            sha256: sha.map(str::to_string),
        }
    }

    #[test]
    fn dedup_collapses_identical_content() {
        let files = vec![
            lf("downloads/a/id_rsa", 100, Some("h1")),
            lf("downloads/b/id_rsa", 100, Some("h1")),
            lf("downloads/c/other", 100, Some("h1")), // same hash -> same group
            lf("downloads/uniq", 50, Some("h2")),
        ];
        let (entries, removed) = dedup_loot(&files);
        assert_eq!(removed, 2);
        assert_eq!(entries.len(), 2);
        let g = entries.iter().find(|e| e.sha256.as_deref() == Some("h1")).unwrap();
        assert_eq!(g.path, "downloads/a/id_rsa", "smallest path is canonical");
        assert_eq!(g.dup_count, 2);
        assert_eq!(g.dup_paths, vec!["downloads/b/id_rsa", "downloads/c/other"]);
    }

    #[test]
    fn dedup_never_groups_unhashed_files() {
        let files = vec![
            lf("big1", 999, None),
            lf("big2", 999, None),
        ];
        let (entries, removed) = dedup_loot(&files);
        assert_eq!(removed, 0);
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn dedup_same_hash_different_size_stays_separate() {
        // Paranoia guard: hash+size both form the key.
        let files = vec![
            lf("a", 10, Some("hx")),
            lf("b", 20, Some("hx")),
        ];
        let (_entries, removed) = dedup_loot(&files);
        assert_eq!(removed, 0);
    }

    #[test]
    fn dedup_empty_input() {
        let (entries, removed) = dedup_loot(&[]);
        assert!(entries.is_empty());
        assert_eq!(removed, 0);
    }

    // ── Route auth test (viewer must not read loot) ──────────────────────

    fn test_ctx() -> Arc<ApiContext> {
        let path = format!("/tmp/rcm_lootx_{}.db", uuid::Uuid::new_v4());
        let manager = r2d2_sqlite::SqliteConnectionManager::file(&path)
            .with_init(|c| c.execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;"
            ));
        let pool = r2d2::Pool::builder().max_size(2).build(manager).unwrap();
        pool.get().unwrap().execute_batch(
            "CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY, hostname TEXT, computer_id TEXT
             );"
        ).unwrap();
        let sessions: crate::common::SharedSessions = Arc::new(dashmap::DashMap::new());
        let results = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let mgr = crate::server::listeners::ListenerManager::new(
            pool.clone(), sessions.clone(), results.clone(), vec![], vec![], vec![],
        );
        Arc::new(ApiContext {
            sessions,
            db: pool,
            results,
            proxies: Arc::new(std::sync::Mutex::new(HashMap::new())),
            rportfwds: Arc::new(std::sync::Mutex::new(HashMap::new())),
            listener_mgr: Arc::new(tokio::sync::Mutex::new(mgr)),
            login_limiter: Arc::new(std::sync::Mutex::new(HashMap::new())),
            build_jobs: Arc::new(std::sync::Mutex::new(HashMap::new())),
            payload_links: Arc::new(std::sync::Mutex::new(HashMap::new())),
            dl_limiter: Arc::new(std::sync::Mutex::new(HashMap::new())),
        })
    }

    fn lootx_router(role: &str) -> Router {
        let op = OperatorInfo { id: 1, username: role.into(), role: role.into() };
        Router::new()
            .route("/api/sessions/:id/loot", get(session_loot))
            .layer(Extension(op))
            .with_state(test_ctx())
    }

    #[tokio::test]
    async fn session_loot_rejects_viewer() {
        let app = lootx_router("viewer");
        let req = Request::builder()
            .uri("/api/sessions/1/loot?dedup=1")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn session_loot_unknown_session_is_404_not_403() {
        // Operator passes auth; a session with no package yields 404
        // (and a GET must not mint one).
        let app = lootx_router("operator");
        let req = Request::builder()
            .uri("/api/sessions/999/loot?dedup=1")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }
}
