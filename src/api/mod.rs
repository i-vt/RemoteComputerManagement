pub mod state;
pub mod models;
pub mod middleware;
pub mod routes;

use axum::{
    routing::{get, post, delete},
    Router, middleware as axum_middleware,
    extract::{DefaultBodyLimit, Path},
    response::{IntoResponse, Response},
    http::{StatusCode, header},
};
use tower_http::cors::{CorsLayer, AllowOrigin};
use http::Method;
use http::HeaderValue;
use std::sync::{Arc, Mutex};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::common::SharedSessions;
use crate::config::config;
use crate::database::DbPool;

pub use state::{ApiContext, SharedResults, SharedProxies, SharedListenerManager, SharedBuildJobs};
use crate::api::routes::downloads;
use crate::api::routes::lootx; // A5 feat/a5-grabber-recon: session loot dedup view
use crate::api::routes::iocs;
use crate::api::routes::deps;
use crate::api::routes::rcm;
use crate::api::routes::{hosts, proxies, modules, extensions, history, operators, listeners, builder, builds, topology, tasks, payloads, alerts, hvnc, media, interactive};

// ── Panel static file serving ──────────────────────────────────────────

async fn serve_panel() -> Response {
    serve_file("index.html").await
}

async fn serve_static(Path(tail): Path<String>) -> Response {
    let relative = tail.trim_start_matches('/');
    if relative.contains("..") || relative.contains('\\') {
        return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
    }
    serve_file(relative).await
}

async fn serve_file(relative_path: &str) -> Response {
    let cwd_candidate = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("panel")
        .join(relative_path);

    let exe_candidate = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .map(|base| base.join("panel").join(relative_path));

    let candidates: Vec<PathBuf> = std::iter::once(cwd_candidate)
        .chain(exe_candidate)
        .collect();

    match candidates.into_iter().find(|p| p.is_file()) {
        None => (StatusCode::NOT_FOUND, "File not found").into_response(),
        Some(path) => match std::fs::read(&path) {
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Read error").into_response(),
            Ok(bytes) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, mime_type(relative_path))],
                bytes,
            ).into_response(),
        },
    }
}

fn mime_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js"   => "application/javascript; charset=utf-8",
        "css"  => "text/css; charset=utf-8",
        "png"  => "image/png",
        "ico"  => "image/x-icon",
        "svg"  => "image/svg+xml",
        "json" => "application/json",
        _      => "application/octet-stream",
    }
}

// ── API server ─────────────────────────────────────────────────────────

pub async fn start_api_server(
    sessions: SharedSessions,
    db: DbPool,
    results: SharedResults,
    proxies: SharedProxies,
    listener_mgr: SharedListenerManager,
    port: u16,
) {
    let shared_state = Arc::new(ApiContext {
        sessions,
        db,
        results,
        proxies,
        listener_mgr,
        rportfwds:     Arc::new(Mutex::new(HashMap::new())),
        login_limiter: Arc::new(Mutex::new(HashMap::new())),
        build_jobs:    Arc::new(Mutex::new(HashMap::new())),
        payload_links: Arc::new(Mutex::new(HashMap::new())),
        dl_limiter:    Arc::new(Mutex::new(HashMap::new())),
    });

    // Restore persisted /dl/<token>/<name> payload links so they survive
    // server restarts (sidecar: dist/payload_links.json).
    payloads::load_registry(&shared_state.payload_links);

    // The panel is served from this same API port, so the loopback origins
    // track the bound port (config.server.api_port by default).
    let allowed_origins = [
        format!("http://127.0.0.1:{}", port),
        format!("http://localhost:{}", port),
        "http://127.0.0.1:8081".to_string(),
        "http://localhost:8081".to_string(),
        "http://127.0.0.1".to_string(),
        "http://localhost".to_string(),
    ].map(|s| s.parse::<HeaderValue>().unwrap());

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed_origins))
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::HeaderName::from_static("x-api-key")])
        .max_age(std::time::Duration::from_secs(3600));

    // ── Public routes (no auth) ────────────────────────────────────────
    // Only the panel shell and the login endpoint belong here. NOTHING
    // that returns operator data, agent data, or files may be added to
    // this router.
    let public_routes = Router::new()
        .route("/", get(serve_panel))
        .route("/panel/*tail", get(serve_static))
        .route("/api/auth/login", post(operators::login))
        // Randomized payload hosting: unguessable token + benign name serve
        // the build artifact WITHOUT auth (per-IP rate limited in handler).
        .route("/dl/:token/:name", get(payloads::serve_payload));

    // ── Protected routes (X-API-KEY header required) ───────────────────
    let protected_routes = Router::new()
        .route("/api/auth/me",                    get(operators::whoami))
        .route("/api/auth/logout",                post(operators::logout))
        .route("/api/auth/change_password",       post(operators::change_password))
        .route("/api/operators",                  get(operators::list).post(operators::create))
        .route("/api/operators/:name",            delete(operators::delete))
        .route("/api/operators/:name/revoke",     post(operators::revoke_keys))
        .route("/api/operators/:name/password",   post(operators::admin_reset_password))
        .route("/api/audit",                      get(operators::audit_log_handler))
        .route("/api/config/webhook",             get(operators::get_webhook).post(operators::set_webhook))
        .route("/api/config/recon",               get(operators::list_recon).post(operators::add_recon))
        .route("/api/config/recon/:id",           delete(operators::remove_recon))
        .route("/api/server/c2-hints",            get(listeners::c2_hints))
        .route("/api/listeners",                  get(listeners::list).post(listeners::create))
        .route("/api/listeners/profiles",         get(listeners::profiles))
        .route("/api/listeners/:id",              delete(listeners::delete))
        .route("/api/listeners/:id/start",        post(listeners::start))
        .route("/api/listeners/:id/stop",         post(listeners::stop))
        .route("/api/tickets",                    get(routes::tickets::list).post(routes::tickets::import))
        .route("/api/tickets/:id",              delete(routes::tickets::delete))
        .route("/api/tickets/:id/:kind",        get(routes::tickets::get_blob))
        .route("/wheelhouse/",                    get(routes::wheel::index))
        .route("/wheelhouse/:name",              get(routes::wheel::file))
        .route("/api/hosts",                      get(hosts::list_hosts))
        .route("/api/hosts/:id",                 delete(hosts::delete_host))
        .route("/api/hosts/:id/command",          post(hosts::send_command))
        .route("/api/hosts/:id/upload",           post(hosts::upload_chunk))
        .route("/api/hosts/:id/output/:req_id",   get(hosts::get_output))
        .route("/api/hosts/:id/history",          get(history::get_history))
        .route("/api/history",                    get(history::get_global_history))
        .route("/api/hosts/:id/files/browse",     get(hosts::browse_files))
        .route("/api/hosts/:id/notes",            get(hosts::get_notes).post(hosts::add_note))
        .route("/api/hosts/:id/notes/:note_id",   delete(hosts::delete_note))
        .route("/api/broadcast",                  post(hosts::broadcast))
        .route("/api/broadcast/module",           post(modules::broadcast_module))
        .route("/api/modules",                    get(modules::list_modules))
        .route("/api/extensions",                 get(extensions::list_extensions))
        .route("/api/extensions/:name",           get(extensions::get_extension)
                                                  .put(extensions::put_extension)
                                                  .delete(extensions::delete_extension))
        .route("/api/modules/:name",              get(extensions::get_module)
                                                  .put(extensions::put_module)
                                                  .delete(extensions::delete_module))
        .route("/api/hosts/:id/modules/:module_name", post(modules::execute_module))
        .route("/api/hosts/:id/extensions/:filename", post(modules::deploy_extension))
        .route("/api/proxies",                    get(proxies::list_proxies))
        .route("/api/hosts/:id/proxy",            post(proxies::start_proxy).delete(proxies::stop_proxy))
        .route("/api/hosts/:id/proxy/check",      post(proxies::check_proxy_ip))
        .route("/api/hosts/:id/screenshots",       get(downloads::list_screenshots))
        // Loot/screenshot file serving is AUTHENTICATED via the X-API-KEY
        // header only; query-string keys are not accepted.
        .route("/api/downloads/*path",             get(downloads::serve_download))
        .route("/api/loot",                       get(downloads::list_loot).delete(downloads::delete_loot))
        .route("/api/loot/zip",                   get(downloads::zip_loot))
        // feat/a5-grabber-recon: session-scoped loot with ?dedup=1
        .route("/api/sessions/:id/loot",            get(lootx::session_loot))
        // per-file sha256 for the loot view hash column (streamed, not slurped)
        .route("/api/loot/hash",                  get(downloads::hash_loot))
        // keyword-alert rule CRUD + event feed for the panel bell
        .route("/api/alerts",                     get(alerts::list).post(alerts::create))
        .route("/api/alerts/:id",                 axum::routing::put(alerts::update).delete(alerts::delete))
        .route("/api/alerts/active",              get(alerts::active))
        .route("/api/alerts/events",              get(alerts::events))
        .route("/api/alerts/events/:id/read",     post(alerts::mark_read))
        .route("/api/alerts/events/read_all",     post(alerts::mark_all_read))
        // RCM package management (SPEC §5) - authenticated like everything else
        .route("/api/rcm/packages",               get(rcm::list_packages))
        .route("/api/rcm/seal",                   post(rcm::seal_package))
        .route("/api/rcm/verify",                 post(rcm::verify_package))
        .route("/api/iocs",                       get(iocs::list_all))
        .route("/api/hosts/:id/iocs",             get(iocs::list_for_session).post(iocs::add))
        .route("/api/iocs/:id/clean",             post(iocs::mark_clean))
        .route("/api/iocs/:id",                   delete(iocs::delete))
        .route("/api/rportfwds",                  get(proxies::list_rportfwds))
        .route("/api/hosts/:id/rportfwd",         post(proxies::start_rportfwd).delete(proxies::stop_rportfwd))
        // Builder - all behind auth; download uses fetch+blob in JS so X-API-KEY is sent
        .route("/api/builder/build",              post(builder::start_build))
        .route("/api/builder/jobs",               get(builder::list_jobs))
        .route("/api/builder/jobs/:id/status",    get(builder::job_status))
        .route("/api/builder/jobs/:id/download",  get(builder::download_artifact))
        // Persistent build registry (data/builds/builds.jsonl) - survives
        // restarts, unlike the in-memory job list above. Download streams
        // the recorded artifact; delete tombstones the JSONL record.
        .route("/api/builds",                     get(builds::list_builds))
        .route("/api/builds/:id/download",        get(builds::download_build))
        .route("/api/builds/:id",                 delete(builds::delete_build))
        // Topology - passive route-planning over already-reported agent interfaces
        .route("/api/topology/plan",              get(topology::plan))
        .route("/api/topology/snapshot",          get(topology::snapshot))
        // Hibernation task queue - queue commands for low-beacon-rate agents
        .route("/api/hosts/:id/queue",            post(tasks::queue_task))
        .route("/api/hosts/:id/tasks",            get(tasks::list_tasks))
        .route("/api/hosts/:id/tasks/:task_id",   get(tasks::get_task))
        .route("/api/hosts/:id/tasks/:task_id",   delete(tasks::cancel_task))

        // Dependency depot (dep_abi 1.0.0)
        .route("/api/deps",                       get(deps::list_deps).post(deps::upload_dep))
        .route("/api/deps/:id",                   get(deps::get_dep))
        .route("/api/deps/:id/:version",          delete(deps::deprecate_dep))
        .route("/api/toolpacks",                    get(routes::toolpacks::list).post(routes::toolpacks::upload))
        .route("/api/toolpacks/:name/:version",      get(routes::toolpacks::get).delete(routes::toolpacks::delete))
        .route("/api/sessions/:id/modules",       get(deps::session_modules))
        .route("/api/sessions/:id/deps/preload",  post(deps::preload_deps))
        .route("/api/sessions/:id/deps/purge",    post(deps::purge_deps))
        // HVNC - hidden desktop control + MJPEG frame stream
        .route("/api/sessions/:id/hvnc/start",     post(hvnc::hvnc_start))
        .route("/api/sessions/:id/hvnc/stop",      post(hvnc::hvnc_stop))
        .route("/api/sessions/:id/hvnc/status",    get(hvnc::hvnc_status))
        .route("/api/sessions/:id/hvnc/stream",    get(hvnc::hvnc_stream))
        .route("/api/sessions/:id/hvnc/input",     post(hvnc::hvnc_input))
        .route("/api/sessions/:id/hvnc/clipboard", get(hvnc::hvnc_clipboard_get).post(hvnc::hvnc_clipboard_set))
        .route("/api/sessions/:id/hvnc/rect",      post(hvnc::hvnc_rect))
        .route("/api/sessions/:id/media/start",         post(media::media_start))
        .route("/api/sessions/:id/media/stop",          post(media::media_stop))
        .route("/api/sessions/:id/media/status",        get(media::media_status))
        .route("/api/sessions/:id/media/screen/stream", get(media::media_screen_stream))
        .route("/api/sessions/:id/media/audio/chunks",  get(media::media_audio_chunks))
        // Interactive access - PTY shells, live screen, input injection.
        // Live data streams as chunked NDJSON (fetch ReadableStream keeps
        // the X-API-KEY header, unlike WebSocket/EventSource).
        .route("/api/sessions/:id/pty",                get(interactive::list_or_stream_pty).post(interactive::open_pty))
        .route("/api/sessions/:id/pty/:pty/write",     post(interactive::pty_write))
        .route("/api/sessions/:id/pty/:pty/resize",    post(interactive::pty_resize))
        .route("/api/sessions/:id/pty/:pty/close",     post(interactive::pty_close))
        .route("/api/sessions/:id/screen",             get(interactive::list_or_stream_screen))
        .route("/api/sessions/:id/screen/start",       post(interactive::start_stream))
        .route("/api/sessions/:id/screen/stop",        post(interactive::stop_stream))
        .route("/api/sessions/:id/input/mouse",        post(interactive::input_mouse))
        .route("/api/sessions/:id/input/key",          post(interactive::input_key))
        .route("/api/sessions/:id/clipboard",          get(interactive::clipboard_get).post(interactive::clipboard_set))
        .route_layer(axum_middleware::from_fn_with_state(shared_state.clone(), middleware::auth));

    let app = public_routes
        .merge(protected_routes)
        .layer(DefaultBodyLimit::max(config().server.http_body_limit_bytes))
        .layer(cors)
        .with_state(shared_state);

    // Loopback by default (config.server.api_bind_addr). The panel and REST
    // API share this port and are protected only by the API key, so binding
    // a non-loopback address exposes them to the network - warn loudly.
    let bind_ip: std::net::IpAddr = config().server.api_bind_addr.parse()
        .unwrap_or_else(|_| {
            eprintln!("[-] Invalid server.api_bind_addr '{}' - falling back to 127.0.0.1",
                config().server.api_bind_addr);
            std::net::IpAddr::from([127, 0, 0, 1])
        });
    if !bind_ip.is_loopback() {
        eprintln!("[!] WARNING: API/Web panel binding {} - reachable off-host, protected only by the API key", bind_ip);
    }
    let addr = SocketAddr::from((bind_ip, port));
    eprintln!("[+] API Endpoint: http://{}:{}", bind_ip, port);
    eprintln!("[+] Web Panel:    http://{}:{}", bind_ip, port);

    let server = axum::Server::bind(&addr)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>());

    if let Err(e) = server.await {
        eprintln!("[-] API Server Error: {}", e);
    }
}
