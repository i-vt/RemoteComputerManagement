//! Panel-hosted wheelhouse: pre-staged python wheels so agents can install
//! offensive tooling offline from the C2 (no PyPI, no manual downloads).
//! GET /wheelhouse/ -> index.html (pip --find-links compatible)
//! GET /wheelhouse/<file> -> the wheel (application/octet-stream)
//! Unauthenticated on purpose: wheels are public packages, no secrets.

use axum::extract::Path;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};

fn wheel_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(crate::config::config().rcm.wheelhouse_dir.clone())
}

pub async fn index() -> Response {
    let idx = wheel_dir().join("index.html");
    match std::fs::read(&idx) {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            bytes,
        ).into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            "wheelhouse index missing — run gen_wheel_index.py after downloading wheels",
        ).into_response(),
    }
}

pub async fn file(Path(name): Path<String>) -> Response {
    // strict filename validation: basename only, sane chars, must end .whl
    let ok = !name.is_empty()
        && name.len() < 200
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        && name.ends_with(".whl");
    if !ok {
        return (StatusCode::BAD_REQUEST, "invalid wheel name").into_response();
    }
    let path = wheel_dir().join(&name);
    match std::fs::read(&path) {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CONTENT_DISPOSITION, (format!("attachment; filename=\"{}\"", name)).as_str()),
            ],
            bytes,
        ).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}
