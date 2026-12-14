// tests/test_logging.rs - Integration tests for the structured logger.
//
// Covers the public API of src/logging.rs: JSON-lines schema, per-file
// rotation, total-budget oldest-first cleanup, and the opt-in agent error
// sink (memory ring always, file only when active).

use rcm::logging::{Level, LogConfig, Logger};

fn byte_cfg(dir: &std::path::Path, file: u64, total: u64) -> LogConfig {
    LogConfig {
        dir: dir.to_path_buf(),
        max_file_bytes: file,
        max_total_bytes: total,
    }
}

#[test]
fn json_schema_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let logger = Logger::new(byte_cfg(dir.path(), 1 << 20, 8 << 20));
    logger.log(Level::Error, "agent-deps", Some("s1"), "boom", serde_json::json!({"dep": "x"}));
    logger.log(Level::Debug, "agent-deps", None, "trace", serde_json::Value::Null);

    let lines: Vec<String> = std::fs::read_to_string(dir.path().join("agent-deps.log"))
        .unwrap()
        .lines()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        for key in ["ts_local", "ts_utc", "level", "module", "message", "context"] {
            assert!(rec.get(key).is_some(), "schema key {} missing in {}", key, line);
        }
    }
    let first: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(first["level"], "error");
    assert_eq!(first["session_id"], "s1");
    let second: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
    assert!(second.get("session_id").is_none());
    assert_eq!(second["context"], serde_json::json!({}));
}

#[test]
fn rotation_and_total_budget() {
    let dir = tempfile::tempdir().unwrap();
    let logger = Logger::new(byte_cfg(dir.path(), 1024, 6 * 1024));
    for i in 0..120 {
        logger.log(Level::Info, "busy", None, &format!("payload line {:04}", i), serde_json::Value::Null);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let mut total = 0u64;
    let mut rotated = 0;
    let mut active_exists = false;
    for e in std::fs::read_dir(dir.path()).unwrap().flatten() {
        if !e.path().is_file() {
            continue;
        }
        total += e.metadata().unwrap().len();
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "busy.log" {
            active_exists = true;
        } else {
            rotated += 1;
        }
    }
    assert!(rotated > 0, "rotation never happened");
    assert!(active_exists, "active file missing");
    // Budget is enforced modulo one in-budget active file.
    assert!(total <= 6 * 1024 + 1024, "total {} over budget", total);
}

#[test]
fn invalid_env_fails_fast() {
    // RCM_LOG_MAX_TOTAL_MB smaller than the per-file budget is a config
    // error, not a runtime surprise.
    std::env::set_var("RCM_LOG_MAX_FILE_MB", "50");
    std::env::set_var("RCM_LOG_MAX_TOTAL_MB", "10");
    assert!(LogConfig::from_env().is_err());
    std::env::set_var("RCM_LOG_MAX_FILE_MB", "abc");
    assert!(LogConfig::from_env().is_err());
    std::env::remove_var("RCM_LOG_MAX_FILE_MB");
    std::env::remove_var("RCM_LOG_MAX_TOTAL_MB");
    let cfg = LogConfig::from_env().unwrap();
    assert_eq!(cfg.max_file_bytes, 10 * 1024 * 1024);
    assert_eq!(cfg.max_total_bytes, 100 * 1024 * 1024);
}

#[test]
fn error_sink_gating() {
    use rcm::logging::{error_ring_snapshot, log_error_event, set_error_sink_active};
    set_error_sink_active(false);
    let before = error_ring_snapshot().len();
    log_error_event("agent-core", "integration-ring-check");
    let ring = error_ring_snapshot();
    assert_eq!(ring.len(), before + 1);
    assert!(ring.last().unwrap().contains("integration-ring-check"));
    // Ring entries are valid log-schema JSON lines.
    let rec: serde_json::Value = serde_json::from_str(ring.last().unwrap().trim()).unwrap();
    assert_eq!(rec["level"], "error");
    assert_eq!(rec["module"], "agent-core");
}
