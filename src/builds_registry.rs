// src/builds_registry.rs - persistent build registry (JSONL).
//
// Every completed build - whether driven by the panel build API
// (api/routes/builder.rs job watcher) or by the builder CLI
// (src/bin/builder.rs) - appends one JSON object per line to
// data/builds/builds.jsonl so the panel's Builds page can list ALL
// builds with their download URLs across server restarts (the in-memory
// build_jobs map is lost on restart).
//
// Properties:
// * append is atomic: rewrite via tmp file + rename, so a crash
// mid-write never truncates the registry;
// * reads tolerate corrupt lines (a torn write or manual edit skips
// that line, it does not fail the listing);
// * deletes are tombstones: DELETE appends {"build_id","deleted":true}
// and the reader collapses every build_id to its LATEST record;
// * the exe_url is /api/builds/<build_id>/download, served from the
// recorded exe_path after traversal validation.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

/// Registry location, relative to the server/builder working directory
/// (the project root; same convention as dist/payload_links.json).
pub const BUILDS_DIR: &str = "data/builds";
pub const BUILDS_JSONL: &str = "builds.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BuildRecord {
    pub build_id: String,
    /// RFC 3339 UTC timestamp of the record.
    pub ts_utc: String,
    #[serde(default)] pub platform: String,
    #[serde(default)] pub transport: String,
    #[serde(default)] pub host: String,
    #[serde(default)] pub port: String,
    #[serde(default)] pub profile: String,
    #[serde(default)] pub skeleton: bool,
    #[serde(default)] pub full: bool,
    #[serde(default)] pub deps: Vec<String>,
    /// Filesystem path of the built artifact (server-local).
    #[serde(default)] pub exe_path: Option<String>,
    /// Authenticated panel download URL: /api/builds/<build_id>/download.
    #[serde(default)] pub exe_url: Option<String>,
    #[serde(default)] pub exe_sha256: Option<String>,
    #[serde(default)] pub size_bytes: Option<u64>,
    #[serde(default)] pub built_by: String,
    /// Tombstone: a later line with deleted=true retires the record.
    #[serde(default)] pub deleted: bool,
}

impl BuildRecord {
    pub fn new(build_id: impl Into<String>, built_by: impl Into<String>) -> Self {
        let build_id = build_id.into();
        BuildRecord {
            exe_url: Some(Self::download_url(&build_id)),
            ts_utc: chrono::Utc::now().to_rfc3339(),
            build_id,
            built_by: built_by.into(),
            ..Default::default()
        }
    }

    pub fn download_url(build_id: &str) -> String {
        format!("/api/builds/{}/download", build_id)
    }
}

pub fn jsonl_path(root: &Path) -> PathBuf {
    root.join(BUILDS_DIR).join(BUILDS_JSONL)
}

/// Build IDs are generated server-side (UUIDs); accept only a conservative
/// charset so a path segment can never smuggle traversal into the download
/// route or the registry itself.
pub fn valid_build_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Append one record. Atomic via write-to-temp + rename in the same
/// directory (rename(2) is atomic within a filesystem on POSIX).
pub fn append_record(root: &Path, rec: &BuildRecord) -> io::Result<()> {
    let dir = root.join(BUILDS_DIR);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(BUILDS_JSONL);

    let mut buf = std::fs::read(&path).unwrap_or_default();
    let line = serde_json::to_string(rec)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');

    let tmp = dir.join(".builds.jsonl.tmp");
    std::fs::write(&tmp, &buf)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Read the registry: skip blank/corrupt lines, collapse each build_id to
/// its latest line (a tombstone retires it), return newest-first.
pub fn read_records(root: &Path) -> Vec<BuildRecord> {
    let content = match std::fs::read_to_string(jsonl_path(root)) {
        Ok(c) => c,
        Err(_) => return Vec::new(), // no registry yet = empty list
    };
    let mut latest: HashMap<String, BuildRecord> = HashMap::new();
    let mut order: Vec<String> = Vec::new(); // build_ids in last-write order
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Tolerate corrupt lines: a torn write loses one line, not all.
        let rec: BuildRecord = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if rec.build_id.is_empty() {
            continue;
        }
        order.retain(|id| id != &rec.build_id);
        if rec.deleted {
            latest.remove(&rec.build_id);
        } else {
            order.push(rec.build_id.clone());
            latest.insert(rec.build_id.clone(), rec);
        }
    }
    // Newest-first: last line in the file is the most recent record.
    order
        .iter()
        .rev()
        .filter_map(|id| latest.get(id).cloned())
        .collect()
}

/// Tombstone a build record. Returns Ok(false) when the id is unknown.
pub fn tombstone_record(root: &Path, build_id: &str, deleted_by: &str) -> io::Result<bool> {
    let known = read_records(root).iter().any(|r| r.build_id == build_id);
    if !known {
        return Ok(false);
    }
    let rec = BuildRecord {
        build_id: build_id.to_string(),
        ts_utc: chrono::Utc::now().to_rfc3339(),
        built_by: deleted_by.to_string(),
        deleted: true,
        ..Default::default()
    };
    append_record(root, &rec)?;
    Ok(true)
}

/// Streaming SHA-256 of a file, hex-encoded (no whole-file slurp).
pub fn sha256_file(path: &Path) -> io::Result<String> {
    use sha2::Digest;
    let mut f = std::fs::File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    io::copy(&mut f, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// Fill in the artifact-derived fields (path, size, sha256) of a record.
/// Failures degrade gracefully: the record still lists the build, just
/// without hash/size.
pub fn with_artifact(mut rec: BuildRecord, exe_path: &Path) -> BuildRecord {
    rec.exe_path = Some(exe_path.to_string_lossy().into_owned());
    if let Ok(meta) = std::fs::metadata(exe_path) {
        rec.size_bytes = Some(meta.len());
    }
    if let Ok(sha) = sha256_file(exe_path) {
        rec.exe_sha256 = Some(sha);
    }
    rec
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    fn rec(id: &str) -> BuildRecord {
        let mut r = BuildRecord::new(id, "tester");
        r.platform = "windows".into();
        r.transport = "https".into();
        r.host = "10.0.0.1".into();
        r.port = "443".into();
        r.profile = "default".into();
        r
    }

    #[test]
    fn append_then_read_roundtrip() {
        let root = tmp_root();
        append_record(root.path(), &rec("aaaa-1111")).unwrap();
        append_record(root.path(), &rec("bbbb-2222")).unwrap();
        let recs = read_records(root.path());
        assert_eq!(recs.len(), 2);
        // Newest-first ordering.
        assert_eq!(recs[0].build_id, "bbbb-2222");
        assert_eq!(recs[1].build_id, "aaaa-1111");
        assert_eq!(recs[0].exe_url.as_deref(), Some("/api/builds/bbbb-2222/download"));
    }

    #[test]
    fn missing_registry_reads_empty() {
        let root = tmp_root();
        assert!(read_records(root.path()).is_empty());
    }

    #[test]
    fn corrupt_lines_are_skipped() {
        let root = tmp_root();
        append_record(root.path(), &rec("good-1")).unwrap();
        // Simulate a torn write / manual edit garbage.
        let path = jsonl_path(root.path());
        let mut buf = std::fs::read(&path).unwrap();
        buf.extend_from_slice(b"{not json at all\n\n{\"build_id\":123}\n");
        std::fs::write(&path, &buf).unwrap();
        append_record(root.path(), &rec("good-2")).unwrap();
        let recs = read_records(root.path());
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].build_id, "good-2");
        assert_eq!(recs[1].build_id, "good-1");
    }

    #[test]
    fn duplicate_build_id_latest_wins() {
        let root = tmp_root();
        append_record(root.path(), &rec("dup-1")).unwrap();
        let mut updated = rec("dup-1");
        updated.profile = "updated".into();
        append_record(root.path(), &updated).unwrap();
        let recs = read_records(root.path());
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].profile, "updated");
    }

    #[test]
    fn tombstone_retires_record() {
        let root = tmp_root();
        append_record(root.path(), &rec("del-1")).unwrap();
        assert!(tombstone_record(root.path(), "del-1", "op").unwrap());
        assert!(read_records(root.path()).is_empty());
        // Unknown id -> Ok(false), no line appended.
        assert!(!tombstone_record(root.path(), "nope", "op").unwrap());
    }

    #[test]
    fn build_id_charset_rejects_traversal() {
        assert!(valid_build_id("3fa85f64-5717-4562-b3fc-2c963f66afa6"));
        assert!(valid_build_id("agent_pipeline_ab12cd34"));
        assert!(!valid_build_id(""));
        assert!(!valid_build_id("../etc/passwd"));
        assert!(!valid_build_id("a/b"));
        assert!(!valid_build_id("a\\b"));
        assert!(!valid_build_id(".."));
        assert!(!valid_build_id("id with spaces"));
    }

    #[test]
    fn with_artifact_fills_size_and_sha() {
        let root = tmp_root();
        let exe = root.path().join("agent.exe");
        std::fs::write(&exe, b"MZ fake payload").unwrap();
        let r = with_artifact(rec("art-1"), &exe);
        assert_eq!(r.size_bytes, Some(15));
        use sha2::Digest;
        let expect = format!("{:x}", sha2::Sha256::digest(b"MZ fake payload"));
        assert_eq!(r.exe_sha256, Some(expect));
        assert!(r.exe_path.as_deref().unwrap().ends_with("agent.exe"));
    }
}
