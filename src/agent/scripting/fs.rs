// src/agent/scripting/fs.rs
use rhai::Engine;
use std::fs;
use super::helpers::get_directory_json;
use crate::strcrypt_rt;
use strcrypt::aes_str;

pub fn register(engine: &mut Engine) {
    engine.register_fn(&aes_str!("internal_read"), |path: &str| -> String {
        match fs::read_to_string(path) {
            Ok(c)  => c,
            Err(e) => format!("{}{}", aes_str!("Error: "), e),
        }
    });

    engine.register_fn(&aes_str!("internal_write"), |path: &str, data: &str| -> String {
        match fs::write(path, data) {
            Ok(_)  => aes_str!("Success"),
            Err(e) => format!("{}{}", aes_str!("Error: "), e),
        }
    });

    engine.register_fn(&aes_str!("internal_ls"), |path: &str| -> String {
        get_directory_json(path)
    });

    engine.register_fn(&aes_str!("internal_self_path"), || -> String {
        std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default()
    });

    // Remove a file (or empty dir). Used by store-and-pass to drop vault
    // segments after the edge acks them.
    engine.register_fn(&aes_str!("internal_delete"), |path: &str| -> String {
        let p = std::path::Path::new(path);
        let res = if p.is_dir() { fs::remove_dir(p) } else { fs::remove_file(p) };
        match res {
            Ok(_)  => aes_str!("OK"),
            Err(e) => format!("{}{}", aes_str!("Error: "), e),
        }
    });

    // Secure erase: N overwrite passes with random data, truncate to zero,
    // then unlink. Returns "OK <bytes>" or an error string. Journaling FS
    // caveats apply (SSD wear levelling) - acceptable for lab burn-down.
    engine.register_fn(&aes_str!("internal_secure_erase"), |path: &str, passes: i64| -> String {
        use std::io::Write;
        let passes = if passes <= 0 { 1 } else { passes.min(16) } as usize;
        let p = std::path::Path::new(path);
        let size = match fs::metadata(p) {
            Ok(m) => m.len() as usize,
            Err(e) => return format!("{}{}", aes_str!("Error: "), e),
        };
        for _ in 0..passes {
            let block = {
                let mut v = vec![0u8; 65536];
                let mut seed: u64 = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64).unwrap_or(0x9e3779b97f4a7c15);
                for b in v.iter_mut() {
                    // xorshift64* for fast random-ish bytes
                    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                    seed = seed.wrapping_mul(0x2545F4914F6CDD1D);
                    *b = (seed >> 56) as u8;
                }
                v
            };
            match fs::OpenOptions::new().write(true).truncate(true).open(p) {
                Ok(mut f) => {
                    let mut left = size;
                    while left > 0 {
                        let n = left.min(block.len());
                        if f.write_all(&block[..n]).is_err() { break; }
                        left -= n;
                    }
                    let _ = f.sync_all();
                }
                Err(e) => return format!("{}{}", aes_str!("Error: "), e),
            }
        }
        // final truncate + unlink
        let _ = fs::OpenOptions::new().write(true).truncate(true).open(p);
        match fs::remove_file(p) {
            Ok(_)  => format!("OK {}", size),
            Err(e) => format!("{}{}", aes_str!("Error: "), e),
        }
    });
}


/// Overwrite+unlink a file; reusable from non-scripting modules (memfd burn).
pub fn fs_wipe(path: &str) -> Result<String, String> {
    use std::io::Write;
    let p = std::path::Path::new(path);
    let size = fs::metadata(p).map(|m| m.len() as usize).unwrap_or(0);
    if size > 0 {
        if let Ok(mut f) = fs::OpenOptions::new().write(true).truncate(true).open(p) {
            let block = vec![0xA5u8; 65536];
            let mut left = size;
            while left > 0 {
                let n = left.min(block.len());
                if f.write_all(&block[..n]).is_err() { break; }
                left -= n;
            }
            let _ = f.sync_all();
        }
    }
    fs::remove_file(p).map(|_| "OK".to_string()).map_err(|e| e.to_string())
}
