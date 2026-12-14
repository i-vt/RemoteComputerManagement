// tests/test_scaffolding_audit.rs
//
// Anti-regression audits against the verification-review meta-pattern:
// scaffolding (builder-injected cfgs, config knobs) must not merge without
// consumers, and tests must not pin effects that do not exist.
//
// AUDIT 1 - every `--cfg <name>` the builder injects into RUSTFLAGS must
// gate at least one cfg occurrence in src/ (decorative cfgs
// fail CI forever).
// AUDIT 2 - every leaf key in the config template must be consumed
// somewhere in src/ outside src/config.rs, or be explicitly
// listed as documentation-only below.
// BEHAVIOR - the screenshot extension default flows through the session
// ext decision and the package save path; the tool stamp
// default is unchanged.

use std::path::{Path, PathBuf};

/// Leaf keys that are documentation-only BY DESIGN, each with its
/// justification. Anything not listed here must have a real consumer.
const ALLOWED_DOC_ONLY: &[(&str, &str)] = &[(
    "rcm.spec_version",
    "protocol constant: rcm::xml::SPEC_VERSION is the single source; the \
     config key documents the value for operators and is intentionally not \
     read (see the comment on SPEC_VERSION in src/rcm/xml.rs)",
)];

/// Recursively collect every .rs file under dir.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("src dir readable") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn src_tree() -> Vec<PathBuf> {
    let mut files = Vec::new();
    rust_files(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").as_path(), &mut files);
    files
}

// ── AUDIT 1: builder-injected cfgs must gate something ──────────────────

#[test]
fn builder_injected_cfgs_have_gates() {
    let builder_src = include_str!("../src/bin/builder.rs");

    // Extract every `--cfg <name>` token pair (comments included on
    // purpose: a cfg mentioned in docs but never injected is harmless,
    // while every injected one is caught).
    let mut names: Vec<String> = Vec::new();
    let tokens: Vec<&str> = builder_src.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == "--cfg" {
            let name: String = pair[1]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    assert!(!names.is_empty(), "builder must inject at least one --cfg");

    let files = src_tree();
    for name in &names {
        // A cfg "has a gate" when it appears in any cfg/cfg_attr/cfg!
        // expression anywhere in src/ outside the builder itself.
        let needles = [
            format!("cfg({})", name),
            format!("cfg(not({}))", name),
            format!("cfg_attr(not({})", name),
            format!("cfg!({})", name),
            format!("cfg!(not({}))", name),
        ];
        let hits = files
            .iter()
            .filter(|f| !f.ends_with("src/bin/builder.rs"))
            .filter(|f| {
                let text = std::fs::read_to_string(f).expect("source file readable");
                needles.iter().any(|n| text.contains(n))
            })
            .count();
        assert!(
            hits > 0,
            "builder injects --cfg {} but nothing in src/ is gated on it - \
             decorative cfgs are not allowed",
            name
        );
    }
}

// ── AUDIT 2: every config leaf key has a consumer ───────────────────────

#[test]
fn config_leaf_keys_have_consumers() {
    // Build the leaf-key list from the rendered template: every `key = ...`
    // line under a [section] header is one leaf.
    let template = rcm::config::template_toml();
    let mut leaves: Vec<String> = Vec::new();
    let mut section = String::new();
    for line in template.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') && !line.starts_with("[[") {
            section = line.trim_matches(|c| c == '[' || c == ']').to_string();
            continue;
        }
        if line.is_empty() || line.starts_with('#') || section.is_empty() {
            continue;
        }
        if let Some((key, _)) = line.split_once('=') {
            let key = key.trim();
            assert!(
                !key.is_empty()
                    && key
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "template line has no parseable leaf key: {}",
                line
            );
            leaves.push(format!("{}.{}", section, key));
        }
    }
    assert!(leaves.len() > 50, "template must enumerate the full schema");

    // Consumer search: src/ minus src/config.rs (the definition site).
    // tests/ is excluded so a pinning test cannot satisfy the audit.
    let files = src_tree();
    let mut unconsumed: Vec<String> = Vec::new();
    for leaf in &leaves {
        let key_name = leaf.rsplit('.').next().unwrap();
        let consumed = files
            .iter()
            .filter(|f| !f.ends_with("src/config.rs"))
            .any(|f| {
                std::fs::read_to_string(f)
                    .expect("source file readable")
                    .contains(key_name)
            });
        if !consumed && !ALLOWED_DOC_ONLY.iter().any(|(k, _)| k == leaf) {
            unconsumed.push(leaf.clone());
        }
    }
    assert!(
        unconsumed.is_empty(),
        "config keys without any consumer outside src/config.rs: {:?} - \
         wire them or add a justified ALLOWED_DOC_ONLY entry",
        unconsumed
    );
}

// ── BEHAVIOR: screenshot extension default flows through the save path ──

#[test]
fn screenshot_ext_resolution_uses_configured_default() {
    // Known announced formats win verbatim.
    assert_eq!(rcm::server::session::resolve_screenshot_ext("png", "webp"), "png");
    assert_eq!(rcm::server::session::resolve_screenshot_ext("jpg", "webp"), "jpg");
    assert_eq!(rcm::server::session::resolve_screenshot_ext("bmp", "webp"), "bmp");
    // Unknown or absent kinds fall back to the configured default.
    assert_eq!(rcm::server::session::resolve_screenshot_ext("tiff", "webp"), "webp");
    assert_eq!(rcm::server::session::resolve_screenshot_ext("", "webp"), "webp");
}

#[test]
fn screenshot_save_path_applies_config_defaults() {
    // With the stock config the default ext is "png" and the fallback
    // toolspecific component is "shot" - the save path must produce
    // exactly those when the agent supplies nothing usable.
    let dir = tempfile::tempdir().expect("temp dir");
    let pm = rcm::rcm::PackageManager::create_or_open(dir.path(), "AUDIT-PC", "inst-audit")
        .expect("package");
    let meta = rcm::rcm::ScreenshotMeta {
        captured_at: chrono::DateTime::parse_from_rfc3339("2026-01-06T08:11:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc),
        toolspecific: "".to_string(), // empty -> config fallback
        ext: String::new(),              // absent
        originalsize: None,
        isfullscreen: None,
        isminimized: None,
        activewindow: None,
        pid: None,
        imagename: None,
        windowtitle: None,
        session: None,
        user: None,
        monitor: None,
    };
    let stored = pm.store_screenshot(b"\x89PNG", &meta).expect("store screenshot");
    assert!(
        stored.starts_with("output/screenshots/screenshot.20260106-081100.shot.")
            && stored.ends_with(".png"),
        "config defaults must flow through the save path, got: {}",
        stored
    );

    // The tool stamp default is unchanged ("rcm" config -> "rcm-server").
    assert_eq!(rcm::rcm::tool_stamp(), "rcm-server");
}

// ── AUDIT 3: the windows cross-compile gate exists and is wired up ──────
//
// Every windows FFI branch is cfg-gated, so only
// tools/check-windows-cross.sh compiles it on a Linux host. If the script
// disappears, loses its exec bit, or stops running the exact compile the
// Docker agents stage runs, windows breakage returns to being discovered
// by the image build. This is a presence/exec/wiring audit only - the
// heavy compile belongs in CI, not in a unit test.

#[test]
fn windows_cross_gate_is_present_executable_and_referenced() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let gate = root.join("tools/check-windows-cross.sh");
    if !gate.exists() {
        eprintln!("skipping: {} not present in this build context", gate.display());
        return;
    }
    let text = std::fs::read_to_string(&gate).expect(
        "tools/check-windows-cross.sh must exist: it is the only host-side
         compile of the windows-gated FFI (E0583/E0659 regressions)",
    );

    // It must run the exact compile the docker agents stage runs, plus the
    // stripped core profile.
    for needle in [
        "x86_64-pc-windows-gnu",
        "--lib",
        "--no-default-features --features core",
    ] {
        assert!(
            text.contains(needle),
            "tools/check-windows-cross.sh lost the `{}` part of the gated compile",
            needle
        );
    }

    // Executable bit: CI and operators run it directly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&gate).expect("gate metadata").permissions().mode();
        assert!(
            mode & 0o111 != 0,
            "tools/check-windows-cross.sh lost its executable bit (mode {:o})",
            mode
        );
    }

    // Wiring: the builder source and the operator docs must point at the
    // gate, or it rots unused.
    let builder = include_str!("../src/bin/builder.rs");
    assert!(
        builder.contains("tools/check-windows-cross.sh"),
        "src/bin/builder.rs must reference tools/check-windows-cross.sh          (point maintainers at the gate where the windows target is selected)"
    );
    // Trimmed docker build contexts (the unit-test image copies only src/,
    // tests/ and build files) ship no docs/ or root Dockerfile. Skip
    // those wiring assertions there; full-tree CI still guards them.
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for (rel, what) in [
        ("docs/testing.md", "docs/testing.md must document tools/check-windows-cross.sh"),
        ("Dockerfile", "Dockerfile must reference tools/check-windows-cross.sh"),
    ] {
        let path = manifest.join(rel);
        if !path.exists() {
            eprintln!("skipping: {} not present in this build context", path.display());
            continue;
        }
        let body = std::fs::read_to_string(&path).expect("wiring file readable");
        assert!(body.contains("tools/check-windows-cross.sh"), "{}: {}", rel, what);
    }
}
