#!/bin/sh
# tools/check-windows-cross.sh - CI gate: the library must type-check for
# x86_64-pc-windows-gnu before it reaches the Docker `agents` stage.
#
# WHY: the agent ships Windows-only FFI behind #[cfg(target_os = "windows")]
# (scripting/win_ffi.rs, hvnc/imp.rs, syscalls, persistence). On a Linux host
# those branches are cfg'd OUT, so plain `cargo check`/`cargo test` never
# resolves them and breakage (unresolved modules, ambiguous glob imports,
# drifted signatures) only surfaces when the Docker image cross-builds
# agents - the most expensive place to discover a typo. This script runs the
# exact compile that stage performs:
#
#   1. cargo check --target x86_64-pc-windows-gnu --lib
#   2. cargo check --target x86_64-pc-windows-gnu --lib \
#          --no-default-features --features core
#
# Both variants are checked: `core` strips the high-risk native modules, so a
# cfg/feature mismatch that only shows in the stripped build is caught too.
#
# REQUIREMENTS (clear errors are printed if missing):
#   - rustup target x86_64-pc-windows-gnu for the active toolchain
#   - x86_64-w64-mingw32-gcc (libsqlite3-sys bundles and compiles SQLite C
#     sources via a build script even for `cargo check`)
#       Debian/Ubuntu: apt-get install -y gcc-mingw-w64-x86-64
#
# Usage:
#   tools/check-windows-cross.sh
#
# Exit codes:
#   0  both windows check variants passed
#   1  cargo check failed
#   2  missing toolchain prerequisite
#
# POSIX sh; no bashisms.

set -eu

usage() {
    cat >&2 <<'EOF'
Usage:
  tools/check-windows-cross.sh    check the lib for x86_64-pc-windows-gnu
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    usage
    exit 0
fi

cd "$(dirname "$0")/.."

if ! command -v cargo >/dev/null 2>&1; then
    echo "error: cargo not found in PATH - install rustup first" >&2
    exit 2
fi

if ! command -v rustup >/dev/null 2>&1; then
    echo "error: rustup not found in PATH - needed to manage the windows target" >&2
    exit 2
fi

TARGET=x86_64-pc-windows-gnu

if ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "error: rust target '$TARGET' is not installed." >&2
    echo "fix:   rustup target add $TARGET" >&2
    exit 2
fi

if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    echo "error: x86_64-w64-mingw32-gcc not found - libsqlite3-sys compiles" >&2
    echo "       bundled SQLite C sources even for 'cargo check'." >&2
    echo "fix:   apt-get install -y gcc-mingw-w64-x86-64" >&2
    exit 2
fi

echo "[check-windows-cross] variant 1/2: --lib (default features)"
cargo check --target "$TARGET" --lib

echo "[check-windows-cross] variant 2/2: --lib --no-default-features --features core"
cargo check --target "$TARGET" --lib --no-default-features --features core

echo "[check-windows-cross] OK: library type-checks for $TARGET"
