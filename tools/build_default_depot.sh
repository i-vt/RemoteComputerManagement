#!/usr/bin/env bash
# tools/build_default_depot.sh
#
# Build the default dependency depot: package the high-risk extension
# groups (psrunner, credpack, injectionpack, mediapack, persistpack) from
# extensions/ into F1-packager layout (tools/package_dep.sh):
#
#   <depot>/<id>-1.0.0.dep              AEAD ciphertext blob
#   <depot>/<id>-1.0.0.manifest.json    signed manifest sidecar
#   <depot>/index.json                  depot index (regenerated each run)
#
# The rhai sources stay in extensions/ (the depot source of truth); this
# script is idempotent - a rebuild overwrites the same id@version.
#
# Usage:
#   tools/build_default_depot.sh [depot_dir] [extensions_dir]
#     depot_dir      default: $RCM_DEPOT_DIR or /opt/rcm/depot
#     extensions_dir default: $RCM_DEPOT_SRC or <repo>/extensions
#
# Keys:
#   RCM_DEP_MASTER_KEY   64-hex master key (blob encryption). Default: the
#                        raw 32-byte key in $RCM_DATA_DIR/dep_master.key
#                        (default ./data/dep_master.key), matching the
#                        running server.
#   RCM_SIGNING_KEY_PATH PEM/DER key file or 64-hex ed25519 seed for
#                        manifest signing. Default: the depot identity
#                        HKDF(master, "rcm-dep-sign") - the ONLY signature
#                        the server depot trusts at open time. With neither
#                        a master key nor RCM_SIGNING_KEY_PATH, packages
#                        are signed with an EPHEMERAL throwaway key and a
#                        warning is printed (inspection only - a running
#                        server will drop them at depot open).
#   RCM_DEP_CIPHER       aes256gcm (default) | xchacha20poly1305
#
# Requires: python3 with the 'cryptography' package (same as
# tools/package_dep.sh), tar.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
DEPOT="${1:-${RCM_DEPOT_DIR:-/opt/rcm/depot}}"
SRC="${2:-${RCM_DEPOT_SRC:-$REPO_ROOT/extensions}}"
CIPHER="${RCM_DEP_CIPHER:-aes256gcm}"
DATA_DIR="${RCM_DATA_DIR:-./data}"

die() { echo "build_default_depot: $*" >&2; exit 1; }

[ -d "$SRC" ] || die "extensions dir not found: $SRC"
command -v python3 >/dev/null || die "python3 not found"

# ── Pack table (mirrors src/server/depot_build.rs::default_specs) ───────
# Format: id|platforms|capabilities|aggregate(0/1)|file,file,...
PACKS=(
  "psrunner|windows|powershell|0|psrunner.rhai"
  "credpack|windows,linux,macos|creds|1|cred_chrome.rhai,cred_firefox.rhai,cred_discord.rhai,cred_telegram.rhai,cred_steam.rhai,cred_aitools.rhai,cred_cloudtokens.rhai,cred_wallets.rhai,cred_browsers_extra.rhai,cred_sweep.rhai"
  "injectionpack|windows|injection|1|inject_auto_stomp.rhai,inject_classic.rhai,inject_earlybird.rhai,inject_hunter.rhai,inject_module_stomping.rhai,inject_remote_apc.rhai,inject_remote_thread_hijack.rhai,inject_self.rhai,inject_spawn_advanced.rhai,inject_spawn_early_bird.rhai"
  "mediapack|windows,linux,macos|media,screenshot,clipboard|1|screenshot.rhai,clipboard_thief.rhai,clipboard_poison.rhai,clipper.rhai"
  "persistpack|windows,linux,macos|persistence|1|persistence_linux.rhai,persistence_shadowscheduler.rhai,persistence_windows.rhai,persistence_windows_evasive.rhai,persistence_windows_watchdog.rhai,auto_persist.rhai"
)

# ── Key resolution ──────────────────────────────────────────────────────
MASTER_KEY_HEX="${RCM_DEP_MASTER_KEY:-}"
if [ -z "$MASTER_KEY_HEX" ] && [ -f "$DATA_DIR/dep_master.key" ]; then
    MASTER_KEY_HEX="$(python3 -c "import sys; print(open('$DATA_DIR/dep_master.key','rb').read().hex())")"
fi

SIGN_KEY="${RCM_SIGNING_KEY_PATH:-}"
if [ -z "$SIGN_KEY" ]; then
    if [ -n "$MASTER_KEY_HEX" ]; then
        # Depot at-rest signing identity: HKDF-SHA256(master, salt=32 zero
        # bytes, info="rcm-dep-sign") - canonical: src/server/deps.rs.
        SIGN_KEY="$(MASTER_KEY_HEX="$MASTER_KEY_HEX" python3 - <<'PYEOF'
import hashlib, hmac, os
master = bytes.fromhex(os.environ["MASTER_KEY_HEX"])
prk = hmac.new(b"\x00" * 32, master, hashlib.sha256).digest()
print(hmac.new(prk, b"rcm-dep-sign" + b"\x01", hashlib.sha256).hexdigest())
PYEOF
)"
    else
        SIGN_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"
        echo "[!] WARNING: no RCM_DEP_MASTER_KEY and no $DATA_DIR/dep_master.key;" >&2
        echo "    packages will be signed with an EPHEMERAL key - a running" >&2
        echo "    server will DROP them at depot open (inspection only)." >&2
    fi
fi

[ -n "$MASTER_KEY_HEX" ] || MASTER_KEY_HEX="$(python3 -c 'import os; print(os.urandom(32).hex())')"

mkdir -p "$DEPOT" || die "cannot create depot dir: $DEPOT"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

# ── Aggregate dispatcher generator (mirrors render_aggregate_dispatcher
#    in src/server/depot_build.rs - keep in sync) ────────────────────────
gen_dispatcher() { # <id> <version> <outfile> <name=srcfile>...
    python3 - "$@" <<'PYEOF'
import base64, sys

dep_id, version, outfile = sys.argv[1], sys.argv[2], sys.argv[3]
pairs = sys.argv[4:]
modules = [(p.split("=", 1)[0], open(p.split("=", 1)[1], "rb").read()) for p in pairs]
entries = ", ".join('"%s": "%s"' % (n, base64.b64encode(s).decode()) for n, s in modules)
listing = ", ".join(n for n, _ in modules)
names_arr = ", ".join('"%s"' % n for n, _ in modules)
template = r'''// dep:__ID__ __VERSION__ - aggregate pack dispatcher (generated).
// Sources of truth: extensions/*.rhai. Do not edit the packaged copy.
// Usage from scripts: dep___ID___run("[\"<module>\", ...args]") - args[0]
// selects the module ("list" shows them, "all" runs every module), the
// rest is forwarded as the module's own `args` array.
// Modules: __LISTING__
fn __pack_js(s) {
    s.replace("\\", "\\\\");
    s.replace("\"", "\\\"");
    s.replace("\n", "\\n");
    return "\"" + s + "\"";
}
fn __pack_ja(a) {
    let out = "[";
    let first = true;
    for x in a {
        if !first { out += ","; }
        out += __pack_js(x);
        first = false;
    }
    return out + "]";
}
let __mods = #{ __ENTRIES__ };
let __names = [ __NAMES__ ];
fn __pack_csv(a) {
    let out = "";
    let first = true;
    for x in a {
        if !first { out += ", "; }
        out += x;
        first = false;
    }
    return out;
}
if args.len() == 0 || args[0] == "list" {
    return "dep:__ID__ modules (" + __names.len().to_string() + "): " + __pack_csv(__names);
}
let __sub = args[0];
let __rest = [];
for i in 1..args.len() { __rest.push(args[i]); }
if __sub == "all" {
    let out = "";
    for n in __names {
        let src = internal_base64_decode(__mods[n]);
        out += "== " + n + " ==\n";
        out += internal_exec_script("let args = " + __pack_ja(__rest) + ";\n" + src);
        out += "\n";
    }
    return out;
}
if __sub in __mods {
    let src = internal_base64_decode(__mods[__sub]);
    return internal_exec_script("let args = " + __pack_ja(__rest) + ";\n" + src);
}
return "Error: dep:__ID__ has no module '" + __sub + "' (have: " + __pack_csv(__names) + ")";
'''
out = (template.replace("__ID__", dep_id)
               .replace("__VERSION__", version)
               .replace("__LISTING__", listing)
               .replace("__ENTRIES__", entries)
               .replace("__NAMES__", names_arr))
open(outfile, "w").write(out)
PYEOF
}

# ── Package every pack ──────────────────────────────────────────────────
for entry in "${PACKS[@]}"; do
    IFS='|' read -r ID PLATFORMS CAPS AGGREGATE FILES <<< "$entry"
    if [ "$AGGREGATE" = "1" ]; then
        PAIRS=()
        MISSING=()
        IFS=',' read -ra FL <<< "$FILES"
        for f in "${FL[@]}"; do
            if [ -f "$SRC/$f" ]; then
                PAIRS+=("${f%.rhai}=$SRC/$f")
            else
                MISSING+=("$f")
            fi
        done
        if [ ${#PAIRS[@]} -eq 0 ]; then
            echo "[*] $ID: no sources present in $SRC - skipped"
            continue
        fi
        [ ${#MISSING[@]} -eq 0 ] || die "$ID: missing sources: ${MISSING[*]}"
        gen_dispatcher "$ID" "1.0.0" "$STAGE/$ID.rhai" "${PAIRS[@]}"
        PAYLOAD="$STAGE/$ID.rhai"
    else
        [ -f "$SRC/$FILES" ] || { echo "[*] $ID: no sources present in $SRC - skipped"; continue; }
        PAYLOAD="$SRC/$FILES"
    fi
    "$HERE/package_dep.sh" \
        --id "$ID" --version 1.0.0 --kind rhai \
        --platforms "$PLATFORMS" --capabilities "$CAPS" \
        --master-key-hex "$MASTER_KEY_HEX" --sign-key "$SIGN_KEY" \
        --in "$PAYLOAD" --out "$DEPOT" --cipher "$CIPHER"
done

# ── Regenerate index.json (depot index contract: src/server/deps.rs) ────
DEPOT="$DEPOT" CIPHER="$CIPHER" python3 - <<'PYEOF'
import glob, json, os
from datetime import datetime, timezone

depot = os.environ["DEPOT"]
deps = []
for path in sorted(glob.glob(os.path.join(depot, "*.manifest.json"))):
    manifest = json.load(open(path))
    blob = os.path.join(depot, "%s-%s.dep" % (manifest["id"], manifest["version"]))
    if not os.path.isfile(blob):
        continue  # index only entries whose blob exists (Depot::open drops others)
    deps.append({
        "manifest": manifest,
        "deprecated": False,
        "added_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "added_by": "build_default_depot.sh",
        "cipher": os.environ["CIPHER"],
    })
index = {"version": 1, "deps": deps}
tmp = os.path.join(depot, "index.json.tmp")
with open(tmp, "w") as f:
    json.dump(index, f, indent=2)
    f.write("\n")
os.replace(tmp, os.path.join(depot, "index.json"))
print("[+] index:  %s (%d deps)" % (os.path.join(depot, "index.json"), len(deps)))
PYEOF

echo "[+] default depot built in $DEPOT"
