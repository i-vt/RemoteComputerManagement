#!/bin/sh
# tools/windows_smoke.sh - OPTIONAL Windows agent smoke test for CI.
#
# BLUF: copy a Windows agent binary to a throwaway Windows test box over
# SSH, launch it in the FOREGROUND of a HELD ssh session (see below),
# wait for its session on a TEST C2 server, run one benign command
# ("shell echo RCM-WINDOWS-SMOKE-OK"), verify the marker in the output,
# then kill the agent, drop the held ssh and delete the binary. Print
# PASS or FAIL.
#
# HELD SESSION (why not `cmd /c start /b`): on the target Windows Server
# 2022 box a DETACHED Session-0 launch never beacons. A CONSOLE-subsystem
# agent started in the foreground of a LIVE ssh connection DOES: the ssh
# staying connected holds the agent's session. This script therefore
# keeps a local background ssh (PID tracked, killed by the EXIT trap)
# that runs the agent exe in the foreground while the checks run.
#
# This script NEVER fails a build because the test environment is absent.
# Every missing precondition prints "WINDOWS SMOKE SKIPPED: <reason>" and
# exits 0. A failure AFTER deployment starts (no check-in, no marker in
# the output) exits 1, so a real regression on a working box is visible.
# The Jenkins stage wraps this script in catchError, so even a hard
# failure here cannot turn the overall build red by itself.
#
# SCOPE: benign only. The single command sent to the agent is an echo.
# No persistence, no privilege changes, no data collection.
#
# PRECONDITIONS (all soft; missing = SKIP):
#   1. WINDOWS_SMOKE_HOST is set (the Windows test box).
#   2. WINDOWS_SMOKE_USER and WINDOWS_SMOKE_PASSWORD are set. The
#      password is handed to ssh/scp through a temp SSH_ASKPASS helper
#      (mode 700, deleted on exit), so the secret never appears on a
#      command line.
#   3. ssh/scp work against the box (OpenSSH server, cmd default shell).
#   4. A Windows agent binary exists at dist/exe_windows_*.exe. If none
#      exists, the script tries one quick builder call:
#        cargo run --bin builder -- --host $TEST_C2_HOST \
#          --port $TEST_C2_PORT --platform windows --allow-vm --console
#      The held-session launch needs a CONSOLE-subsystem agent, so the
#      binary must come from a builder with --console support; if the
#      installed builder lacks the flag, the script builds without it and
#      patches the PE subsystem byte in place (python3; emergency
#      fallback). A reused dist/ artifact is patched the same way, on a
#      scratch copy - dist/ itself is never modified.
#   5. TEST_C2_API_KEY is set and the C2 API answers, so the script can
#      watch /api/hosts for the new session and read command output.
#      API base URL: TEST_C2_API_URL, default http://$TEST_C2_HOST:8080.
#
# Exit codes:
#   0  smoke passed, OR smoke was skipped (precondition missing)
#   1  the box was reachable and the flow ran, but a step failed
#
# POSIX sh; no bashisms.

set -u

MARKER="RCM-WINDOWS-SMOKE-OK"
# Time budget: the agent hold plus all checks stay <= 300s end to end
# (worst case POLL_TIMEOUT + OUT_TIMEOUT + one step each, ~188s of hold).
POLL_TIMEOUT=120        # seconds to wait for the new session
POLL_STEP=5             # seconds between session polls
OUT_TIMEOUT=60          # seconds to wait for command output
OUT_STEP=3
AGENT_IMAGE="rcm-smoke-agent.exe"

say()  { printf '%s\n' "$*"; }
skip() { say "WINDOWS SMOKE SKIPPED: $*"; exit 0; }
fail() { say "WINDOWS SMOKE FAIL: $*"; exit 1; }

# --- Precondition 1: target box coordinates ---------------------------

[ -n "${WINDOWS_SMOKE_HOST:-}" ]     || skip "WINDOWS_SMOKE_HOST is not set"
[ -n "${WINDOWS_SMOKE_USER:-}" ]     || skip "WINDOWS_SMOKE_USER is not set"
[ -n "${WINDOWS_SMOKE_PASSWORD:-}" ] || skip "WINDOWS_SMOKE_PASSWORD is not set"

command -v ssh  >/dev/null 2>&1 || skip "ssh client not installed"
command -v scp  >/dev/null 2>&1 || skip "scp client not installed"
command -v curl >/dev/null 2>&1 || skip "curl not installed"

# --- SSH_ASKPASS helper (password never on a command line) ------------

ASKPASS_FILE=$(mktemp /tmp/rcm-win-smoke-askpass.XXXXXX) || skip "mktemp failed"
chmod 700 "$ASKPASS_FILE"
# Single-quote the password so any value survives being embedded in the
# helper script.
ESCAPED_PW=$(printf '%s' "$WINDOWS_SMOKE_PASSWORD" | sed "s/'/'\\\\''/g")
{
    printf '#!/bin/sh\n'
    printf "printf '%%s\\n' '%s'\n" "$ESCAPED_PW"
} > "$ASKPASS_FILE"
chmod 700 "$ASKPASS_FILE"

export SSH_ASKPASS="$ASKPASS_FILE"
export SSH_ASKPASS_REQUIRE=force
# Some OpenSSH builds still insist on DISPLAY being set for askpass.
export DISPLAY="${DISPLAY:-:0}"

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no -o ConnectTimeout=10 -o LogLevel=ERROR"
SSH_TARGET="${WINDOWS_SMOKE_USER}@${WINDOWS_SMOKE_HOST}"

# run_ssh <remote command...> - execute on the Windows box.
# setsid detaches from any controlling tty so SSH_ASKPASS is consulted;
# </dev/null does the same job when setsid is absent.
run_ssh() {
    if command -v setsid >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        setsid ssh $SSH_OPTS "$SSH_TARGET" "$@" </dev/null 2>/dev/null
    else
        # shellcheck disable=SC2086
        ssh $SSH_OPTS "$SSH_TARGET" "$@" </dev/null 2>/dev/null
    fi
}

# run_scp <src> <dst> - copy to/from the Windows box.
run_scp() {
    if command -v setsid >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        setsid scp $SSH_OPTS "$@" </dev/null 2>/dev/null
    else
        # shellcheck disable=SC2086
        scp $SSH_OPTS "$@" </dev/null 2>/dev/null
    fi
}

# --- Cleanup: drop the held session, kill the agent, remove files -----

REMOTE_DIR=""      # set once the remote temp dir exists
HELD_SSH_PID=""    # local background ssh holding the agent's session
WORKDIR=""         # local scratch dir (agent copy + console log)

cleanup() {
    # Drop the held session FIRST so the remote cleanup below never races
    # a still-running foreground agent on the channel.
    if [ -n "$HELD_SSH_PID" ]; then
        kill "$HELD_SSH_PID" 2>/dev/null
        wait "$HELD_SSH_PID" 2>/dev/null
    fi
    # Remote cleanup next - it still needs the askpass helper. taskkill
    # covers the case where the agent outlives the dropped session.
    if [ -n "$REMOTE_DIR" ]; then
        run_ssh "taskkill /F /IM $AGENT_IMAGE >nul 2>&1" >/dev/null 2>&1
        run_ssh "rmdir /S /Q \"$REMOTE_DIR\" >nul 2>&1" >/dev/null 2>&1
    fi
    if [ -n "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
    rm -f "$ASKPASS_FILE"
}
trap cleanup EXIT

# --- Precondition 3: ssh reachability ---------------------------------

say "[win-smoke] checking ssh access to $SSH_TARGET"
if ! run_ssh "echo RCM_SSH_OK" | tr -d '\r' | grep -q "RCM_SSH_OK"; then
    skip "ssh to $SSH_TARGET failed (check WINDOWS_SMOKE_USER/WINDOWS_SMOKE_PASSWORD)"
fi

# --- Precondition 4: a CONSOLE-subsystem Windows agent binary ---------

cd "$(dirname "$0")/.." || skip "cannot cd to repo root"

# Scratch dir for the (possibly patched) agent copy; dist/ is never
# modified. Removed by the EXIT trap.
WORKDIR=$(mktemp -d /tmp/rcm-win-smoke.XXXXXX) || skip "mktemp -d failed"
AGENT_WORK="$WORKDIR/$AGENT_IMAGE"

AGENT_BIN=$(ls -t dist/exe_windows_*.exe 2>/dev/null | head -n 1)
if [ -z "$AGENT_BIN" ]; then
    { [ -n "${TEST_C2_HOST:-}" ] && [ -n "${TEST_C2_PORT:-}" ]; } \
        || skip "no dist/exe_windows_*.exe and TEST_C2_HOST/TEST_C2_PORT not set for a build"
    command -v cargo >/dev/null 2>&1 \
        || skip "no dist/exe_windows_*.exe and cargo not available to build one"
    # --console (builder feature console-subsystem) is the SUPPORTED way
    # to get a console agent; older builders lack it and need the PE
    # subsystem patch below instead.
    CONSOLE_FLAG=""
    if cargo run --bin builder -- --help 2>/dev/null | grep -q -- '--console'; then
        CONSOLE_FLAG="--console"
    else
        say "[win-smoke] installed builder has no --console; will patch the PE subsystem byte instead"
    fi
    say "[win-smoke] no windows agent in dist/ - building one (can take minutes)"
    # shellcheck disable=SC2086
    if ! cargo run --bin builder -- \
            --host "$TEST_C2_HOST" --port "$TEST_C2_PORT" \
            --platform windows --allow-vm $CONSOLE_FLAG; then
        skip "builder failed to produce a windows agent"
    fi
    AGENT_BIN=$(ls -t dist/exe_windows_*.exe 2>/dev/null | head -n 1)
    [ -n "$AGENT_BIN" ] || skip "builder run produced no dist/exe_windows_*.exe"
fi
say "[win-smoke] using agent binary: $AGENT_BIN"
cp "$AGENT_BIN" "$AGENT_WORK" || fail "could not copy $AGENT_BIN to scratch dir"

# pe_subsystem <file> - print the PE Subsystem WORD (2 = windows GUI,
# 3 = console CUI). e_lfanew at 0x3C; Subsystem at e_lfanew + 0x5C
# (PE header 0x18 + OptionalHeader offset 0x44).
pe_subsystem() {
    pe_off=$(od -An -tu4 -j 60 -N4 "$1" | tr -d ' ')
    od -An -tu2 -j $((pe_off + 92)) -N2 "$1" | tr -d ' '
}

if [ "$(pe_subsystem "$AGENT_WORK")" != "3" ]; then
    # EMERGENCY FALLBACK for builders without --console (or pre-existing
    # dist/ artifacts): flip the PE Subsystem field to
    # IMAGE_SUBSYSTEM_WINDOWS_CUI (3) in place. The supported path is the
    # builder --console flag; keep this only so older checkouts still run.
    command -v python3 >/dev/null 2>&1 \
        || skip "agent is not console-subsystem and python3 is absent (cannot patch the PE subsystem byte)"
    say "[win-smoke] patching PE subsystem byte to CONSOLE (emergency fallback; builder --console is the supported path)"
    python3 - "$AGENT_WORK" <<'PYEOF' || fail "PE subsystem patch failed"
import sys

# PE layout: e_lfanew (u32 LE) at 0x3C; Subsystem (u16 LE) at
# e_lfanew + 0x5C; 3 = IMAGE_SUBSYSTEM_WINDOWS_CUI.
path = sys.argv[1]
with open(path, "r+b") as fh:
    fh.seek(0x3C)
    pe = int.from_bytes(fh.read(4), "little")
    fh.seek(pe + 0x5C)
    fh.write((3).to_bytes(2, "little"))
PYEOF
    [ "$(pe_subsystem "$AGENT_WORK")" = "3" ] || fail "PE subsystem patch did not stick"
fi

# --- Precondition 5: C2 API access ------------------------------------

[ -n "${TEST_C2_API_KEY:-}" ] || skip "TEST_C2_API_KEY is not set (needed to watch the C2 API)"
TEST_C2_API_URL="${TEST_C2_API_URL:-}"
if [ -z "$TEST_C2_API_URL" ]; then
    [ -n "${TEST_C2_HOST:-}" ] || skip "TEST_C2_API_URL not set and TEST_C2_HOST unknown"
    TEST_C2_API_URL="http://${TEST_C2_HOST}:${TEST_C2_API_PORT:-8080}"
fi

api_get() {
    curl -sf -m 10 -H "X-API-KEY: $TEST_C2_API_KEY" "${TEST_C2_API_URL}$1"
}
api_post() {
    curl -sf -m 10 -X POST -H "X-API-KEY: $TEST_C2_API_KEY" \
        -H "Content-Type: application/json" -d "$2" "${TEST_C2_API_URL}$1"
}

# Extract top-level numeric "id" values from a JSON body (jq-free).
json_ids() {
    printf '%s' "$1" | grep -oE '"id": ?[0-9]+' | grep -oE '[0-9]+'
}

HOSTS0=$(api_get "/api/hosts") || skip "C2 API not reachable at $TEST_C2_API_URL"
BASE_IDS=$(json_ids "$HOSTS0")
say "[win-smoke] C2 API reachable at $TEST_C2_API_URL"

# --- Deploy: copy the agent to a temp dir on the box -------------------

# Resolve the remote temp dir. A literal %TEMP% in the answer means the
# ssh default shell is not cmd.exe, which this script does not support.
WIN_TEMP=$(run_ssh "echo %TEMP%" | tr -d '\r' | tail -n 1)
case "$WIN_TEMP" in
    ""|"%TEMP%")
        fail "could not resolve %TEMP% on the box (is the ssh default shell cmd.exe?)" ;;
esac

REMOTE_DIR="${WIN_TEMP}\\rcm-win-smoke-$$"
# scp (SFTP) wants forward slashes in remote paths.
REMOTE_DIR_FWD=$(printf '%s' "$REMOTE_DIR" | tr '\\' '/')

run_ssh "mkdir \"$REMOTE_DIR\"" \
    || fail "could not create remote temp dir $REMOTE_DIR"
run_scp "$AGENT_WORK" "${SSH_TARGET}:${REMOTE_DIR_FWD}/${AGENT_IMAGE}" \
    || fail "scp of $AGENT_WORK to the box failed"
say "[win-smoke] agent copied to $REMOTE_DIR"

# --- Run: hold the agent in a live ssh session -------------------------
#
# The agent runs in the FOREGROUND of this ssh; the connection staying
# up is what holds the agent's session (a detached `cmd /c start /b`
# Session-0 launch never beacons on this box). ServerAliveInterval=15
# keeps NAT/stateful firewalls from dropping the idle-looking channel.
# The console agent's stdout is captured for debugging; the local PID is
# reaped by the EXIT trap.
say "[win-smoke] launching agent in a held ssh session (foreground)"
if command -v setsid >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    setsid ssh $SSH_OPTS -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
        "$SSH_TARGET" "\"${REMOTE_DIR}\\${AGENT_IMAGE}\"" \
        </dev/null >"$WORKDIR/agent_console.log" 2>&1 &
else
    # shellcheck disable=SC2086
    ssh $SSH_OPTS -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
        "$SSH_TARGET" "\"${REMOTE_DIR}\\${AGENT_IMAGE}\"" \
        </dev/null >"$WORKDIR/agent_console.log" 2>&1 &
fi
HELD_SSH_PID=$!
say "[win-smoke] agent launched (held ssh pid $HELD_SSH_PID); waiting up to ${POLL_TIMEOUT}s for a new session"

# --- Verify 1: a new session appears on the C2 --------------------------

SESSION_ID=""
elapsed=0
while [ "$elapsed" -lt "$POLL_TIMEOUT" ]; do
    sleep "$POLL_STEP"
    elapsed=$((elapsed + POLL_STEP))
    HOSTS=$(api_get "/api/hosts") || continue
    for id in $(json_ids "$HOSTS"); do
        case " $BASE_IDS " in
            *" $id "*) : ;;               # known from the baseline
            *) SESSION_ID=$id; break ;;   # new session
        esac
    done
    [ -n "$SESSION_ID" ] && break
done
if [ -z "$SESSION_ID" ]; then
    say "[win-smoke] last agent console output (if any):"
    tail -n 20 "$WORKDIR/agent_console.log" 2>/dev/null
    fail "no new session checked in within ${POLL_TIMEOUT}s"
fi
say "[win-smoke] new session: $SESSION_ID"

# --- Verify 2: one benign echo command ----------------------------------

CMD_RESP=$(api_post "/api/hosts/${SESSION_ID}/command" \
    "{\"command\":\"shell echo $MARKER\"}") \
    || fail "command POST to session $SESSION_ID failed"
REQ_ID=$(printf '%s' "$CMD_RESP" \
    | grep -oE '"request_id": ?("[^"]+"|[0-9]+)' \
    | head -n 1 | sed 's/.*: *//; s/"//g')
[ -n "$REQ_ID" ] || fail "no request_id in command response: $CMD_RESP"

OUT=""
elapsed=0
while [ "$elapsed" -lt "$OUT_TIMEOUT" ]; do
    sleep "$OUT_STEP"
    elapsed=$((elapsed + OUT_STEP))
    RESP=$(api_get "/api/hosts/${SESSION_ID}/output/${REQ_ID}") || continue
    case "$RESP" in
        *"$MARKER"*) OUT=$RESP; break ;;
    esac
done
[ -n "$OUT" ] || fail "agent ran but output did not contain marker $MARKER"

say "[win-smoke] echo marker received from session $SESSION_ID; held ssh dropped, agent killed and binary removed"
say "WINDOWS SMOKE PASS"
exit 0
