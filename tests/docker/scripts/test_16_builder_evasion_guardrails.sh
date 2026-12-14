#!/usr/bin/env bash
# tests/docker/scripts/test_16_builder_evasion_guardrails.sh
#
# Integration tests for the evasion technique selection and execution
# guardrail builder fields:
#
#   Evasion:
#     sleep_mask        "none" | "ekko" | "spoofed-stack"
#     indirect_syscalls bool
#     stack_spoof       bool
#     patch_amsi_etw    bool
#     heap_encrypt      bool
#
#   Execution guardrails:
#     guard_domain      glob string
#     guard_hostname    glob string
#     guard_hour_start  0-23
#     guard_hour_end    0-23
#     guard_no_system   bool
#
# BLUF: exactly ONE build is compiled in this suite. Every other check is
# a synchronous request-validation assertion that never reaches the
# compiler. A full windows/linux client build takes tens of minutes on CI
# hardware and the builder serializes on one target-dir lock, so every
# extra accepted payload used to cost a full compile queue slot.
#
# Test design:
#
#   Phase 0  Pre-flight: wait until no builds are RUNNING (leftovers from
#            earlier suites would otherwise starve the awaited build).
#   Phase 1  Exactly ONE end-to-end build is awaited (full evasion +
#            guardrails superset). This is the only assertion that depends
#            on the compiler, and it runs before this script spawns any
#            other build, so its duration is deterministic.
#   Phase 2  Validation matrix. Two kinds, neither compiles:
#              a) Negative cases: invalid input is rejected synchronously
#                 by validate_request() with HTTP 400 before any job is
#                 spawned.
#              b) Positive cases: valid input is proven ACCEPTED without
#                 spawning a build via the proxy-credential sentinel (see
#                 assert_accepted_no_compile below).
#            Plus pure-API guardrail gates (platform mismatch, transport
#            gates, denylisted strings) - all HTTP 400, zero compiles.
#   Phase 3  Job list invariants.
#   Phase 4  Drain: confirm the queue is idle. This suite spawns no
#            background builds, so this is a leak detector (leftovers from
#            other suites or a sentinel regression that let a 202 through),
#            not a wait we expect to burn time in. A drain timeout is
#            reported as a skip, not a failure.
#
# Depends on: c2-server healthy, admin credentials in environment
# Uses: BUILD_TIMEOUT (default 300 s - budget for the single awaited build)
#       DRAIN_TIMEOUT (default 600 s - budget for phases 0 and 4)

set -uo pipefail
source "$(dirname "$0")/lib.sh"

BUILD_TIMEOUT="${BUILD_TIMEOUT:-300}"
DRAIN_TIMEOUT="${DRAIN_TIMEOUT:-600}"
POLL_INTERVAL=2

# ── Local helpers ───────────────────────────────────────────────────────

start_build() {
    local payload="$1"
    local resp
    resp=$(curl -s -w '\n%{http_code}' \
        -X POST "${C2_URL}/api/builder/build" \
        -H "X-API-KEY: ${ADMIN_KEY}" \
        -H "Content-Type: application/json" \
        -d "$payload" 2>/dev/null)
    local code
    code=$(echo "$resp" | tail -1)
    echo "$code" > /tmp/.last_http_code
    echo "$resp" | sed '$d'
}

# Decisive build waiter.
#
#   - ALWAYS returns 0, so `RESULT=$(wait_for_build ...)` can never trip
#     the `set -e` inherited from lib.sh and silently abort the suite.
#   - Echoes exactly one token on stdout: success | failed | timeout
#   - Matches the server's actual status vocabulary (BuildStatus enum:
#     running | success | failed). Accepting "completed"/"done" only
#     masked API drift; an unknown status now fails immediately with a
#     clear message instead of polling until timeout.
#   - 'failed' is terminal: fail fast and print the log tail instead of
#     burning the whole BUILD_TIMEOUT.
wait_for_build() {
    local job_id="$1"
    local deadline=$(( $(date +%s) + BUILD_TIMEOUT ))

    while [ "$(date +%s)" -lt "$deadline" ]; do
        local status_resp state
        status_resp=$(curl -sf \
            -H "X-API-KEY: ${ADMIN_KEY}" \
            "${C2_URL}/api/builder/jobs/${job_id}/status" 2>/dev/null || echo '{}')
        state=$(echo "$status_resp" | jq -r '.status // "unknown"' 2>/dev/null || echo "unknown")

        case "$state" in
            success)
                echo "success"; return 0 ;;
            running)
                ;; # expected while compiling - keep polling
            failed)
                echo "--- builder log for $job_id (last 40 lines) ---" >&2
                echo "$status_resp" | jq -r '.log[-40:][]? // empty' 2>/dev/null >&2
                echo "--- end builder log ---" >&2
                echo "failed"; return 0 ;;
            *)
                echo "job $job_id returned unexpected status '$state' — API contract drift" >&2
                echo "failed"; return 0 ;;
        esac
        sleep "$POLL_INTERVAL"
    done
    echo "timeout"; return 0
}

# Wait until no build job is in the running state.
# Echoes "idle" or "busy"; always returns 0.
wait_for_quiescence() {
    local timeout="$1"
    local deadline=$(( $(date +%s) + timeout ))

    while [ "$(date +%s)" -lt "$deadline" ]; do
        local running
        running=$(curl -sf \
            -H "X-API-KEY: ${ADMIN_KEY}" \
            "${C2_URL}/api/builder/jobs" 2>/dev/null \
            | jq '[.[] | select(.status == "running")] | length' 2>/dev/null || echo "0")
        if [ "${running:-0}" = "0" ]; then
            echo "idle"; return 0
        fi
        sleep "$POLL_INTERVAL"
    done
    echo "busy"; return 0
}

# Prove a payload passes ALL request validation WITHOUT spawning a build.
#
# validate_request() checks proxy credentials LAST: proxy_user without
# proxy_url is always rejected with "proxy_user/proxy_pass require
# proxy_url". Appending that sentinel to an otherwise-valid payload can
# therefore produce exactly one of three outcomes:
#
#   400 naming proxy_user -> every earlier check accepted the payload (PASS)
#   400 with other text   -> the field under test was rejected       (FAIL)
#   202                   -> validation drifted; a REAL build spawned(FAIL)
#
# This replaces the old "submit and expect 202" acceptance checks, each of
# which compiled a full agent we never downloaded. Coverage is identical:
# the same validate_request() code runs; only the compile is skipped. If
# the server ever adds a check AFTER the proxy-credential rule, the
# sentinel stops being last and this helper fails loudly (drift detection)
# instead of passing silently.
assert_accepted_no_compile() {
    local desc="$1" payload="$2"
    local resp code body
    resp=$(curl -s -w '\n%{http_code}' \
        -X POST "${C2_URL}/api/builder/build" \
        -H "X-API-KEY: ${ADMIN_KEY}" \
        -H "Content-Type: application/json" \
        -d "$(echo "$payload" | jq -c '. + {proxy_user:"validation-sentinel"}')" 2>/dev/null)
    code=$(echo "$resp" | tail -1)
    body=$(echo "$resp" | sed '$d')
    echo "$code" > /tmp/.last_http_code
    if [ "$code" = "400" ] && echo "$body" | grep -q "proxy_user"; then
        echo "  ✓ $desc (validation passed; no build spawned)"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "  ✗ $desc (expected sentinel 400 naming proxy_user, got HTTP $code: $(echo "$body" | head -2))"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
    return 0
}

# Minimal valid payload - base for validation probes that change one field.
BASE_JSON='{"host":"c2-server","port":"4443","platform":"linux","transport":"tls","sleep":5,"jitter_min":0,"jitter_max":0,"debug":true}'

# Full combined payload - the single end-to-end build that is awaited.
# Superset config: every evasion flag on plus every guardrail field set,
# so its acceptance covers the whole positive matrix in one compile.
FULL_JSON='{
    "host":"c2-server","port":"4443","platform":"linux","transport":"tls",
    "sleep":5,"jitter_min":0,"jitter_max":0,"debug":true,
    "sleep_mask":"spoofed-stack",
    "indirect_syscalls":true,
    "stack_spoof":true,
    "patch_amsi_etw":true,
    "heap_encrypt":true,
    "guard_domain":"CORP*",
    "guard_hostname":"DESKTOP-*",
    "guard_hour_start":8,
    "guard_hour_end":18,
    "guard_no_system":true
}'

# ══════════════════════════════════════════════════════════════════════
suite "Phase 0 — pre-flight: build queue is idle"
# ══════════════════════════════════════════════════════════════════════
# Earlier suites (e.g. test_10) fire builds without waiting for all of
# them. Awaiting our build while leftovers hold the cargo target-dir
# lock is what made this suite pass or fail depending on machine speed.

assert_eq "no leftover builds running" "idle" "$(wait_for_quiescence "$DRAIN_TIMEOUT")"

# ══════════════════════════════════════════════════════════════════════
suite "Phase 1 — end-to-end: full evasion + all guardrails"
# ══════════════════════════════════════════════════════════════════════
# The ONE compiled build of this suite. Runs before this script spawns
# any other build, while the queue is provably idle.

RESP=$(start_build "$FULL_JSON")
assert_http "full evasion+guardrails build accepted" "202"
JOB_FULL=$(echo "$RESP" | jq -r '.job_id // empty' 2>/dev/null || true)
assert_ne "job_id returned for full config" "" "$JOB_FULL"

if [ -n "$JOB_FULL" ]; then
    RESULT="$(wait_for_build "$JOB_FULL")"
    assert_eq "full-config build succeeds" "success" "$RESULT"
fi

# ── Completed build exposes a well-formed status record ───────────────
if [ -n "$JOB_FULL" ] && [ "${RESULT:-}" = "success" ]; then
    STATUS=$(curl -sf \
        -H "X-API-KEY: ${ADMIN_KEY}" \
        "${C2_URL}/api/builder/jobs/${JOB_FULL}/status" 2>/dev/null || echo '{}')
    assert_eq "status field is exactly 'success'" \
        "success" "$(echo "$STATUS" | jq -r '.status // empty' 2>/dev/null || true)"
    assert_ne "artifact_name is present" \
        "" "$(echo "$STATUS" | jq -r '.artifact_name // empty' 2>/dev/null || true)"
    assert_ne "started_at is present" \
        "" "$(echo "$STATUS" | jq -r '.started_at // empty' 2>/dev/null || true)"
    assert_ne "finished_at is present" \
        "" "$(echo "$STATUS" | jq -r '.finished_at // empty' 2>/dev/null || true)"

    # Artifact is downloadable
    curl -s -o /tmp/.dl_artifact -w '%{http_code}' \
        -H "X-API-KEY: ${ADMIN_KEY}" \
        "${C2_URL}/api/builder/jobs/${JOB_FULL}/download" > /tmp/.last_http_code 2>/dev/null
    assert_http "artifact downloads with 200" "200"
    if [ -s /tmp/.dl_artifact ]; then
        assert_eq "downloaded artifact is non-empty" "true" "true"
    else
        assert_eq "downloaded artifact is non-empty" "true" "false"
    fi
    rm -f /tmp/.dl_artifact
fi

# ══════════════════════════════════════════════════════════════════════
suite "Phase 2 — validation: invalid sleep_mask rejected"
# ══════════════════════════════════════════════════════════════════════
# From here on NOTHING compiles: validation happens synchronously in the
# API before any job is spawned, so these checks are instant.

start_build "$(echo "$BASE_JSON" | jq '. + {sleep_mask:"custom"}')" > /dev/null
assert_http "sleep_mask=custom returns 400" "400"

start_build "$(echo "$BASE_JSON" | jq '. + {sleep_mask:""}')" > /dev/null
assert_http "sleep_mask empty string returns 400" "400"

start_build "$(echo "$BASE_JSON" | jq '. + {sleep_mask:"EKKO"}')" > /dev/null
assert_http "sleep_mask wrong case returns 400" "400"

start_build "$(echo "$BASE_JSON" | jq '. + {sleep_mask:"foliage"}')" > /dev/null
assert_http "sleep_mask foliage removed returns 400" "400"

# ══════════════════════════════════════════════════════════════════════
suite "Phase 2 — validation: sleep mask variants accepted"
# ══════════════════════════════════════════════════════════════════════
# Acceptance is proven via the proxy-credential sentinel: 400 naming
# proxy_user means the payload passed every earlier validation rule,
# including the sleep_mask enum. No build is spawned per mask value.

for MASK in ekko spoofed-stack none; do
    assert_accepted_no_compile "sleep_mask=$MASK accepted" \
        "$(echo "$BASE_JSON" | jq --arg m "$MASK" '. + {sleep_mask:$m}')"
done

# ══════════════════════════════════════════════════════════════════════
suite "Phase 2 — validation: evasion flag combinations accepted"
# ══════════════════════════════════════════════════════════════════════

assert_accepted_no_compile "all-evasion build accepted" '{
    "host":"c2-server","port":"4443","platform":"linux","transport":"tls",
    "sleep":5,"jitter_min":0,"jitter_max":0,"debug":true,
    "sleep_mask":"ekko",
    "indirect_syscalls":true,
    "stack_spoof":true,
    "patch_amsi_etw":true,
    "heap_encrypt":true
}'

assert_accepted_no_compile "no-evasion build accepted" '{
    "host":"c2-server","port":"4443","platform":"linux","transport":"tls",
    "sleep":5,"jitter_min":0,"jitter_max":0,"debug":true,
    "sleep_mask":"none",
    "indirect_syscalls":false,
    "stack_spoof":false,
    "patch_amsi_etw":false,
    "heap_encrypt":false
}'

# ══════════════════════════════════════════════════════════════════════
suite "Phase 2 — validation: legacy payload without new fields"
# ══════════════════════════════════════════════════════════════════════
# Omitting the new fields must not break existing callers.

assert_accepted_no_compile "payload without evasion fields accepted" "$BASE_JSON"

# ══════════════════════════════════════════════════════════════════════
suite "Phase 2 — validation: guardrail fields accepted"
# ══════════════════════════════════════════════════════════════════════

assert_accepted_no_compile "domain+hostname guardrail build accepted" '{
    "host":"c2-server","port":"4443","platform":"linux","transport":"tls",
    "sleep":5,"jitter_min":0,"jitter_max":0,"debug":true,
    "guard_domain":"CORP*",
    "guard_hostname":"DESKTOP-*"
}'

assert_accepted_no_compile "guard_hours 8-18 accepted" \
    "$(echo "$BASE_JSON" | jq '. + {guard_hour_start:8,guard_hour_end:18}')"

# Only start set - end defaults to 0
assert_accepted_no_compile "guard_hour_start only accepted" \
    "$(echo "$BASE_JSON" | jq '. + {guard_hour_start:9}')"

# Only end set - start defaults to 0
assert_accepted_no_compile "guard_hour_end only accepted" \
    "$(echo "$BASE_JSON" | jq '. + {guard_hour_end:17}')"

# Both zero - treated as all-day (no restriction), should accept
assert_accepted_no_compile "guard_hours 0-0 (all-day) accepted" \
    "$(echo "$BASE_JSON" | jq '. + {guard_hour_start:0,guard_hour_end:0}')"

assert_accepted_no_compile "guard_no_system=true accepted" \
    "$(echo "$BASE_JSON" | jq '. + {guard_no_system:true}')"

assert_accepted_no_compile "guard_no_system=false accepted" \
    "$(echo "$BASE_JSON" | jq '. + {guard_no_system:false}')"

# ══════════════════════════════════════════════════════════════════════
suite "Phase 2 — validation: hour bounds"
# ══════════════════════════════════════════════════════════════════════

start_build "$(echo "$BASE_JSON" | jq '. + {guard_hour_start:24}')" > /dev/null
assert_http "guard_hour_start=24 returns 400" "400"

start_build "$(echo "$BASE_JSON" | jq '. + {guard_hour_end:24}')" > /dev/null
assert_http "guard_hour_end=24 returns 400" "400"

start_build "$(echo "$BASE_JSON" | jq '. + {guard_hour_start:255}')" > /dev/null
assert_http "guard_hour_start=255 returns 400" "400"

# Boundary values must pass - sentinel proof, no compile
assert_accepted_no_compile "guard_hours at boundary 23-23 accepted" \
    "$(echo "$BASE_JSON" | jq '. + {guard_hour_start:23,guard_hour_end:23}')"

assert_accepted_no_compile "guard_hours full-day range 0-23 accepted" \
    "$(echo "$BASE_JSON" | jq '. + {guard_hour_start:0,guard_hour_end:23}')"

# ══════════════════════════════════════════════════════════════════════
suite "Phase 2 — validation: pure-API guardrail gates"
# ══════════════════════════════════════════════════════════════════════
# Invalid args, denylisted strings, transport gates and platform mismatch:
# every one of these is rejected by validate_request() with HTTP 400
# before a job exists, so they cost nothing. They pin the shared CLI/API
# validation contract (src/build_validate.rs) from the evasion suite side.

start_build "$(echo "$BASE_JSON" | jq '. + {platform:"windows98"}')" > /dev/null
assert_http "invalid platform returns 400" "400"

start_build "$(echo "$BASE_JSON" | jq '. + {transport:"smoke-signals"}')" > /dev/null
assert_http "invalid transport returns 400" "400"

# Platform mismatch: dll/service have no ELF equivalent (Windows-only).
start_build "$(echo "$BASE_JSON" | jq '. + {format:"dll"}')" > /dev/null
assert_http "format=dll on platform=linux returns 400" "400"

# Transport gate: the stager speaks HTTPS to /stage/<build_id> only.
start_build "$(echo "$BASE_JSON" | jq '. + {format:"stager",transport:"tls"}')" > /dev/null
assert_http "format=stager with transport=tls returns 400" "400"

# Transport gate: hibernation drives connect() per cycle, which the
# polling HTTP(S) transport does not support.
start_build "$(echo "$BASE_JSON" | jq '. + {hibernation_mode:true,transport:"http"}')" > /dev/null
assert_http "hibernation over http transport returns 400" "400"

# Denylisted strings: valid_parents takes bare exe basenames only -
# path-shaped entries are rejected.
start_build "$(echo "$BASE_JSON" | jq '. + {valid_parents:"dir/evil.exe"}')" > /dev/null
assert_http "valid_parents path entry returns 400" "400"

# ══════════════════════════════════════════════════════════════════════
suite "Phase 2 — validation: unknown job returns 404"
# ══════════════════════════════════════════════════════════════════════

curl -s -w '\n%{http_code}' \
    -H "X-API-KEY: ${ADMIN_KEY}" \
    "${C2_URL}/api/builder/jobs/00000000-0000-0000-0000-000000000000/status" \
    > /tmp/.last_resp 2>/dev/null
code=$(tail -1 /tmp/.last_resp)
echo "$code" > /tmp/.last_http_code
assert_http "unknown job_id returns 404" "404"

# ══════════════════════════════════════════════════════════════════════
suite "Phase 3 — job list invariants"
# ══════════════════════════════════════════════════════════════════════

JOBS=$(api_get "/api/builder/jobs")
assert_http "jobs list returns 200" "200"
COUNT=$(echo "$JOBS" | jq 'length // 0' 2>/dev/null || echo "0")
if [ "${COUNT:-0}" -gt 0 ]; then
    assert_eq "job list is non-empty" "true" "true"
else
    assert_eq "job list is non-empty" "true" "false"
fi

# Every entry must have the mandatory fields
MISSING=$(echo "$JOBS" | jq '[.[] | select(.job_id == null or .status == null or .started_at == null)] | length' 2>/dev/null || echo "1")
assert_eq "all job entries have required fields" "0" "$MISSING"

# ══════════════════════════════════════════════════════════════════════
suite "Phase 4 — drain: build queue returns to idle"
# ══════════════════════════════════════════════════════════════════════
# This suite spawns exactly one build (Phase 1, already awaited), so the
# queue should already be idle. This phase is a leak detector: it catches
# background builds left by earlier suites or a sentinel regression that
# let a 202 through. A drain timeout is environmental, not a contract
# violation - report it as a skip.

if [ "$(wait_for_quiescence "$DRAIN_TIMEOUT")" = "idle" ]; then
    assert_eq "background builds drained" "true" "true"
else
    skip "background builds still running after ${DRAIN_TIMEOUT}s (environmental)"
fi

print_summary

# ── Why this suite compiles exactly once ──────────────────────────────
#
# 1. One awaited build. The serial cargo queue is the bottleneck: each
#    full client build takes tens of minutes on CI hardware and all
#    builds share one target-dir lock. The old script fired fifteen
#    fire-and-forget 202 builds (mask variants, flag combos, guardrail
#    acceptance, hour boundaries) on top of the awaited one - sixteen
#    compiles whose outcomes nobody asserted. Now the superset config
#    (every evasion flag on, every guardrail field set) is compiled once
#    and its acceptance stands in for the whole positive matrix.
#
# 2. Positive acceptance without compiling. validate_request() is
#    synchronous and ordered; the proxy-credential check is last. A
#    payload that passes the field under test but carries proxy_user
#    without proxy_url is rejected with a 400 naming proxy_user - proof
#    of acceptance that spawns nothing. The assertion text is unchanged,
#    so the runner's Results-line contract is preserved.
#
# 3. Negative cases never compile by design: validation rejects them
#    before a job is spawned, so they stay plain request-time 400
#    assertions.
#
# 4. `RESULT=$(wait_for_build ...)` cannot trip the `set -e` inherited
#    from lib.sh: wait_for_build always returns 0 and communicates via
#    its stdout token (success | failed | timeout), matching the
#    server's exact BuildStatus vocabulary. Anything else fails fast as
#    API drift instead of burning the whole BUILD_TIMEOUT.
