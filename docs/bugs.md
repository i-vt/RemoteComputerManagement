# RCM framework bugs / issues / concerns

Review of the full framework (97,461 LOC Rust, `cape-exam-fixes` branch).
Two passes: field-confirmed during CAPE exam work + arsenal stress testing,
and by source inspection. Tags: **[field]** = confirmed hands-on,
**[inspection]** = from source review. No fixes applied as part of the
review itself (a few were fixed inline during the exam work and are noted).

Round 1: 2026-12-09 (frame/transport, auth surface, storage, panel).
Round 2: 2026-12-09 (handlers, deps, queued tasks, lifecycle, feature gaps).

---

## Critical

### C1. One oversized frame permanently kills a session - no resync
`src/traffic.rs:207,282` - `recv()` rejects frames over
`transfer.max_frame_bytes` (default 10 MB, `src/config.rs:163`) with a hard
error; the session's dedicated reader task breaks on any error
(`src/server/session.rs:1077-1084`) and the session dies. No length-sanity
+ drain recovery, no reconnect-with-backoff on codec error.

**[field]** Killed chained agents twice: the panel accepts a 50 MB request
body (`DefaultBodyLimit`), a single-shot 10 MB upload becomes ~14 MB after
wrapping on the relay path, crosses the cap, session dead. The API computes
an ack timeout scaled by chain depth (hosts.rs `upload_chunk`) but never
rejects oversize chunks pre-flight.

Any stream desync re-parses payload bytes as a u32 length - the code
comment at `session.rs:1080` documents this exact history (HVNC desync
incident).

### C2. Large job results wedge the entire session pipeline
`src/server/session.rs:2240-2300` - job stream/final output routes through
the same per-session response path as everything else.

**[field]** Results >~500 KB-1 MB (mem_exec 762 KB payload staging return,
1.4 MB seg_get) hung every subsequent API call for that session -
`/output/{rid}`, `/history`, commands - until server restart. Root cause
not isolated (no backpressure between the blocking job task and the session
channel). Mitigation in place: 128 KB chunk cap in `src/agent/jobs.rs:305`
with `[truncated]` marker. Underlying pipeline stall unaddressed.

### C3. Pivot relay: 8 KB raw reads, JSON-wrapped per chunk
`src/agent/pivot.rs:166-180` - each `read()` becomes a `PivotFrame` → JSON
→ upstream channel (64-slot). **[field]** Measured ~0.2-0.4 MB/s through
one pivot vs ~1 MB/s direct - ~40x framing overhead per byte. Multi-hop
large-file moves are impractical (4 MB store-and-pass took 55 s at 1 MB
segments, entirely latency-bound).

### C4. Synchronous command replies are unchunked - >10 MB stdout kills the session
`src/agent/handlers/execution.rs:31-39` - `handle_shell` returns captured
output as ONE `CommandResponse` frame; the same cap as C1 applies. `cat` /
`type` on a large file or verbose tool output >10 MB = session dead.
Only the job path got a chunk cap; the sync path (default for panel
terminal commands) is unprotected. Reachable by accident, not just uploads.

### C5. Plain `shell` commands have no timeout
`execution.rs:31-39` - `tokio::task::spawn_blocking` with no deadline. A
hung command (`nc -l`, blocking read, stuck mount) parks a blocking thread
permanently; enough of them stall the agent's whole blocking pool. The PTY
path has lifecycle management; the simple shell path has none.

---

## High

### H1. Builds with a NULL `challenge_key` skip registration authentication entirely
`src/server/http_listener.rs:692` - `if let Some(ref ck) = challenge_key`
… otherwise no HMAC check at all. A build row without a challenge key
(e.g. a failed/stale DB registration - almost created during the exam work
when the builder wrote to a stale DB copy) silently downgrades to
"knows the build_id = authenticated".

### H2. `c2_audit.db` is the crown jewel, unencrypted at rest
`build_keys` stores per-build **private keys and challenge keys as plaintext
BLOBs** (`src/database.rs:57-63`), alongside operator argon2 hashes and
`client_outputs` (captured creds/loot, retained up to a 150 MB rolling
window, `MAX_STORAGE_BYTES`). DB copy = total impersonation of every
deployed agent plus the loot archive. No envelope encryption, no DB key.

### H3. Python bridge stages extension code - with decoded secrets - as cleartext temp files
`src/agent/scripting/python.rs:91-95` - `write_temp_script` writes
`$TMPDIR/rcm_<uuid>.py` in cleartext, executes, deletes. Every ad_bridge
wrapper passing `pw:`/`rc4:` secrets decodes them into the script body on
disk. Deleted files are recoverable (raw disk / tmp watching). Largest
operational-secret leak in the framework; on by design of
`internal_python_in_venv`.

### H4. No authorization granularity below "operator"
Any operator can: push files to arbitrary paths on any agent, execute
Python in the venv (full RCE by design), deploy Rhai extensions, start
pivot listeners, kill agents. No per-session ACL, no two-operator control
for destructive actions, no command journal beyond history rows. Fine for
a solo C2; dangerous the moment the panel is shared.

### H5. Operator session keys never expire
`operator_sessions` (`src/database.rs:104-110`) has `created_at`, no TTL;
nothing reaps old sessions or enforces idle expiry. A stolen session key
(from browser profile, `api.sh`, logs) grants access until explicitly
deleted. Password rotation exists; key rotation is manual-only. Table also
grows unboundedly with logins (L7).

### H6. Named-pipe pivot DACL is `D:(A;;GA;;;AU)`
`src/agent/pivot.rs:344+` (`create_security_pipe`). Generic-all to any
authenticated user, deliberate for cross-user pivoting (SYSTEM ↔ user) -
but combined with unauthenticated pivot links (L1), **any local user on a
Windows pivot host can attach to the C2 pipe and inject frames or chain as
a rogue child**. Local-privilege escalation path into the C2 from any
compromised low-priv account on a pivot box.

---

## Medium

### M1. Audit redaction is narrow
`redact_command_for_history` (`src/database.rs:389-403`) covers only
`ext:load` and `module:`. The upload *route* logs path+chunk position only,
but commands queued as raw strings via other paths (module engine
`send_c2_command`) log full base64 payloads into `command_history` -
uploaded secrets persist base64 in the audit log.

### M2. Silent 3000-char truncation of all stored results
`save_client_output` caps at `MAX_CHAR_LIMIT = 3000`
(`src/database.rs:414-415`). Flags, hashes, multi-line tool output are
truncated in the only durable store; the full copy lives in the in-memory
results map for 1 hour (TTL). Evidence-loss-by-default.

### M3. Module-engine argument passing is space-unsafe
`src/api/routes/modules.rs:63-65` builds commands with raw space-joined
args. The packed-args fix (base64-JSON wire) was applied to
`deploy_extension` but **not** to the module engine path.

### M4. Pivot listener lifecycle leaks across server restarts
**[field]** After a panel restart, the agent-side listener disagrees with
server-side session state (stale "LINKS 1", refused connects) until
manually stopped/restarted. Nothing reconciles listener intents on
re-registration. (See F3.)

### M5. `memfd_exec` has no fallback path and a fixed hunt-visible name
`src/agent/memfd.rs` - `execveat(AT_EMPTY_PATH)` only; no
`/proc/self/fd/N` fallback if a seccomp/LSM policy blocks it. Every
mem-exec'd process shows `/memfd:syspulse (deleted)` in `/proc/*/exe` -
an easy defender tripwire once seen once; no per-run name override (M13).

### M6. Extension stdlib drift is only caught at runtime
**[field]** `mem_exec` failed twice on Rhai stdlib differences
(`find` vs `index_of`, `substring` arity). PUT validates parse only, not
stdlib compatibility - extensions save fine and fail only when invoked on
an agent. (See F9.)

### M7. Toolpack registry (new code, self-flagged)
`src/api/routes/toolpacks.rs` - `.staging` dirs orphaned on abandoned
uploads; no per-toolpack total size cap beyond the 50 MB per-request limit
(operator disk-fill); staging + index live in the served dir tree.

### M8. Stored-XSS surface in the panel
`addLog` correctly uses `escHtml`, but the sessions table interpolates
agent-controlled fields (`hostname`, `os`, tags) into `innerHTML`
(`panel/js/ui.js:122,219,243` - partially escaped). A rogue/malicious agent
registering with `<img onerror>` in its hostname gets JS execution in an
operator's browser → sessionStorage API key theft. Needs a systematic sink
audit.

### M9. `split_shell_args` handles only double quotes
`execution.rs:48-73` - single-quoted segments with spaces are shredded
(seen in phish_send arg handling). Operators naturally writing
`pw:'P@ss word'` get mangled args.

### M10. Pivot listener "success" can be a lie on shared-IP hosts
**[field]** `pivot:listener_tcp` binds 0.0.0.0 and reports success even
when a ghost socket shadows the IP (container-shared-netns case): "listener
started" while connects are refused. Bind/verify should confirm the
specific address answers.

---

## Low

- **L1.** Pivot links are unauthenticated - any holder of the pivot
  address can chain. Acceptable for the threat model; note for any
  multi-tenant use (compounds H6).
- **L2.** Secure erase is best-effort on journaled/SSD filesystems
  (acknowledged in code). Agents should default staging to tmpfs
  (`/dev/shm`); only memory-backed storage gives real guarantees.
- **L3.** Agent debug logs are plaintext operational logs on-host
  (defender-readable). Inherent to debug mode; operators should know.
- **L4.** 1,031 `unwrap`/`expect` across agent/server/api paths. Lock
  poisoning is mostly handled (`unwrap_or_else(into_inner)`), but any panic
  in the agent's main loop = silent agent death with no crash telemetry to
  the panel. **[field]** watched agents die during host fs failure without
  any diagnostic reaching the panel.
- **L5.** `internal_xor` coexists with AES-256-GCM - a weak-crypto footgun
  for extension authors.
- **L6.** Job-stream chunks carry request context on the wire pre-cap; the
  results map itself is well-bounded (TTL 1 h, 100/session).
- **L7.** `operator_sessions` grows unboundedly (see H5).
- **L8.** Builder falls back through donut lookup paths (`$DONUT_PATH`,
  PATH, `./donut`) - a malicious `donut` earlier in PATH executes on the
  build host during `--format donut` builds. Pin the donut path in config.

---

## Verified solid (for balance)

Dual-bucket login rate limiting (per user+IP and per-IP, success-reset,
real peer IP); argon2id with legacy-hash upgrade on login; CORS explicit
allowlist; script names charset-validated + path-canonicalized
(`resolve_script_path`); per-chunk SHA-256 on uploads; registration HMAC
length-prefixed (concatenation-collision aware) with timestamp freshness +
decoy pages; WebPki client-cert verifier when configured; results map
TTL/cap bounded; dep depot end-to-end sha256 + ed25519 signatures;
queued-task claiming is atomic `UPDATE…RETURNING` (dual-claim race
already fixed); custody package has manifest generations, write locks,
Section-13 seal logs, and a bounded metadata cache.

---

## Feature gaps / missed opportunities (exam-driven priority)

- **F1. No integrated crack pipeline.** Captured hashes sit in loot/alerts;
  nothing dispatches hashcat against a wordlist toolpack and writes results
  back to loot. Should be first-class: `crack:queue <hash> <mode>
  <wordlist>` with the 5-minute-rule timer built in. *(Was scripted
  externally during the exam; belongs in the panel.)*
- **F2. No resumable large-file transfer in core.** Uploads are
  all-or-nothing per batch; a pivot drop at 90% restarts from zero. The
  `seg_*` extension set proves the store-and-pass pattern (E2E ciphertext,
  token names, secure erase) - should be core transport with resume, not
  an extension.
- **F3. No server-side pivot-listener reconciliation.** (See M4.) The
  server should re-register listener intents on session connect and re-arm
  or report drift.
- **F4. No phish campaign management.** `phish_send` is one-shot: no
  per-recipient click correlation, no read beacon, no attachments, no
  campaign resend/expire.
- **F5. No host/port scanner primitive.** Recon is config-driven fixed
  commands; no `scan <cidr> <ports>` fan-out through a chain. Gap at
  first-foothold enumeration.
- **F6. No SOCKS5.** Per-agent proxy is CONNECT-forward only
  (`proxy:start` + token). Standard tooling expects SOCKS5; operators end
  running micro-proxies on agents that shouldn't need to exist.
- **F7. No credential correlation.** Loot, tickets vault, alerts, and
  cracked creds are separate silos. A hash → crack → ticket → session join
  would make the panel operational rather than archival.
- **F8. Alert rules are substring/regex only.** No chaining ("machine
  account captured → auto-kerberoast"), no throttle/dedup. With F1 this
  becomes a detection-to-action loop.
- **F9. No extension stdlib lint.** (See M6.) Lint against the pinned Rhai
  version at PUT time.
- **F10. memfd hardening.** (See M5.) Fallback exec path + per-run name
  randomization.

Priority for the exam specifically: **F1 + F2** (on the critical path of
every remaining objective), then **F3/F4**.

---

## Test-VM requirements (for framework verification)

Current fleet (3 Linux agents: VPS / jump / attack01) covers Linux-agent
behavior, multi-hop chains, store-and-pass, and toolpack deploys. The
review gap is entirely **Windows**:

- **W1** Windows 10/11, Defender + AMSI on - client agents, HVNC,
  DPAPI/cred natives, injection pack, evasion. 4 GB / 2 vCPU.
- **W2** Server 2019/2022 member - named-pipe/SMB pivots (incl. H6),
  cross-user pivoting, RBCD/delegation/shadow-creds target. 4 GB / 2 vCPU.
- **W3** Server 2019/2022 DC - native Kerberos client ground truth
  (roast/AS-REP/delegation/DACL writes against known answers). 2-4 GB.
- Optional: Alpine or CentOS 7 box (2 GB) for musl/glibc-2.17 agent-build
  edge cases.

Tier 2 (the actual goal) substitutes the CAPE lab itself for all of the
above in hardened form (WDAC on DC01, Defender everywhere, CLM).
