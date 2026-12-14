# KNOWLEDGE-TRANSFER - Dependency System (Agent Side)

Lessons learned and design facts for the modular dependency system
(dep ABI 1.0.0). Read src/agent/deps.rs header first; it is the wire
protocol reference.

## Wire protocol facts

- All inbound dep control messages are signed SecuredCommand strings:
  dep_session_key|, dep_key|, dep_manifest|, dep_chunk|, dep_purge,
  dep_list, dep_fetch. The existing ed25519 command signature covers
  them; no new trust path was added.
- Blobs ride the tasking channel as dep_chunk commands with the same
  discipline as file:write_chunk (per-chunk sha256 verified before
  buffering, whole-blob sha256 + size checked against the verified
  manifest). Deliberately NOT file:write_chunk itself: memory-only mode
  must not stage ciphertext to disk, and one code path serves both
  storage backends.
- Outbound ledger events are DepEvent JSON objects
  ({"type":"dep_event",...}) on the existing outbound channel. In HTTP
  mode they are classified in http_transport::classify_outbound AFTER
  PivotFrame and CommandResponse (both positional seqs; a named object
  can never parse as either) and POSTed through the result URI. The
  server result endpoint must accept that object shape (F2).
- ClientHello gained one TRAILING positional element
  (dep_report: Option<DepReport>, named JSON inside). Old agents parse
  on the new server (missing tail -> None); new agents against an old
  server do NOT parse (trailing element). Bump both sides together.

## Crypto facts

- HKDF-SHA256 with empty salt = 32 zero bytes (RFC 5869 2.2); info is
  exactly b"rcm-dep" || id || "@" || version. tools/package_dep.sh
  reproduces this byte-for-byte in Python; the known-answer vector in
  deps.rs tests pins it.
- Manifest signature: ed25519 over json.dumps(fields, sort_keys=True,
  separators=(",",":")) excluding "signature". The Rust side relies on
  serde_json WITHOUT the preserve_order feature (BTreeMap-backed Map =>
  sorted keys). If anyone enables preserve_order in Cargo.toml, manifest
  verification breaks - do not.
- Verify key is the embedded per-build framework key
  (config.server_public_key), same one that verifies commands. Dep
  master keys are wrapped per session with a random AES-256-GCM session
  wrap key delivered inside TLS tasking; both are memory-only and the
  wrapped keys are dropped when a new session is wired.

## Rhai engine facts

- Rhai identifiers cannot contain ':'. The contract registry prefix
  "dep:<id>_" therefore maps to script-callable "dep_<id>_" (id
  sanitized to [a-z0-9_]). The registry key form stays the contract one.
- Dep stubs resolve at CALL time through the dep manager, so a purged
  dep re-fetches (auto-fetch) instead of erroring with "function not
  found". rhai::Engine has no unregister - never register a stub that
  bakes in a fixed result.
- rhai dep dispatch uses a FRESH ExtensionManager per call. Reusing the
  shared engine deadlocks: scripts hold the engine mutex during eval,
  and internal_dep_call can run inside such an eval (auto-fetch path).
- Auto-fetch blocking wait lives on a Condvar per dep id; the script
  thread is already a spawn_blocking worker, so blocking it is safe.
  Budget: RCM_DEP_FETCH_TIMEOUT_SECS split over 3 jittered attempts.

## Logging facts

- src/logging.rs never panics; the lazy path (default_logger) parses env
  leniently, and only init_from_env() is strict. Keep that split: the
  panic hook calls into the logger.
- The agent error sink is opt-in: log_error_event() always writes the
  bounded memory ring; the file mirror activates only when the
  errorsink dep registers (and deactivates on purge). Do not call
  logging::log() directly from agent error paths - that would write to
  disk on default builds.
- Dep-system file logging (module "agent-deps") is gated on the first
  dep command arriving (manager.active), keeping the skeleton inert on
  disk until the server actually uses deps.

## Coordination notes

- F2 (server/depot): see the "Coordination notes for F2/F3" section in
  the delivery report; tools/package_dep.sh output format is the
  reference. DepEvent acceptance on the result POST endpoint and
  ClientHello.dep_report consumption are the two server touch points.
- F3: dep chunk sizes are the server's choice; the agent caps a dep at
  512 MiB and a transfer at 65536 chunks.

---

# Knowledge Transfer - Dependency Depot (F2, server half)

## What was built

- src/server/deps.rs: depot service (index.json + deps/<id>/<version>.blob),
  crypto (HKDF, AES-256-GCM / XChaCha20-Poly1305, ed25519 manifest signing),
  resolution, tasking handlers, per-session key wrap, preload.
- src/database.rs: session_deps ledger table + typed helpers.
- src/api/routes/deps.rs: REST surface (list/get/upload/deprecate +
  session modules view + preload/purge enqueue).
- src/logging.rs: JSON-lines error log (./data/logs) with rotation.
- src/bin/server.rs: dep-add / dep-list / dep-info subcommands.
- src/config.rs: [deps] TOML section; env overrides RCM_DEP_*.

## Lessons / gotchas for F1 (agent) and F3

1. Wire formats are fixed at the top of src/server/deps.rs. The agent must
   emit dep_event / dep_request as CommandResponse output with a "|"
   separator: "dep_request|{json}". JOB_FINAL wrappers are tolerated.
2. The grant is one command "dep:grant|{json}" carrying manifest, cipher,
   session_key (hex), wrapped_key (hex, nonce||ct), blob_path, blob_sha256,
   chunks. The blob then arrives as N "file:write_chunk|..." commands - the
   agent's EXISTING chunk handler writes them; the dep loader reads the
   assembled file at blob_path (.rcm_depot/<id>-<version>.blob).
3. Manifest sha256/size describe the PLAINTEXT payload. blob_sha256 in the
   grant covers the CIPHERTEXT (what file:write_chunk assembles).
4. Canonical JSON for signature verification: JSON object with keys sorted
   lexicographically, no whitespace, no "signature" field. Build it with a
   BTreeMap or an explicit key-ordered writer; serde_json Value ordering
   depends on the preserve_order feature and must not be relied on.
5. ClientHello gained four trailing seq elements (dep_abi, platform,
   capabilities, cached_deps). The server deserializer tolerates their
   absence (legacy agents), but the SERIALIZER now always emits them - old
   servers reading new agents will reject the frame (trailing elements).
   Coordinate rollout: server first, then agents.
6. ClientHello / Session struct literals exist in src/agent/** (3 sites)
   and must gain the new fields; until F1 lands those, the workspace does
   not compile.
7. src/logging.rs did not exist when F2 started, so F2 created it per the
   contract. If F1 also created one, keep whichever the lead picks; the F2
   schema is {"ts","level","component","message","fields"} JSONL with
   RCM_LOG_DIR / RCM_LOG_MAX_FILE_MB / RCM_LOG_MAX_TOTAL_MB validation.
8. The per-session wrap key lives only in server memory. Session close,
   HTTP prune and reregistration-evict all drop it. Agents must therefore
   unwrap the dep key promptly; a session-key loss makes a cached wrapped
   key useless.
9. Depot blobs are staged into the bounded session command queue
   (max_queued_commands). Blobs are capped at 128 x 1 MiB chunks; bigger
   deps are rejected at push time with a clear error.
10. The depot index is self-healing on open: entries whose manifest
    signature fails or whose blob is missing are dropped and error-logged
    (never silently trusted).
11. Env validation (RCM_DEP_* and RCM_LOG_*) is fail-fast at server startup
    and in every dep-* CLI subcommand; errors name the bad variable.

---

# Knowledge Transfer

Operational notes for maintainers. One entry per work stream, newest first.

## F3 - Modular dependency system, builder half

BLUF: the builder slim-builds agents (skeleton), selects capability groups,
embeds pre-encrypted depot blobs at compile time, and stamps a dep ABI
version. Agent-side load/decrypt is F1; server-side depot hosting is F2.

### Data flow

1. `tools/package_dep.sh` turns a dep directory into a depot entry:
   `<depot>/<id>-<version>.bin` (encrypted) plus `.manifest.json`.
   Crypto lives in `tools/dep_crypto.py` (HKDF-SHA256; AES-256-GCM via
   `cryptography`; XChaCha20-Poly1305 via PyNaCl).
2. `builder --deps-preload id@version,...` validates the depot entries
   (exact manifest fields, kind allowlist, sha256 shape) and passes a JSON
   descriptor to the agent compile as `RCM_DEP_PRELOAD`.
3. `build.rs` section 6 reads `RCM_DEP_ABI`, `RCM_DEP_MODE`,
   `RCM_DEP_MEM_ONLY`, `RCM_DEP_PRELOAD` and generates into OUT_DIR:
   - `dep_stamp.rs`: `DEP_ABI`, `DEP_MODE_DEFAULT`, `DEP_MEM_ONLY`
   - `embedded_deps.rs`: `EMBEDDED_DEPS` (manifest JSON + ciphertext bytes)
4. The agent (F1) includes those files from `src/agent/deps.rs` and reports
   `DEP_ABI` in its check-in. Builder-side fallback const while that module
   is absent: `DEFAULT_DEP_ABI` in `src/bin/builder.rs`.

### Contracts (do not rename)

- `DEP_ABI` = "1.0.0" (x.y.z triplet; builder flag `--dep-abi` overrides).
- Dep kinds: `rhai | pe | shellcode | ps1 | py | rules`.
- Manifest fields, exact: `id`, `version`, `sha256`, `size`, `platforms`,
  `min_agent_abi`, `min_server`, `capabilities`, `kind`, `signature`.
  `sha256`/`size` describe the plaintext payload.
- Blob format: magic `RCMDEP01` | cipher tag (0x01 aes256gcm,
  0x02 xchacha20poly1305) | 16-byte salt | nonce (12/24 B) | ciphertext.
  Key = HKDF-SHA256(master_key, salt, info "rcm-dep-v1").
- Signature: Ed25519 over `rcm-dep-v1|<id>|<version>|<sha256>`, base64.
  Empty signature = unsigned depot entry (tool warns).
- Env vars: see `.env.example` (`RCM_DEP_*`, `RCM_LOG_*`).

### Feature flags

- `core`, `dep-ps`, `dep-injection`, `dep-media`, `dep-cred-native`; the
  meta-feature `full` groups all four dep groups.
- Crate `default = ["full"]` is DELIBERATE and dev/CI-only: plain
  `cargo test`/`cargo check` keep compiling the full surface so the suite
  is unchanged. The shipped agent profile is decided by the builder: no
  flags = skeleton (`--no-default-features --features core`), `--full` =
  all groups, `--deps <csv>` = skeleton plus single groups.
- `--skeleton` is a deprecated no-op (skeleton is the default now).
- `--deps` accepts shorthands `ps|cred-native|injection|media` for the
  `dep-*` features; `mem-only` adds `--cfg dep_mem_only` and stamps
  `RCM_DEP_MODE=memory`; disk-refusal enforcement is agent-side (F1).
- The `#[cfg(feature = "...")]` gates sit at the REGISTRATION level in
  `src/agent/scripting/mod.rs` (real impl vs DEP_MISSING stub per gated
  native; stub layer + error contract in `src/agent/scripting/depstub.rs`,
  dep ids `psrunner|credpack|injectionpack|mediapack`). The `inmem:pe`
  handler is gated in `src/agent/handlers/execution.rs`. Scripts fail at
  CALL time with `DEP_MISSING:<dep id>`, never at load.
- Known limit: for `-p client_dll` builds, cargo `--no-default-features`
  applies to the selected package only, so rcm default features stay ON.
  The builder prints a note and forwards the selection as `rcm/<feature>`.

### Tests

- Rust unit tests in `src/bin/builder.rs` (mod tests): deps CSV parsing,
  feature-list assembly, preload spec parsing, ABI validation, preload
  descriptor generation, manifest validation, CLI wiring.
- `tools/package_dep_test.sh`: `bash -n` plus crypto roundtrip; skips the
  roundtrip with a printed note when python libs are missing (never fails
  the suite for optional tooling).
# KNOWLEDGE-TRANSFER - feat/a3-credcrypto

## What this branch adds

Native browser-credential crypto in `src/agent/scripting/crednative.rs`
(registered from `src/agent/scripting/mod.rs` in the delimited
`feat/a3-credcrypto` block), plus upgraded `extensions/cred_chrome.rhai`
and `extensions/cred_firefox.rhai`.

## Chromium facts that matter

- Cookie/login values with a `v10`/`v11` prefix are AES-256-GCM:
  `prefix[3] || nonce[12] || ciphertext || tag[16]`. The 32-byte master
  key comes from `Local State` -> `os_crypt.encrypted_key` =
  base64("DPAPI" || DPAPI blob). DPAPI is per-user and Windows-only.
- Chrome 80+ prefixes decrypted *cookie* plaintext with
  SHA-256(host_key). Strip it only when the prefix matches.
- Chrome >= 127 (app-bound, `v20` blobs, `os_crypt.app_bound_encrypted_key`
  with an "APPB" prefix) binds the key to the browser binary through the
  IElevator COM service. An agent process cannot unwrap it; the code
  detects this and returns an honest error instead of garbage.
- Linux Chrome without a keyring uses PBKDF2-HMAC-SHA1("peanuts",
  "saltysalt", 1, 16) + AES-128-CBC (the pre-existing
  `internal_chrome_decrypt_linux` path). There is no Local State master
  key there.

## Firefox NSS facts that matter

- `key4.db`: `metadata` row `id='password'` -> `item1` = global salt,
  `item2` = ASN.1 password-check entry. `nssPrivate.a11` = ASN.1
  master-key entry.
- Both entries are `SEQUENCE { SEQUENCE { OID, params }, OCTET STRING }`.
  - Legacy OID 1.2.840.113549.1.12.5.1.3 (pbeWithSha1AndTripleDES-CBC):
    key/IV come from the key3-style derivation
    (`hp = SHA1(gs+pw)`, `chp = SHA1(hp+salt)`, HMAC-SHA1 expansion,
    key = k[0..24], iv = k[32..40]).
  - Modern OID 1.2.840.113549.1.5.13 (PBES2): PBKDF2-HMAC-SHA256 with
    password = SHA1(gs+pw), then AES-256-CBC with the IV from the params.
- `logins.json` values are base64 DER of the same envelope, but the params
  OCTET STRING is the IV directly (no KDF); the recovered master key
  decrypts them (3DES-CBC or AES-256-CBC).
- The decrypted password-check must start with `password-check`; a
  mismatch means a master password is set (or the supplied one is wrong).

## Locked SQLite

Never open a live browser DB in place. `internal_sqlite_locked_read`
copies the DB plus `-wal`/`-shm`/`-journal` sidecars to a temp dir,
checkpoints the WAL into the copy, and returns consolidated bytes. Without
the WAL copy the snapshot silently misses recent rows.

## Failure policy

Every unsupported case (app-bound, wrong master password, unknown PBE OID,
macOS Keychain) returns an `Error: ...` string. Nothing returns ciphertext
as if it were plaintext.

## feat/decoy-config - Configurable sandbox decoy

- `run_decoy()` (src/agent/evasion/detection.rs) used to print a hardcoded
  fake libssl error and exit(1). It now takes `&C2Config` and resolves a
  `SandboxDecision` (policy, optional stderr text, optional exit code,
  self-remove flag) through `resolve_sandbox_decision()`. Precedence:
  builder-baked C2Config > `RCM_SANDBOX_POLICY`/`RCM_DECOY_MESSAGE` env >
  `[selfdefense]` config section > built-in defaults. All policy logic is
  pure data (`SandboxDecision`) so tests never trigger a real exit; only
  `execute_sandbox_decision()` touches the process.
- `--allow-vm` forces policy `ignore` over every layer (inside
  `resolve_sandbox_decision`, via the compile-time `RCM_AGENT_ALLOW_VM`
  flag). The builder additionally DROPS `--sandbox-policy`/`--decoy-message`
  when combined with `--allow-vm` (`compose_sandbox_policy`) and warns.
- C2Config pack format bumped to 0x03 (trailing `sandbox_policy` /
  `decoy_message`, both `Option<String>`); unpack accepts 0x01-0x03 with
  None defaults for the missing tail. The serde seq grew the same two
  trailing elements, so legacy JSON/blob configs still parse.
- The `[selfdefense]` config section (src/config.rs `SelfDefenseConfig`)
  validates `sandbox_policy` at load time (fail-fast, names the value);
  an empty `decoy_message` is legal and means silent decoy exit.
  config.example.toml is regenerated from `template_toml()` - the
  test_config example pin enforces byte parity.
- self-remove is honest best-effort: Linux unlinks the running inode;
  Windows renames the locked image to a sibling .tmp and spawns a detached
  `cmd /c ping + del` cleanup. Failures are deliberately silent.
