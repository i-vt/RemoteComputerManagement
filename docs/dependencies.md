# Dependencies (deps)

**BLUF:** A dep is a signed, encrypted capability package. The server keeps
deps in a depot. The agent downloads a dep only when something needs it,
checks the signature and the hash, decrypts it in memory, and stores the
ciphertext on disk for the next session. The agent tells the server at
check-in which deps it has. The operator can see, push, and remove deps per
session.

## Why deps exist

A skeleton agent has a small attack surface: it ships without high-risk
code (PowerShell helpers, credential harvesters, injection, media capture,
persistence). When an operator calls anything related to those
capabilities, the agent downloads the matching dep over the existing signed
tasking channel and runs it. Deps can also be baked into the agent at build
time (`builder --deps-preload`), which gives the "pre-packaged" variant of
the same story.

## The default depot

Five packs ship from the source scripts in `extensions/` (the source of
truth stays there; the packaged copy is generated):

| Dep id | Kind | Platforms | Contents |
|--------|------|-----------|----------|
| `psrunner` | rhai | windows | Hidden PowerShell execution (`extensions/psrunner.rhai`): `run`, `runb64`, `runfile` ops, temp-file staging with cleanup, output capture. Uses only core natives (see below) |
| `credpack` | rhai | windows, linux, macos | `cred_chrome`, `cred_firefox`, `cred_discord`, `cred_telegram`, `cred_steam`, `cred_aitools`, `cred_cloudtokens`, `cred_wallets`, `cred_browsers_extra`, `cred_sweep` |
| `injectionpack` | rhai | windows | all `inject_*.rhai` (10 scripts) |
| `mediapack` | rhai | windows, linux, macos | `screenshot`, `clipboard_thief`, `clipboard_poison`, `clipper` |
| `persistpack` | rhai | windows, linux, macos | `persistence_*` (5 scripts) + `auto_persist` |

Aggregate packs are one Rhai dispatcher: `args[0]` selects the submodule
(`"list"` shows them, `"all"` runs every one), the remaining args are
forwarded to the submodule as its own `args` array.

### Build the depot

The server does it alone: on startup, if the depot index is empty and the
extensions sources exist, it packages the five packs
(`RCM_DEPOT_AUTOBOOTSTRAP`, default `true`; `RCM_DEPOT_SRC`, default
`extensions`). Every result goes to the tracing log and the JSON log
(`./data/logs`).

Manual / offline builds:

```
server dep-bootstrap [extensions_dir]      # native, needs no python
tools/build_default_depot.sh [depot] [src] # shell + tools/package_dep.sh
```

The shell script signs with the depot identity derived from the master key
(`RCM_DEP_MASTER_KEY` or `./data/dep_master.key`) so the server accepts the
packages at open. `RCM_SIGNING_KEY_PATH` overrides the signing key. With no
key material at all the packages are signed with an ephemeral key and the
script prints a warning (inspection only; the server drops them at open).
Rebuilds are idempotent: the same `id@version` is replaced in place.

## Dep crypto and blob format (dep ABI 1.0.0)

One canonical spec covers every packager (`Depot::add`, used by the
`src/server/depot_build.rs` autobootstrap and by `dep-add`, and the
offline `tools/package_dep.sh`) and the agent (`src/agent/deps.rs`). The
Rust HKDF implementation lives once in `src/agent/deps.rs`; the server
delegates to it so the two sides cannot drift apart.

- **Content key**: `HKDF-SHA256(master_key, salt = 32 zero bytes,
  info = b"rcm-dep" || id || "@" || version, L = 32)`. Scoped per
  dep id+version; a different id or version gives a different key.
- **Blob**: AEAD ciphertext with the random nonce prepended and no other
  framing: `nonce || ciphertext || tag`. Nonce is 12 bytes for
  `aes256gcm` (default) or 24 bytes for `xchacha20poly1305`
  (`RCM_DEP_CIPHER` selects it on both sides). Tag is 16 bytes.
- **Manifest**: JSON; `sha256`/`size` cover the ENCRYPTED blob - exactly
  the bytes the agent reassembles from `dep_chunk` messages and verifies
  end to end. `signature` = ed25519 over the canonical JSON (sorted keys,
  no whitespace) of all other fields, hex.
- **Key transport**: `dep_session_key` delivers a random 32-byte
  per-session AES-256-GCM wrap key (memory only on both ends). `dep_key`
  delivers `{"id","version","wrapped_key"}` where
  `wrapped_key = hex(nonce || AES-256-GCM(session_key, master_key))` -
  the dep MASTER key, never the derived content key; the agent derives
  the content key itself. (Transporting the derived key here was the bug
  that made every dep decrypt fail agent-side with `aead::Error`.)
- **Depot at rest**: same blob format on disk
  (`<id>-<version>.dep` + `<id>-<version>.manifest.json`, flat layout).
  At-rest manifests are signed with the HKDF-derived depot identity
  (ed25519 seed `HKDF(master, b"rcm-dep-sign")`); wire manifests are
  re-signed per build at push time because agents pin the build
  framework key.

## How deps work (wire flow)

1. The agent asks for a dep: a script pragma, a `DEP_MISSING` stub, a
   `dep_fetch`/`dep:preload` command, or the server preload list.
2. The agent sends a `dep_event` `request` on the outbound channel.
3. The server resolves the depot (newest compatible version for the
   agent's ABI and platform), re-signs the manifest with the per-build
   framework key, and pushes: `dep_session_key`, `dep_key` (master key
   wrapped under the session key), `dep_manifest`, `dep_chunk` x N.
4. The agent verifies the ed25519 manifest signature, the per-chunk
   sha256, and the whole-blob sha256, then decrypts with the HKDF-derived
   dep key and installs the dep.
5. Every step is a `dep_event` in the session ledger (request,
   manifest_ok, awaiting_key, installed, purge, error). The panel Modules
   tab (`GET /api/sessions/:id/modules`) shows the ledger plus the cached
   deps the agent reported at check-in - this is the per-session "what
   modules are available" log.

At rest, blobs stay ciphertext. The default mode (`RCM_DEP_MODE=disk`)
keeps them in `./data/deps` under random hex names; `RCM_DEP_MODE=memory`
keeps them in locked, zeroized memory only. Plaintext exists only in
memory while the dep is installed.

## Using a dep from a script

Two ways:

```
// requires: dep:psrunner            <- pragma: fetch before the script runs
// requires: dep:credpack@>=1.0.0    <- with a minimum version
```

The host scans pragma lines before the script runs (`ext:load`, panel
Deploy, `internal_exec_script`, `internal_load_script`). A missing or
outdated dep is auto-fetched (`RCM_DEP_AUTO_FETCH`, default on). A failure
stops the script with an error that names the dep.

Direct call, with the same auto-fetch on demand:

```rhai
let out = internal_dep_call("psrunner", "[\"run\", \"Get-Date\"]");
// or the dynamic layer registered at install time:
let out = dep_psrunner_run("[\"runb64\", \"V3JpdGUtT3V0cHV0ICdoaSc=\"]");
```

## The DEP_MISSING bridge

Skeleton builds gate some native functions. A gated native returns an
error string that contains `DEP_MISSING:<dep_id>`. When a call returns
that marker and auto-fetch is on, the agent fetches and installs the dep,
retries the call once, and returns the retry result. If the fetch fails or
the retry still shows the marker, the original error comes back unchanged.
This bridge is wired at the extension-call boundary (`internal_dep_call`
and the pragma loader path in `src/agent/scripting/deps_host.rs`).

## Operator commands

Agent-side (routed like any session command; the server passes them
through):

| Command | Effect |
|---------|--------|
| `dep:list` | JSON: dep ABI, platform, mode, cipher, installed deps, cached deps |
| `dep:preload <id>` | Ask the server to push a dep now |
| `dep:purge <id>` (or `all`) | Remove a dep from memory and the local store |

Panel/API: `POST /api/sessions/:id/deps/preload` `{"ids":[...]}` enqueues
grant + blob staging; `POST /api/sessions/:id/deps/purge` enqueues
`dep_purge` commands. Depot management: `GET/POST /api/deps`,
`GET /api/deps/:id`, `DELETE /api/deps/:id/:version` (deprecate), and the
`server dep-add|dep-list|dep-info|dep-bootstrap` subcommands.

## How to add a dep

1. Write the payload. For script deps put the source in `extensions/` and
   use only natives that exist in the target build profile.
2. Package it: `tools/package_dep.sh` (see its header), or add it to the
   default pack table in `src/server/depot_build.rs` (and mirror the entry
   in `tools/build_default_depot.sh`) if it belongs in the default depot.
3. Upload it (`POST /api/deps`) or drop the packaged files in the depot
   dir and let the server index them.
4. Scripts that need it declare `// requires: dep:<id>`.

## Skeleton vs full builds

| | Full build | Skeleton build (`builder --skeleton`) |
|---|---|---|
| Capability natives | Compiled in | Gated; stubs return `DEP_MISSING:<id>` |
| Dep packs | Still fetched on demand (same path) | The only way to get the capability |
| At rest | Encrypted depot + encrypted agent cache | Same |
| `psrunner` natives | Core exec/fs/crypto natives only, so the dep works even when the shell wrapper is gated | Same |

`psrunner` deliberately uses only core natives: `internal_spawn_hidden`
(raw process spawn with the full hidden-PowerShell argv), `internal_env`,
`internal_write`, `internal_read`, `internal_delete`, `internal_exists`,
`internal_sleep`, `internal_uuid`, `internal_base64_decode`. It never calls
`exec_os`/`exec_os_timeout` (the `spawn_shell` PowerShell wrapper), so
gating that wrapper does not break PowerShell execution through the dep.

## Configuration

Agent (environment): `RCM_DEP_CIPHER`, `RCM_DEP_MODE`,
`RCM_DEP_CACHE_DIR`, `RCM_DEP_AUTO_FETCH`, `RCM_DEP_FETCH_TIMEOUT_SECS`.

Server (environment or `[deps]` TOML): `RCM_DEPOT_DIR`,
`RCM_DEP_MASTER_KEY`, `RCM_DEP_CIPHER`, `RCM_DEP_PRELOAD` (ids pushed at
session open), `RCM_DEPOT_AUTOBOOTSTRAP`, `RCM_DEPOT_SRC`.
