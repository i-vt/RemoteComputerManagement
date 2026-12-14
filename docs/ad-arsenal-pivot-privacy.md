# AD-arsenal + pivot-private transport - design

Goals (operator requirements):
1. Every tool used against the CAPE lab must live in the panel arsenal and be deployable to ANY agent through any hop chain.
2. The GodPotato bypass (donut-pack + Early-Bird injection) must work for ANY exe: run from memory; disk never sees plaintext.
3. Exes that must touch disk do so only encrypted, under tokenized/anonymized names.
4. Heavy files move hop-by-hop as small encrypted segments ("store and pass"); each segment is securely erased after passing.
5. Pivot agents never learn what they relay: no plaintext, no filenames, no final destination - tokens and ciphertext only.

## Architecture

```
panel (arsenal depot, plaintext lives here only)
  │  toolpack deploy: chunked, per-hop TLS, payload AES-encrypted for edge
  ▼
pivot A ──► pivot B ──► edge
 (vault: seg ciphertext, token-named, wiped after ack)
```

### Primitives (existing, reused)
- `native_inject_spawn_early_bird(host_binary, b64_shellcode)` - mem-exec vehicle.
- `internal_encrypt_bytes/internal_decrypt_bytes`, `internal_keygen`, `internal_sha256`,
  `internal_uuid` - payload crypto + tokenization (all in agent, no python needed).
- Chunked upload/download (`/api/hosts/:id/upload`, downloads) - heavy-file transport.
- Pivot chaining (`pivot:listener_tcp`, parent sessions) - multi-hop C2.

### New server pieces (Rust, api/routes/toolpacks.rs)
- `/srv/rcm/toolpacks/<name>-<ver>.tpk` (tar.gz, AES-key optional) + `index.json`.
- Routes:
  - `GET  /api/toolpacks`                 - list (name, ver, size, sha256, kind)
  - `POST /api/toolpacks`                 - upload (multipart JSON+b64 chunks, like host upload)
  - `GET  /api/toolpacks/:name`           - download (for agent pull via edge)
  - `POST /api/toolpacks/:name/deploy`    - queue `{agent}` deploy command with packed args
- `POST /api/tools/donut`  - body `{exe_b64}` → `{shellcode_b64}` via /opt/rcm/donut (server-side pack).
- Toolpack format: gzipped tar with `manifest.json` {name, version, sha256 of payload,
  entry, platform, kind: exe|script|pyvenv|wordlist|dll}; payload stored AES-256-GCM
  (key = sha256(operator passphrase + name) - panel holds the keyring).

### New agent natives (Rust, scripting/fs.rs + linux inmem)
- `internal_delete(path)`                       - remove file/dir entry.
- `internal_secure_erase(path, passes)`         - overwrite w/ random, truncate, delete; returns bytes erased.
- `internal_memfd_exec(b64_elf, argv_json)`     - linux: memfd_create, write, execveat - no disk touch. (windows: error)

### Extensions (Rhai, /extensions)
- `tp_deploy.rhai`    - panel pushes a toolpack manifest + segments to an agent; agent
  verifies sha256, decrypts, installs to `<agent_cwd>/data/toolpacks/<name>` (mem-only
  option: keep in deps store).
- `mem_exec.rhai`     - args: toolpack_exe | raw b64 shellcode; for exe: expects donut
  shellcode (panel route `/api/tools/donut` pre-packs); injects via early-bird into a
  sacrificial host binary; never writes plaintext to disk.
- `stage_enc.rhai`    - args: b64 exe, mode exec|store; writes AES-256(token-named file)
  to disk; for exec: decrypt in-memory then early-bird inject; deletes the staged file
  after run (secure erase).
- `seg_send.rhai`     - panel-side: split file into N segments (default 256KB), encrypt
  each for the EDGE key, push to the immediate child's vault, chain-pull to edge.
- `seg_stage.rhai`    - pivot-side: store incoming segment ciphertext under vault dir with
  token name; on pull request return bytes; on ack secure-erase. Logs nothing about
  content.
- `seg_recv.rhai`     - edge-side: pull segments from parent vault by token, decrypt,
  reassemble, verify sha256, securely erase local ciphertext.

### Pivot privacy guarantees
- Segment bytes are AES-256-GCM encrypted with a key only panel+edge hold (derived from
  edge computer_id + operator secret via HKDF-sha256; pivots never receive the key).
- Segment filenames are random 16-byte tokens (uuid); vault index is a flat token→size
  map; no original filename, no destination name.
- After the edge acks a segment, every pivot along the path secure-erases its copy
  (3-pass overwrite + unlink).
- Traffic analysis resistance is out of scope (sizes visible; padding optional flag).

### Stress test (multi-agent)
Chain: panel → #146 jump → #147 attack01 → #148 (2nd agent on attack01 via local pivot
listener) - 3 agent hops, 2 pivots.
Measurements recorded to verifier/runs/:
- C2 round-trip per hop (100 pings).
- Chunked upload throughput 10 MB file per hop count (1,2,3).
- seg_pass of 64 MB through 2 pivots: wall time, per-segment latency, pivot vault high-water
  disk usage, erase verification (vault empty + carve test on pivot FS snapshot).
- mem_exec smoke: linux memfd exec of a static binary on edge; donut+early-bird on a
  windows edge when available.
- Failure injection: kill a pivot mid-transfer → resume from last unacked segment.
