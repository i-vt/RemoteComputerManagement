# RCM future work

Longer-horizon direction for the framework, beyond the bug list in
`docs/bugs.md`. First entry: the BOF/COF migration plan - which framework
elements should become loadable in-memory primitives, and the loader
prerequisite. (2026-12-09)

---

## BOF/COF conversion plan

Goal: move exam-critical attack primitives off the Python-in-venv bridge
(bugs.md H3: secrets decoded into cleartext temp files; 30 MB venv
deploys) and off permanently-baked agent features, onto small in-memory
COFF/BOF-style plugins executed in-process. Same philosophy as the exam
hint's "known binaries in memory", one level down: in-memory primitives,
not just in-memory tools.

### Tier 1 - replace the ad_bridge wrappers (the H3 offenders)

| Primitive | Today's form | COF rationale |
|---|---|---|
| Kerberos mini-client (getTGT/getST/roast/AS-REP) | native Rust in agent + impacket in venv | Ship the existing `src/agent/kerb/` module **as a COF**, not compiled-in. Rubeus-as-BOF is the proven model. |
| LDAP ops (search, modify, DACL read, set-password, add-member, write-SPN) | bloodyAD/ldap3 in venv | Small bind+search+modify COF per operation; kills the venv from the most common exam actions. |
| DCSync | impacket dcsync.py | The classic BOF. Pure DRSUAPI + crypto, no Python. |
| SMB mini-client (share list, file read/write) | impacket smbclient.py | Focused COF: read-flag / list-shares / drop-file. The general SMB client is overkill. |
| Coercion (printerbug, petitpotam) | python scripts | Two tiny RPC calls; PetiPotam BOF already exists as the model. |
| DPAPI (masterkey decrypt, cred dump) | python/pypykatz | Sliver ships equivalent COFs; same fit. |

Each is currently a secret-decoding-into-temp-files path and a venv
deployment dependency. COFs take args in memory (packed-args wire format)
and return output through the job channel (128 KB chunk cap in place) -
the H3 leak class disappears at the root.

### Tier 2 - agent features better as per-task COFs

- **Evasion patches** (`src/agent/evasion/` AMSI/ETW): as COFs they become
  disposable - patch, run task, restore - instead of a permanently
  modified agent process. Same effect, better OPSEC.
- **Token primitives** (steal / impersonate / make_token): small Win32
  COFs run in the agent's context.
- **Port scanner** (fills feature gap F5 in bugs.md): ~200-line TCP
  connect-scan COF closes the enumeration gap.
- **Injection-pack dispatchers**: early-bird/APC/stomping logic stays
  native, but third-party payloads load as COFs instead of raw shellcode -
  opens the existing BOF ecosystem to operators.

### Tier 3 - what should NOT become BOFs

- C2 transport, pivot listeners, HVNC, hibernation - persistent-state /
  long-lived loops belong in the agent core.
- Panel-side orchestration (`phish_send`, campaign logic, crack pipeline,
  alert chaining) - belongs in server-side modules.
- The venv itself stays as the escape hatch for exotic one-offs, but stops
  being the primary vehicle for the six Tier-1 primitives.

### Prerequisite: a COFF loader native

RCM already has most of the pieces; the gap is one native:

- `inmem.rs` PE loader + injection pack prove in-memory execution works.
- `win_resolve` (FNV-1a name-hash resolution, `src/agent/injection/win_resolve.rs`)
  is exactly what a COFF loader needs for imports without touching the
  agent's own IAT - loaded COFs resolve through the same resolver.
- The builder already compiles C-shaped outputs (donut, `pe_to_shellcode`,
  `pic_c`); the toolchain exists.

Missing piece: `coff_exec(b64_obj, args_json)` native that maps sections
RWX, relocates, resolves imports via `win_resolve`, wires a minimal
`RcmDataParse`/`RcmPrintf` API (BeaconDataParse/BeaconPrintf equivalents,
so existing BOFs compile against a shim header), and captures output into
the job channel.

### Recommended first conversion

**The kerb module → COF.** Largest in-agent attack surface, most field
scar tissue (nine DER bug classes fixed during CAPE work), and it proves
the loader for everything after - every subsequent Tier-1 item is the same
loader plus a C rewrite of an already-understood protocol.
