# RCM C2 Detection Pack

## Bottom line

This folder holds detection content for the RCM command and control
framework. Rules sit in subfolders by format: `yara/`, `sigma/`,
`suricata/`, and `stix/`.
The rules cover agents, stagers, the server, the web panel, Rhai scripts,
C2 traffic, loot packages, persistence artifacts, and HVNC surveillance.
Use them to test EDR and XDR coverage against a live RCM lab build.

The pack holds 11 rule files and 47 rules. All rules compile. The rules
fire on the RCM source tree and on synthetic memory and wire samples.
A spot check over 400 system files gave zero false positives.

The pack now ships four machine-readable layers. Pick the layer that
matches your pipeline:

| Layer | Format | Count | Feeds |
|-------|--------|-------|-------|
| `yara/` | YARA | 47 rules in 11 files | File, memory, and script scanning |
| `sigma/` | Sigma | 9 rules | SIEM and EDR via sigma-cli conversion |
| `suricata/` | Suricata | 11 rules | IDS and NSM on pcaps or live traffic |
| `stix/` | STIX 2.1 | 6 indicators | TIP and TAXII feeds |

Convert the Sigma rules for your backend:

```
sigma convert -t splunk sigma/
sigma convert -t microsoft365defender sigma/
sigma convert -t lucene sigma/
```

Load the Suricata rules with:

```
suricata -c suricata.yaml -S suricata/rcm_c2.rules
```

Source audit target: `github.com/i-vt/RemoteComputerManagement`

## Quick start

Scan a folder:

```
yara -r yara/ /path/to/suspect/files
```

Scan one file:

```
yara yara/rcm_stager.yar sample.bin
```

Scan with all namespaces shown:

```
yara -r -n yara/ /path/to/suspect/files
```

## Rule files

| File | Rules | Detects | Best evidence |
|------|-------|---------|---------------|
| rcm_certs.yar | 4 | Default pinned CA, client cert, server cert, cert identity | Any file, memory, TLS logs |
| rcm_agent.yar | 4 | Windows agent, Linux agent, agent memory, evasion memory | Binaries, memory dumps |
| rcm_stager.yar | 3 | Stager PE, staging request, staging header pair | Small binaries, pcaps |
| rcm_rhai_scripts.yar | 7 | Extension API, ransomware sim, clipper, persistence, AD attacks, keylogger | Script files, memory |
| rcm_server_and_builder.yar | 4 | Server binary, audit DB, builder binary | Operator hosts |
| rcm_panel.yar | 1 | Web panel files | Web roots, repos |
| rcm_traffic_and_c2.yar | 4 | Register endpoint, heartbeat, malleable profiles, fallback templates | Pcaps, proxy logs |
| rcm_loot_and_custody.yar | 2 | Loot packages, custody sidecars | Exfil data, seized hosts |
| rcm_persistence.yar | 2 | Windows task artifacts, Linux systemd units | Task XML, unit files |
| rcm_hvnc_surveillance.yar | 3 | HVNC clone profiles, HVNC channel keys, keylogger loot | Disk, memory |
| rcm_high_impact.yar | 13 | Ransomware, Defender tamper, DCSync, Kerberoast, stealer, keylogger hooks, HVNC desktop, clipboard ops, memfd exec, injection chain, SMTP phish, self-delete gates | Scripts, memory, binaries, traffic |

## Where each rule looks

![Coverage matrix](diagrams/coverage.png)

## Pick rules by evidence type

![Scan flow](diagrams/scan_flow.png)

## Validation runs

Rule compile check across all files:

![Compile check](screenshots/compile_validate.png)

Disk scan over the RCM source tree. Hits on `.rs` files are expected.
The rules match string literals inside the source:

![Disk scan](screenshots/scan_disk.png)

Memory and wire samples. The memory sample holds decrypted agent
strings. The wire sample holds a carved staging request, a register
call, and one heartbeat frame:

![Memory and wire](screenshots/scan_memory_wire.png)

## Use cases

### 1. Endpoint scan

Run the full pack over new binaries, dropped files, and temp folders.
The cert rules give the fastest verdict on default builds.

### 2. Memory scan

Load the pack into your EDR memory scanner or into volatility3
`yarascan`. The agent encrypts its strings at rest. Memory scans catch
the decrypted strings while the agent runs.

### 3. Network scan

Carve HTTP bodies from pcaps or pull proxy logs. Run the traffic rules
over the carved data. Add TLS inspection output for the cert identity
rule.

### 4. Incident response

Seized a staging host or an operator box? Run the server, panel, loot,
and persistence rules over the disk image. The audit DB rule matches a
copied `c2_audit.db`.

## Tuning notes

BLUF: default values change, strings stay encrypted at rest, and the
builder can swap certificates. Plan for all three cases.

- The pinned CA is the strongest signal. An operator who runs
  `gen_certs.sh` or a per-build cert swap defeats the cert rules. Use
  memory and wire rules as the fallback.
- On-disk agent strings are AES encrypted at build time. Do not expect
  string rules to fire on a sleeping agent binary. Scan memory instead.
- The builder pads binaries with generated benign data. Size and entropy
  heuristics can miss an agent. Do not rely on them alone.
- Traffic profiles and fallback templates hold operator-editable fields.
  The traffic rules target the shipped defaults. The register endpoint
  and the heartbeat frame stay stable across builds.
- The default Windows persistence label is `SystemUpdateHelper`. A
  custom label defeats that one rule. The stable drop path
  `%APPDATA%\Microsoft\<label>` still applies. Hunt on the path.
- The evasion memory rule uses API names that other tools also use.
  Treat a hit as a lead. Confirm with the core memory rule or the cert
  rules before you escalate.

## Default values worth hunting

| Item | Default |
|------|---------|
| TLS listener port | 4443 |
| Panel and API port | 8080 |
| HVNC UDP port | 4445 |
| CA subject | CN = RCM-CA, O = RCM, C = US |
| Server cert subject | CN = rcm-server, O = RCM |
| Windows service name | RCMAgent |
| Windows drop path | %APPDATA%\Microsoft\<label>.exe |
| Default task label | SystemUpdateHelper |
| Linux drop path | ~/.local/bin/<label> |
| macOS drop path | ~/Library/Application Support/<label>/<label> |
| Temp file prefixes | rcm_*.py, rcm_req_*.txt |
| Staging path | GET /stage/<id> with x-stage-hmac and x-stage-timestamp |
| HTTP register path | POST /register, X-Session-Token header |
| Heartbeat frame | {"rcm_hb":1} |
| Audit database | c2_audit.db |
| Sidecar naming | <file>.RCM.xml, custody.RCM.xml, fingerprint.RCM.xml |
| HVNC clone dirs | ChromeHvncData, EdgeHvncData, BraveHvncData, OperaHvncData, VivaldiHvncData, FirefoxHvncData |
| Decoy host in fallback templates | updates.microsoft-services.com |

Note: `updates.microsoft-services.com` is not a Microsoft domain. Any
internal host that resolves it or calls it needs a review.

## Detection gaps to close outside YARA

BLUF: three behaviors beat signature rules. Add them to your SIEM.

1. mTLS client certificates issued by CN=RCM-CA. Log client cert
   issuers at your TLS termination points. This is close to unique.
2. SNI masquerade. A ClientHello that claims `slack.com` or
   `code.jquery.com` but presents a private CA chain is RCM-shaped.
3. UDP 4445 fast channel. STUN-looking packets with the magic cookie
   0x2112A442 that carry non-STUN payloads.

The DGA fallback domains are seed based. A custom seed defeats any
static domain list. Detect the DGA pattern in DNS logs instead: low
known-good ratio, fresh registrations, and fixed time windows.

## ATT&CK mapping

| Rule file | Techniques |
|-----------|------------|
| rcm_certs.yar, rcm_agent.yar | T1573.002, T1071 |
| rcm_stager.yar | T1105, T1573.002 |
| rcm_rhai_scripts.yar | T1059, T1486, T1543, T1557 |
| rcm_server_and_builder.yar | T1584 |
| rcm_panel.yar | T1584 |
| rcm_traffic_and_c2.yar | T1071, T1573.002 |
| rcm_loot_and_custody.yar | T1020, T1005, T1560 |
| rcm_persistence.yar | T1543.002, T1053, T1547.001 |
| rcm_hvnc_surveillance.yar | T1113, T1056, T1557 |
| rcm_high_impact.yar | T1486, T1562.001, T1003.006, T1558.003, T1056.001, T1113, T1185, T1115, T1620, T1566.002, T1070, T1055 |

## Lab testing

The RCM repo ships a Docker test harness under `tests/docker`. It
builds the server and agents and runs 19 end-to-end scripts. Detonate a
technique in the lab, then confirm which rule fires and what your EDR
logged. That loop measures your coverage without guesswork.
