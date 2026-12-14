# Panel Guide

The panel is served by the API server at `http://127.0.0.1:8080/` - do not
open `panel/index.html` as a file, its relative fetches only resolve when
served by the server.

## Pages

21 pages in the sidebar (the **Users** entry is hidden for non-admin roles):

| Page | Description |
|------|-------------|
| **Dashboard** | Session count, OS distribution chart, connection status |
| **Network Map** | Cytoscape.js graph of sessions and pivot relationships, with a collapsible **Topology planner** panel (plan toward an IP/CIDR + cross-session snapshot). Node action menu includes a Screenshot capture shortcut |
| **Sessions** | Host table with action buttons and host detail view |
| **Remote Desktop (HVNC)** | Hidden virtual desktop per session: MJPEG canvas viewer, mouse/keyboard capture, clipboard push/pull, view-rect control, and an app-seed list (browser-local). Also reachable from the **HVNC** button in the terminal modal header, which preselects the active session |
| **Remote** | Per-session remote tooling (PTY shell and live screen streaming tabs). The session picker in the page header uses the standard styled `form-select` control (dark theme, keyboard accessible), same as the HVNC page |
| **Files** | Remote file browser per session |
| **Loot** | RCM package browser over `downloads/` with streaming ZIP download, plus the **RCM packages** card (seal/verify chain-of-custody actions) |
| **Users** | Operator account management (admin only) |
| **Proxies** | Active SOCKS5 proxy tunnels plus the **Reverse Port Forwards** card (start/stop rportfwd per session) |
| **Broadcast** | Send a command or a server-side module to all sessions |
| **Listeners** | Listener management, auto-recon config, and the **New-Session Webhook** card (admin only) |
| **Builder** | Build agents from the panel. Exposes every builder CLI option: all core fields plus advanced options - guardrails (domain/hostname/hours/no-system, valid_parents), sandbox policy (`--sandbox-policy` / `--decoy-message` / `--self-delete-on-detection`), Authenticode signing group, hibernation/batch size, sleep mask and evasion toggles, `allow_vm`, platform incl. linux-musl, cross-target triples (`--target`, e.g. ARM/32-bit musl), formats incl. donut/pe_to_shellcode/pic_c/bin pipelines, icon/VERSIONINFO customization, DGA (`--dga-*`), egress proxy (`--proxy-*`), dependency packaging (`--full` / `--skeleton` / `--deps` incl. the mem-only token / `--deps-preload` / `--dep-abi`), CI compile profile, and inline profile/fallback JSON (`--profile-file` / `--fallback-file` schemas). The dependency packaging section carries a **Quick presets** dropdown and per-pack checkboxes for the five default depot packs (psrunner, credpack, injectionpack, mediapack, persistpack): *compile* toggles the pack's `--deps` shorthand, *embed* toggles `id@version` in `--deps-preload`, and both stay in sync with the free-text fields (persistpack is embed-only - it has no cargo feature group). Drift gate: `node tools/check_panel_builder_options.js` asserts every `#[arg(long)]` in `src/bin/builder.rs` is wired into the page |
| **Builds** | Persistent build registry (`data/builds/builds.jsonl`, one JSON record per line, atomic tmp+rename appends, corrupt lines tolerated). Every build recorded by the panel build API or the `builder` CLI appears here with time, build id, platform, profile, size and SHA-256; actions: copy the authenticated download URL, download the artifact (fetch+blob so `X-API-KEY` is sent), or delete the record (a tombstone line - the artifact file stays on disk). API: `GET /api/builds` (list, newest-first), `GET /api/builds/<id>/download` (streams the recorded artifact, operator+ execute permission, path-traversal validated), `DELETE /api/builds/<id>` (tombstone). Unlike the Builder page's in-memory job list, the registry survives server restarts; the Builder page refreshes this list automatically when a build completes |
| **Scripts** | Extension/module manager: browse, create, edit, delete, and deploy |
| **Depot** | Dependency depot browser (`GET /api/deps`): id/version/kind/platforms/capabilities per pack plus depot stats (ABI, cipher, signing key). Uploads a pack file (`POST /api/deps` multipart, field `file` + manifest fields) and deprecates a version (`DELETE /api/deps/:id/:version`, a tombstone). Mutations need an operator role with execute permission |
| **History** | Global command history with output |
| **Jobs** | Background job status across all sessions |
| **Task Queue** | Pending/claimed/completed hibernation tasks per session, with cancel |
| **Audit Log** | Operator audit log (who did what) |
| **Artifacts** | IOC tracker: indicators registered by persistence installs, drops, and extensions, with clean marking |
| **Alerts** | Keyword-alert rules (CRUD) and the fired-alert feed. The bell icon in the sidebar and mobile top bar shows the unread count |

## Host Action Buttons

Each session row has:
- **Proxy** - start/stop SOCKS5 tunnel
- **Beacon** - toggle fast mode (pulsing red bolt when active)
- **Shell** - open interactive terminal modal
- **Processes** - view process list with inject buttons
- **Screenshot** - capture and view all monitors
- **Notes** - add tags and notes to the session

## Keyboard Shortcuts

Defined in `panel/js/shortcuts.js`:

| Key | Action |
|-----|--------|
| `1`-`9` | Navigate: 1 Dashboard, 2 Network Map, 3 Sessions, 4 Files, 5 Proxies, 6 Broadcast, 7 History, 8 Listeners, 9 Jobs. There is no `0` binding; the remaining pages are mouse/mobile-nav only |
| `Esc` | Close any open modal (terminal, processes, loot preview, file manager, screenshot view, notes) |
| `Ctrl+K` | Focus the terminal input (if a terminal is open; otherwise shows a hint toast) |
| `T` | Toggle dark/light theme |
| `R` | Refresh host list |
| `?` | Show shortcut help toast |

## Notifications

- **Toast system** - slide-in cards (top-right) for events
- **New session alert** - green toast + audio ping when a session checks in
- **Webhook** - POST to Slack/Discord on new sessions. Configure it from the
  webhook card on the **Listeners** page (admin only) or via
  `POST /api/config/webhook`
- **Keyword alerts** - yellow toast + unread badge on the bell icon when an
  alert rule matches (see below)

## Keyword Alerts

BLUF: rules match new task results, loot file paths, and keylog dumps. A
match fires an in-app alert (bell + Alerts page) and can POST a JSON
payload to a per-rule webhook with timeout, retry, and exponential backoff.

- A rule has: name, scope (global or one session), source
  (`result` / `loot` / `keylog`), pattern (substring or case-insensitive
  regex), severity, optional webhook URL, and an enabled switch.
- Dedup: one fired event per rule and session per dedup window. Tune the
  window and the webhook retry policy with the `RCM_ALERT_*` environment
  variables (see `.env.example`).
- Webhooks reject private/loopback targets (DNS-pinned delivery, same SSRF
  defense as the new-session webhook). Delivery state shows per event:
  pending, sent, or failed after retries.
- Rule create, edit, and delete need the operator or admin role; viewers
  see rules and events read-only.
- API: `GET/POST /api/alerts`, `PUT/DELETE /api/alerts/:id`,
  `GET /api/alerts/active` (bell poll), `GET /api/alerts/events`,
  `POST /api/alerts/events/:id/read`, `POST /api/alerts/events/read_all`.

## Session Modules Tab

The terminal modal has a **Modules** tab per session. It shows the
capability and dependency inventory the agent reports
(`GET /api/sessions/:id/modules`: live `capabilities[]` and
`cached_deps[]` under `live`, history under `ledger[]`), with refresh,
preload (`POST /api/sessions/:id/deps/preload`), and purge
(`POST /api/sessions/:id/deps/purge`) actions. Purge asks for
confirmation first. If the server does not expose the endpoint yet, the
tab says so instead of erroring.

The terminal modal header also has an **HVNC** button that opens the
Remote Desktop (HVNC) page preselected on the active session.

## Loot View Upgrades

- **Thumbnails** - image loot shows a small preview in the file list
  (authenticated fetch to an object URL; the API key never enters a URL).
- **Hash** - the `#` button on a file row computes the server-side SHA-256
  (`GET /api/loot/hash?path=`, streamed) and pins it under the file name.
- **Peek** - the eye button shows a hex/ASCII dump of the first 4 KB of any
  file in the preview modal. All content is DOM-built and escaped.
- **Zip to disk** - folder downloads stream straight to disk where the
  browser supports the File System Access API (unchanged behavior).
- **Escape** closes the preview modal.

## Scripts Editor Drop Zone

Drop a `.rhai` (or `.txt`) file onto the editor pane of the **Scripts**
page to load it into the editor. Nothing is uploaded until you click
**Save**. This works for both extensions and server-side modules.

## Theming

Press `T` or click the sun/moon icon in the sidebar. Light mode applies to the main content area only (sidebar stays dark). Persisted in localStorage.

## UI Conventions

- **No bare `alert()`** - operator-facing messages use the styled
  notification system in `panel/js/notify.js`: `window.Modal.alert(msg,
  type)` / `Modal.confirm` / `Modal.prompt` (modal, returns a Promise) or
  `window.Notify.toast(msg, type)` (auto-dismissing toast;
  success/info/warning/error variants). The CI Quick Gate runs
  `node tools/check_no_alert.js`, which fails the build if any bare
  `alert(` call survives under `panel/`.
- **Selects/inputs** use the `form-select` / `form-input` classes (dark
  theme, chevron, focus ring) - a bare `class="input"` matches nothing in
  `panel/style.css` and renders unstyled.

## Login

The panel authenticates with username + password. On success, the API key is stored in localStorage for subsequent requests. The sidebar shows the operator name and role (color-coded: red=admin, green=operator, gray=viewer).
