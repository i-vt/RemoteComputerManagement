# HVNC - Hidden Virtual Desktop

## BLUF

HVNC gives the operator a full desktop that the logged-in user cannot
see. The agent creates a second Windows desktop object, starts programs
on it, sends pictures of it to the server, and injects the operator's
keyboard and mouse input into it. The visible desktop never changes.

Windows agents only.

## Desktop layout

```
Session 1 (interactive user)
└── Window station "Winsta0"
    ├── Desktop "default"      <- the visible user desktop (untouched)
    └── Desktop "d7f2a1c9"     <- HVNC hidden desktop (never switched to)
        ├── explorer.exe       <- seeded shell
        ├── chrome.exe ...     <- seeded browsers (cloned profile)
        │     user-data-dir = ...\User Data\ChromeHvncData
        └── <operator apps>    <- seeded extras

Agent worker thread
  - owns the hidden desktop (SetThreadDesktop)
  - captures frames from it      (BitBlt -> JPEG)
  - injects operator input       (SendInput, per-desktop)
  - syncs the clipboard          (per-desktop clipboard, polled)
  - force-shows browser windows  (EnumDesktopWindows + ShowWindow)
```

The agent never calls SwitchDesktop. The hidden desktop stays invisible
because nothing ever displays it on the physical screen.

## Data flow

```
Operator panel            Team server                 Agent (target)
--------------            -----------                 --------------
canvas + keys  --input--> POST .../hvnc/input  -------> hvnc:input cmd
                 MJPEG <-- GET .../hvnc/stream  <------  hvnc:frame| lines
clipboard box  <-------> GET/POST .../clipboard <------  hvnc:clip|  lines
start/stop     --------> POST .../hvnc/start|stop ---->  hvnc:start/stop
                         registry (frames, events) <--   hvnc:event| lines
```

Frames travel as base64 JPEG inside normal command responses
(`hvnc:frame|<seq>|<ts>|<x>,<y>,<w>,<h>|<b64>`). The server eats these
lines in `process_response`, stores the newest frame per session, and
fans frames out to MJPEG subscribers. This channel is self-contained; it
does not depend on the A1 live-screen work.

## Features and where they live

| Feature | Agent code | Notes |
|---|---|---|
| Hidden desktop | `src/agent/hvnc/imp.rs` | CreateDesktopW + SetThreadDesktop |
| App seeding | `build_browser_seed` | explorer + browsers + extra apps |
| Profile redirection | `clone_profile_subset` | cookies/logins copied into the clone profile |
| Window auto-show | `auto_show_windows` | browser helper windows are force-shown |
| View rect | `ViewRect`, `hvnc:rect` | capture/input sub-rectangle |
| DPI awareness | `set_dpi_awareness` | Per-Monitor-V2, falls back to SetProcessDPIAware |
| Input injection | `inject_input` | SendInput on the desktop-bound thread |
| Clipboard sync | `clipboard_read_text`/`clipboard_write_text` | polled by sequence number |
| API hooks | `src/agent/hvnc_hook.rs` | CreateFileW/CreateNamedPipeW/CreateProcessW |

## App seeding and profile reuse

Browsers are resolved from the App Paths registry key, then from the
usual install paths. The victim's live profile is NOT reused in place:
a small set of files (cookies, logins, preferences) is copied into a new
profile directory (`ChromeHvncData` style, vectra layout) and the browser
starts with `--user-data-dir=<clone>`. This avoids the singleton lock
that a second Chrome process would hit on the live profile.

## API hooks (profile redirection, in-process)

`src/agent/hvnc_hook.rs` is a MinHook-style engine in pure Rust:
an x86-64 instruction-length decoder, a trampoline planner, and inline
hooks for three kernel32 APIs.

- `CreateFileW`: opens of the browser's singleton files and credential
  files under the live profile are redirected to the clone profile.
- `CreateNamedPipeW`: the browser's singleton pipe prefix is renamed, so
  the hidden browser does not collide with the visible one.
- `CreateProcessW`: browser child processes are forced back onto the
  hidden desktop, and software rendering is forced.

### Known limitation

There is no embedded hook DLL. A separate DLL artifact cannot be built by
this tree, and an unsigned reflective DLL would add detection surface.
The hooks install IN-PROCESS. The supported flow is:

1. Inject or migrate the agent into the browser process with the
   existing injection paths (`proc:inject`, `migrate:*`).
2. Task `hvnc:hook_install <config>`.

Guardrail: install refuses unless the current process image is a
configured browser target, unless the operator sets `force=true`. The
decoder fails closed: an instruction shape it does not know means "do not
hook", never "guess". Hooks on prologues with RIP-relative or relative
branch instructions inside the stolen window are refused.

The default path (profile cloning at launch, above) needs no injection
and no hooks. Use hooks when the browser must attach to live-profile
files that cloning does not cover.

## Commands (agent)

- `hvnc:start <b64 config>` - start the session and seed apps
- `hvnc:stop` - stop, kill seeded processes, close the desktop
- `hvnc:status` - state, desktop name, frame counter, rect
- `hvnc:input <b64 event>` - one input event
- `hvnc:rect x y w h` - change the view rectangle
- `hvnc:clip get` / `hvnc:clip set <b64>` - clipboard read/write
- `hvnc:exec <b64 cmdline>` - launch an extra app on the hidden desktop
- `hvnc:hook_install <b64 config>` / `hvnc:hook_remove` - API hooks

## REST API

All routes sit behind the standard API-key auth. Mutating routes reject
the viewer role and write audit rows.

- `POST /api/sessions/:id/hvnc/start`
- `POST /api/sessions/:id/hvnc/stop`
- `GET  /api/sessions/:id/hvnc/status`
- `GET  /api/sessions/:id/hvnc/stream?subscribe=1` - chunked MJPEG;
  without `subscribe`, the newest frame as a single JPEG
- `POST /api/sessions/:id/hvnc/input` - positional JSON event
- `GET  /api/sessions/:id/hvnc/clipboard` - last synced clipboard
- `POST /api/sessions/:id/hvnc/clipboard` - set hidden clipboard
- `POST /api/sessions/:id/hvnc/rect` - change the view rectangle

## Limits and safety

- Rate: every input event is one signed session command. The panel sends
  mouse moves at most once per 40 ms. Scripts must do the same.
- Session 0: a service agent has no interactive window station;
  CreateDesktopW works there but the desktop renders nothing useful.
  Run the agent in the interactive session.
- Stop kills only the seeded processes. Apps started with `hvnc:exec`
  are the operator's responsibility.
- Frames drop when the C2 channel is full; the worker never blocks on
  the network.
- Visible-desktop VNC mode is intentionally NOT part of this feature.
  Live screen streaming of the visible desktop belongs to A1.

## Verification

Host-side unit tests cover the protocol, state machine, redirect policy
and trampoline planner (`cargo test hvnc`). Real-desktop behavior needs a
Windows target; see `tests/manual/a2-hvnc.md` for the checklist.
