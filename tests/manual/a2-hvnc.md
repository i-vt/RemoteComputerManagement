# HVNC manual verification checklist (A2)

Run on a real Windows target with a live agent session. The pure protocol
and policy code is unit tested on the build host; this list covers the
parts that need a real desktop, real browsers and real input.

## Preconditions

- [ ] Agent built for Windows (x86_64-pc-windows-gnu) with the branch
- [ ] Interactive Windows session (not session 0 / service) for the agent
- [ ] Operator logged into the panel, API key working

## Desktop lifecycle

- [ ] `hvnc:start` via panel (or `hvnc:start` in the terminal) returns
      "HVNC session started on hidden desktop <name>"
- [ ] `hvnc:status` shows `running`, the desktop name, frame counter
- [ ] Server console prints `[HVNC] Session N started ...`
- [ ] The hidden desktop is NOT visible to the user (no flash, no switch)
- [ ] `hvnc:stop` stops the stream, kills seeded processes, status=idle
- [ ] Double `hvnc:start` is refused; `hvnc:stop` when idle errors cleanly
- [ ] Agent on Linux/macOS: every hvnc command replies
      "HVNC is Windows-only"

## Seeding

- [ ] explorer.exe runs on the hidden desktop (taskbar icons NOT visible
      on the user desktop)
- [ ] Chrome (checked in the panel) launches with
      `--user-data-dir=...\ChromeHvncData`
- [ ] The hidden Chrome has the victim's cookies: open a site the victim
      is logged into in the visible browser; the hidden browser shows the
      same authenticated session
- [ ] Edge/Firefox when present resolve via App Paths and seed correctly
- [ ] Extra apps from the seed list editor launch on the hidden desktop
- [ ] `hvnc:exec <b64>` launches an ad-hoc app on the hidden desktop

## Viewer and input

- [ ] Panel HVNC page shows frames on the canvas within ~2 s of start
- [ ] Mouse click lands where the cursor is (coordinate mapping)
- [ ] Typing into the canvas types into the focused hidden-desktop window
- [ ] Wheel scrolls; right-click opens context menus
- [ ] On a high-DPI target (scale >100%) clicks still land correctly
      (Per-Monitor-V2; check the started-event detail `dpi` field)
- [ ] Apply view rect `0,0,640,400`: stream shows the top-left quarter;
      input still maps correctly

## Clipboard

- [ ] Copy text inside the hidden desktop: panel "Pull" shows it
- [ ] Panel "Push" sets the hidden clipboard; paste inside the hidden
      desktop shows the pushed text
- [ ] Clipboard of the VISIBLE desktop is never touched

## Auto-show

- [ ] With auto_show on, the Chrome window appears in the stream even
      though it spawns hidden (no manual SW_SHOW needed)

## Hooks (optional path)

- [ ] Inject/migrate the agent into chrome.exe (`proc:inject`), then
      `hvnc:hook_install <b64>`: replies "hooks installed: CreateFileW,
      CreateNamedPipeW, CreateProcessW"
- [ ] `hvnc:hook_install` from the normal agent process is REFUSED
      (guardrail) unless force=true
- [ ] With hooks installed, the hidden browser can open live-profile
      singleton paths (redirected to the clone)
- [ ] `hvnc:hook_remove` restores the original prologues

## API (curl)

- [ ] No X-API-KEY -> 401 on every /api/sessions/:id/hvnc/* route
- [ ] Viewer key -> 403 on start/stop/input/clipboard POST/rect
- [ ] `GET .../hvnc/stream?subscribe=1` streams multipart/x-mixed-replace
- [ ] `GET .../hvnc/stream` returns the latest frame as image/jpeg
