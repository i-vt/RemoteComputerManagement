# A1 Interactive Access - Manual Test Checklist

Automated coverage lives in `src/agent/pty.rs`, `src/agent/stream.rs`,
`src/agent/input.rs`, `src/server/interactive.rs`,
`src/api/routes/interactive.rs` (module tests) and
`tests/test_a1_interactive.rs` (hub wiring + route auth/validation).
The end-to-end paths below need a live stack and a Windows target.

## PTY shell (Windows agent)

- [ ] Build agent for Windows (msvc or gnu), run on a Windows 10 1809+ host.
- [ ] Panel > Remote: pick the session, shell=powershell, Open PTY.
      A terminal tab appears and shows a `PS ...>` prompt within ~2s.
- [ ] Type `whoami`, Enter: output renders. `cd C:\` then `pwd`: cwd
      persists (unlike the one-shot shell).
- [ ] Run a full-screen-ish/TTY program: `cmd` inside the session,
      `ssh` prompting for a password, or `more.com`: interactive input works.
- [ ] Resize the browser window: server receives `shell:pty_resize`,
      `mode con` in the PTY reflects new dimensions.
- [ ] Open a second PTY with shell=cmd: tabs switch, sessions are
      independent. `shell:pty_list` shows both.
- [ ] Close a tab: agent process is gone on target (`tasklist`), panel
      pty list shows it removed.
- [ ] In the PTY run `exit`: panel shows `[process exited: 0]` and the
      tab is marked exited.
- [ ] Pre-1809 Windows (no ConPTY): open still succeeds via the raw-pipe
      fallback; line-oriented commands work (no resize, no full-screen).

## PTY error paths

- [ ] Linux/macOS agent: Open PTY returns a clear error
      ("requires a Windows agent (ConPTY)") in the panel alert.
- [ ] Viewer role: all POST buttons return 403 (open/write/resize/close,
      stream start/stop, input).

## Screen streaming (Windows agent)

- [ ] Panel > Remote > Screen: Start with fps=5 quality=60. The desktop
      appears in the canvas; the mouse cursor is visible and tracks.
- [ ] Move a window on the target: only the affected region updates
      (delta tiles; watch Network tab: STREAM_FRAME once, then
      STREAM_DELTA chunks).
- [ ] Idle desktop: no frame traffic except the ~5s full-frame heartbeat.
- [ ] Click/type in the canvas: input lands on the target at the right
      position (absolute virtual-desktop scaling; verify on the primary
      monitor and, if available, a second monitor via monitor index).
- [ ] Right-click, middle click, wheel scroll: context menu, middle
      click, scrolling all work.
- [ ] Stop: stream ends, agent thread exits (no CPU use), STREAM_END
      reaches the panel.
- [ ] Two streams on one session, then a fifth: rejected with
      "stream limit reached".

## Screen streaming (Linux agent)

- [ ] X11 session: stream works through the screenshots-crate path.
- [ ] Wayland/musl static build: stream:start returns the documented
      error (no X11/GDI capture in static musl builds, same limit as the
      one-shot screenshot feature).

## Rhai scripting

- [ ] In an extension: `internal_send_input("{\"t\":\"key\",\"vk\":13,\"down\":true}")`
      returns "ok" on Windows, "error: ..." elsewhere.
- [ ] `internal_type_text("hello")` types into the focused window.
- [ ] `internal_mouse_click(0.5, 0.5, "left")` clicks screen center.
- [ ] `internal_key_press(0x5b)` opens/closes the Start menu.

## Server hardening

- [ ] `strings` audit (`tools/string_audit.sh`) passes on the release
      agent binary (wire prefixes and command names are aes_str-encrypted).
- [ ] Disconnect the agent mid-stream: panel streams end (channels close);
      hub entries are dropped with the session.
- [ ] API fuzz: `shell`/`id` fields containing `|`, spaces or >64 chars
      are rejected 400 before any agent command is built.
