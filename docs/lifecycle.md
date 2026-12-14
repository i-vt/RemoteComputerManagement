# Agent Lifecycle & Self-Defense (A6)

Runtime configuration for the agent's lifecycle features. Every behavior
is driven by an `RCM_*` environment variable read ONCE at startup with
fail-fast validation: a malformed value aborts startup and names the
offending variable - nothing is silently clamped or defaulted.

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `RCM_SINGLE_INSTANCE` | `1` | Single-instance gate (named mutex on Windows, `flock` pidfile under `$TMPDIR` on Linux). A second instance of the same build exits quietly |
| `RCM_GATE_RETRY_WINDOW_MS` | `30000` | Total window in which gate acquisition is retried (covers a persistence relaunch racing a still-exiting previous instance) |
| `RCM_GATE_RETRY_INTERVAL_MS` | `2000` | Delay between gate attempts (must be `<=` the window) |
| `RCM_WATCHDOG` | `0` | Opt-in watchdog supervisor: a parent process respawns the agent when it dies unexpectedly (fork/waitpid on Linux, respawned child process on Windows) |
| `RCM_WATCHDOG_RESPAWN_MS` | `3000` | Delay before respawning a dead agent |
| `RCM_WATCHDOG_MAX_RESPAWNS` | `5` | Respawn budget; `0` = unlimited. A clean `exit(0)` (the `exit` command, `sys:die`, guardrail decoy) always stops supervision |
| `RCM_SELF_DELETE_ON_DETECTION` | `0` | Opt-in: when the anti-debug battery trips, delete the binary and exit instead of the decoy exit. Can also be baked at build time (compile environment) |
| `RCM_ANTI_DEBUG` | `0` | Run the anti-debug battery at startup (also on demand: `evasion:antidebug`) |
| `RCM_DORMANCY_UNTIL` | unset | Unix timestamp: no C2 contact until then (env-armed dormancy) |
| `RCM_DORMANCY_WAKE_FILE` | unset | File path whose appearance ends a dormancy early |
| `RCM_DAEMONIZE` | `0` | Linux only: double-fork + setsid + stdio detach at startup |

Boolean values accept `1/0`, `true/false`, `yes/no`, `on/off`
(case-insensitive); anything else is a startup error.

## Single-instance gate

The gate name derives from the build id, so two DIFFERENT builds on one
host coexist while two copies of the SAME build never run together. The
retry window exists for the persistence-relaunch race: at boot the Run
key / task / service may fire while the previous instance is still
exiting; instead of giving up, the new instance retries within the
window.

## Watchdog supervisor

Runs BEFORE the tokio runtime (client.rs bootstrap): the supervisor
forks/spawns the real agent as a child marked `RCM_WATCHDOG_CHILD=1` (a
supervised child never starts its own supervisor) and waits. Non-zero
exit / signal death -> respawn (bounded by the budget); clean exit(0) ->
supervision stops deliberately, so the `exit` command and `sys:die`
still work.

## Dormancy

`dormancy:sleep <spec>` arms a deadline; while dormant the agent makes NO
network connections - it sleeps in <=60 s chunks, checking the deadline,
the wake file, and the kill date each chunk. Wake sources: deadline
expiry, wake file appearance, process restart. A `dormancy:wake` command
can only clear a dormancy that has not parked the loop yet - a parked
agent does not poll, by design. Hibernation mode is unaffected
protocol-wise; dormancy only delays the next check-in.

## Elevation

- `elevate:uac <cmdline>` - fodhelper ms-settings hijack chain (Windows
  10+, medium-integrity user, no credentials). The HKCU hijack key is
  always removed afterwards. Blocked up front when UAC is set to "Always
  notify" (ConsentPromptBehaviorAdmin=2). The elevation outcome is not
  observable from medium IL - success shows up as a new elevated session.
- `elevate:token <pid> <cmdline>` - duplicate the primary token of a
  target process and spawn with it; requires an elevated/SYSTEM context.
- `elevate:runas <user> <pass> <cmdline>` - `CreateProcessWithLogonW`
  fallback with explicit credentials.
- `elevate:auto <cmdline>` - decision: already elevated -> no-op note;
  SYSTEM -> told to use `elevate:token` with an explicit pid; plain user
  on Windows -> fodhelper chain; non-Windows -> honest error.

## Daemonize (Linux)

Classic double-fork: first child `setsid()`, second fork guarantees no
controlling terminal, `chdir("/")`, stdio rebound to `/dev/null`. Runs
pre-runtime (forking a live multi-threaded tokio runtime is not
survivable); the parent exits via `_exit` so no destructors run in a
half-cloned process.
