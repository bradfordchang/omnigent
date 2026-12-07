# Rex terminal backend: status and gaps

Omnigent runs each managed terminal in a private tmux server. This branch adds
Rex as a second backend. Rex is a terminal multiplexer whose daemon owns each
program's pseudo-terminal and serves a WebSocket API, so no tmux client or
second terminal emulator sits between the program and the viewer.

tmux stays the default and takes the same code paths as before. Everything
below was measured on macOS with Rex 1.0.1 (API revision 31) and tmux 3.8.

## Selecting the backend

| Variable | Meaning |
| --- | --- |
| `OMNIGENT_TERMINAL_BACKEND` | `tmux` (default) or `rex`. Read when a terminal is created, and by readiness and the doctor check. Any other value is a configuration error. |
| `OMNIGENT_REX_SERVER` | A `unix:///path` endpoint. Without it, omnigent uses the Rex server's default socket for the platform, so terminals appear in the Rex app. |

A terminal keeps the backend it was created with. Set the variables where the
host starts. The host forwards both to each runner, which is the process that
creates terminals. A server that runs sessions without a host reads them
itself. In Rex mode readiness requires a reachable Rex server at API revision
31 and does not require tmux.

## How it works

- One Rex session per terminal, labelled `omnigent/<terminal>:<session key>`,
  with one window and one block.
- A Rex-backed terminal carries the path of an address file,
  `<private dir>/rex/rex-address.json`, wherever a tmux terminal carries its
  socket path. The basename names the backend, so `tmux.json` and the
  `tmux_socket` and `tmux_target` resource fields did not change.
- `omnigent/terminals/rex/terminal.py` holds the typed operations and is the
  only module that names a Rex API method for terminal work.
- `RexTerminalInstance` overrides each `TerminalInstance` method that drives
  tmux. Its tmux funnels raise, and a test fails when the base class gains a
  tmux call without a Rex override.
- The harness bridges keep their tmux calls. Each call site goes through
  `run_multiplexer` or `spawn_multiplexer`, which hand a Rex address to
  `omnigent/terminals/rex/tmux_adapter.py`. The adapter is temporary: delete it
  once the bridges call the typed operations.
- The web terminal and the attach viewer each hold their own connection to
  Rex, paint a seed, then stream live output.
- A launch goes through a small trampoline that applies the exact environment,
  because a Rex block starts from the Rex server's environment.
- After a Rex server restart, Rex restores a session with a login shell in
  place of the program. Every operation checks the server's instance ID first
  and treats a changed one as a terminal that is gone, so nothing is typed
  into that shell.

## What was verified

| Area | Evidence |
| --- | --- |
| Launch, input, screen reads, exit status, resize, close | Tests against a throwaway Rex server, with key bytes and pastes compared against real tmux |
| `TerminalInstance` and the `sys_terminal` tool | The tool round trip passes in Rex mode. The existing terminal tests, written for tmux, were run in Rex mode: 33 failed. One was a real gap, now fixed. 19 assert tmux-only details, 4 needed the clipboard helper added later, and 10 fail in tmux mode too |
| Web terminal | A view opened at 50 random moments during repaints matched the real screen in 350 of 350 cases over seven runs |
| Harness bridges | Every tmux command form in the bridge sources runs against tmux and Rex over the same scripted program |
| Attach from a plain terminal | Pseudo-terminal tests of the viewer, and all twelve native CLIs build its command |
| Sandbox | On macOS seatbelt, a sandboxed pane cannot reach the Rex socket or write the address file |
| Real sessions | Claude and Codex: start, prompt and reply, status, web terminal, interrupt, attach, stop, and orphan reap all pass |

In tmux mode, 8,523 terminal, bridge, native harness, and readiness tests give
the same totals at the branch's base and at its head: 8,441 passed, 72 failed.
Two tests flipped in opposite directions between the runs, and both pass alone.

## Not verified

- Cursor, OpenCode, Pi, and Goose sessions. On the test machine the CLIs were
  not signed in or were outside the versions omnigent supports, in both modes.
- Devin, Kimi, Kiro, Hermes, Qwen, and Antigravity sessions. Their CLIs were
  not installed. Their bridges are covered by the differential test only.
- Approval prompts in a real session. Neither harness raised one.
- Linux. The default socket path there comes from the Rex documentation, and
  the bwrap sandbox rules hold by construction but were not run.
- The Rex app attached to the same server. Tests used a private server, so
  size ownership with the app was not exercised. A theme set on a block makes
  Rex answer default-color queries itself, and it is unknown whether the app
  sets one, in which case a browser view would answer those queries a second
  time.
- Remote Rex servers and Windows.

## Gaps and differences from tmux

### Missing in Rex mode

- **Cost approval popup.** No native popup. The web approval card handles it.
- **Status line.** The conversation link becomes the Rex window label and does
  not show inside the terminal.
- **Per-terminal scrollback size.** Rex decides how much history to keep.
- **Copy mode.** The attach viewer puts history into the user's own scrollback.
- **Activity clocks.** Rex reports no time of last keypress or last output. The
  pane reaper relies on the idle watcher's screen comparison and cannot see
  keys that leave the screen unchanged.
- **Default-color queries** (OSC 10, 11, 12) get no answer in the attach
  viewer. In the web terminal the browser answers them with its own theme.
- **Images** sent with the kitty graphics protocol do not show in the attach
  viewer.
- **Selections made in the Rex app** are not forwarded to a browser's
  clipboard. tmux forwards a copy-mode selection.

### Different behavior

- **Size ownership.** Rex ignores a resize while another client owns the block.
  The web terminal and the attach viewer claim the block when they resize. If
  another client holds a short terminal, Claude's temporary 24-row resize is
  refused and the message waits and retries.
- **Keys.** Home and End send `ESC[H` and `ESC[F`; tmux sends `ESC[1~` and
  `ESC[4~`. The Cursor bridge sends End to clear its composer. Rex honors the
  kitty keyboard protocol when a program enables it, and tmux 3.8 does not.
  tmux key names with no Rex mapping (keypad, mouse, hex) are typed as text.
- **Input encoding.** Input that is not valid UTF-8 reaches the program as
  U+FFFD. A browser always sends UTF-8.
- **Paste.** A bracketed paste is one message, capped near 1 MiB. Control
  characters in a paste are replaced with spaces; tmux 3.8 writes them in
  caret form.
- **Clipboard.** Rex accepts an OSC 52 copy from any program. The 1 MiB cap
  holds for browser views, not for the attach viewer or the Rex app. `pbcopy`
  run by a process with no controlling terminal fails. Paste buffers live in
  the bridge process that loaded them.
- **Screen reads.** After a clear, Rex drops the rows that were on screen from
  scrollback. A full-history read on the alternate screen returns only the
  alternate screen.
- **Program status.** A clear sent by another app removes the harness's status.
  After a lost connection the status keeps its last value until the follower
  reconnects and reads it again.
- **Attach viewer exit.** The program's last screen stays on the user's main
  screen, where tmux restores the earlier one. A Rex server that stops ends
  the viewer with status 0, where `tmux kill-server` gives 1.
- **Session list.** Each terminal is its own Rex session, and anyone using the
  Rex app can type into, split, or close a managed terminal.
- **Query probe.** Once per Rex build per process, a session labelled
  `omnigent/terminal-query-probe` exists for about 0.15 s.

### Slower

| Step | Rex | tmux |
| --- | --- | --- |
| Launch to first output | 69 ms | 41 ms |
| Web terminal attach to first bytes | 45 ms | 33 ms |
| Attach viewer first paint | 382 ms | 173 ms |

A single operation takes about 1 ms in Rex and about 10 ms as a tmux process.

### Security

- The sandbox denies only the Rex server's Unix socket. A Rex server that also
  listens on TCP or a tailnet is reachable by a sandboxed pane with network
  access.
- Closing a terminal while the Rex server is down cannot destroy its session.
  A server that restores sessions brings it back as a login shell. The orphan
  sweep keeps the terminal's directory until a server answers.
- A session created by a `session.create` whose response was lost has no
  address file and is not swept.
- Panes are children of the Rex daemon, so on macOS they get its privacy
  grants and not those of the user's terminal app.
- On a shared server the pid-reuse check in shell inspection is weaker. It
  answers unknown when the pane's pid changed around the process snapshot.
- If a spec makes the parent of a terminal's private directory writable, a
  sandboxed pane can rename that directory. A tmux socket has the same
  exposure.

### Unchanged and tmux-only

The REPL's and `pane-split`'s use of the user's own tmux, and the Codex process
registry's default-socket sessions.

## Tests

```bash
uv run --no-sync pytest tests/terminals/rex tests/util/test_multiplexer.py \
	tests/dev/test_multiplexer_dispatch.py
```

The Rex tests start their own throwaway server and skip when no `rex` binary
is found. Run them without `pytest-xdist`: under `-n 8` the stream, web bridge,
and instance tests have flaked.
