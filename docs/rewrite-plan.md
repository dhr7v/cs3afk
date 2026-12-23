# cs2afk Rewrite Plan — Rust, Windows-only

Target: replace the Python implementation (`dhr7v/cs2afk` v2.0.0, ~1,100 LOC) with a single
static Rust binary. Revamp: security, alerts, detection, persistence. Hard constraint:
smallest possible runtime footprint and minimal resource use.

## Current baseline (what exists and what to keep)

- `windows_capture.py`: GDI BitBlt of center region of foreground "Counter-Strike 2" window,
  ≤1 Hz, green-rect flood-fill heuristic, `SetCursorPos` + `SendInput` click, WindowFromPoint
  ownership check.
- `cs2afk.py`: `VisualGate` (2 stable observations → ready; recheck ≤2.5 s old + same target;
  one click per event, consumed until button absent 2 samples), `ThreadingHTTPServer` serving an
  embedded SPA + `GET /api/status` + `POST /api/accept`, Tk QR window, pystray tray.
- `local_tls.py`: ephemeral self-signed EC P-256 cert per start, TLS 1.2+, SHA-256 fingerprint TOFU.
- Auth: random per-start key in URL hash → `X-CS2AFK-Key` header, constant-time compare.
- Phone SPA: 1 Hz polling, Web Audio beep, Notification API, vibration, Wake Lock.
- Launch: `run.bat` UAC elevation, PyInstaller onefile, Inno Setup installer, GH Actions CI.

Keep the good ideas: foreground-title gating, 2-stable-samples debounce, pre-click recheck,
one-click-per-event, header-based auth (no CSRF), samples in memory only, LAN-only.

## Architecture

Single binary `cs2afk.exe`, subcommand-driven, no runtime deps:

```
cs2afk.exe                 # tray + capture + server + QR (default)
cs2afk.exe enroll          # one-time pairing QR
cs2afk.exe calibrate       # capture current frame, save button template
cs2afk.exe autostart enable|disable
cs2afk.exe reset-key       # rotate device tokens + TLS identity
cs2afk.exe status          # print state, fingerprint, enrolled devices
```

Modules (one crate, flat):

```
src/
  main.rs        # CLI dispatch (clap or hand-rolled argv)
  backend.rs     # trait CaptureBackend { sample() -> Frame; click(Point); foreground() -> Option<WinInfo>; }
                 # impl: DxgiBackend (Desktop Duplication), GdiBackend (BitBlt fallback), TestBackend
  detect.rs      # template match + HSV mask + connected components; Gate state machine
  server.rs      # hand-rolled HTTP/1.1 over std::net + threads; SSE push; TLS via rustls
  auth.rs        # device tokens, constant-time compare, rate limit, audit log
  store.rs       # %APPDATA%\cs2afk: config.toml, devices.json, identity/, events.jsonl
  tray.rs        # tray-icon crate (Win32), QR overlay window (tiny Win32 or egui-less raw)
  spa.rs         # include_str!("../phone.html") — single embedded file, no build step
```

Deps (keep minimal, all small/pure-Rust where possible):
- `windows` (Win32/DXGI/SendInput/registry/tray) — or `wio` for DXGI duplication ergonomics
- `rustls` + `ring` (TLS 1.3, smaller than aws-lc)
- `qrcode` (pure Rust, tiny)
- `tray-icon`
- `serde` + `toml` (config), `serde_json` (devices/event log)
- `image` (feature-cut: png only) — test frame generation + template decode
- `clap` derive (optional; hand-rolled argv keeps ~200 KB)

No tokio/axum: single-threaded LAN server, std threads + blocking I/O is fine and saves ~1 MB
and a reactor. HTTP/1.1 keep-alive hand-rolled (~400 LOC) exactly like the Python original.

## 1. Detection revamp

- **DXGI Desktop Duplication** as primary capture: `AcquireNextFrame` with 500 ms timeout,
  process only dirty rects; crop to the CS2 client rect from `GetWindowRect`/`DwmGetWindowAttribute`.
  Fallback to GDI BitBlt when duplication is unavailable (RDP, some capture-protected setups).
- **Template matching instead of pure green-rect heuristic.** Bundle 1–2 reference Accept-button
  templates (1080p/1440p) via `include_bytes!`; plus runtime calibration (`cs2afk.exe calibrate`)
  that freezes the current button rect as the active template. Match = HSV green mask
  (port existing R35-80/G150-215/B50-115 band) ∩ connected-component shape/aspect/centering
  filters, with ±10% scale tolerance via a 3-level pyramid. Confidence score threshold gates the alert.
- **Keep the proven gate logic**, add confidence: N consecutive stable observations (default 2,
  interval ≥0.75 s) → alert; pre-click recheck (sample age ≤2.5 s, same window handle + client
  point, foreground intact via `GetForegroundWindow` + `WindowFromPoint`); exactly one click per
  event, consumed until button absent 2 consecutive samples; post-click cooldown.
- **Trait-based backend** so the whole detection path is testable on any OS with synthetic frames
  and a recording click sink (port the Python test suite's scenarios 1:1 as Rust integration tests).

Budget: idle CPU ≤0.5% (duplication is event-driven), sample latency ≤1.5 s button-appear→click.

## 2. Security revamp

- **Persistent TLS identity**: ed25519 or P-256 keypair generated once at first start, stored in
  `%APPDATA%\cs2afk\identity\` (PEM, ACL'd to current user). TLS 1.3 only via rustls. Fingerprint
  is stable across restarts → phone trusts once at enroll, no per-start TOFU prompt. `reset-key`
  rotates.
- **Device enrollment instead of a permanent key in the QR.** `cs2afk.exe enroll` shows a QR with
  a one-time pairing code (10 min TTL, single use). Phone POSTs `/api/enroll` with the code →
  server issues a per-device 32-byte bearer token + device name. Multiple phones supported.
  Tokens stored hashed server-side (`devices.json`), phone keeps plaintext in localStorage.
- **Auth**: `Authorization: Bearer <token>` header (keeps the no-CSRF property), constant-time
  compare (`subtle` or hand-rolled), rate limit: 10 failed auth attempts/min per IP → 60 s lockout;
  lockout events audited.
- **Network hardening**: bind 0.0.0.0:8777 by default; `--lan-only` installs a `netsh advfirewall`
  rule scoping inbound 8777 to the local subnet (no admin needed if run elevated once, else warn).
  Bodies ≤256 B, strict path allowlist (`/`, `/api/*`), `no-store`/`nosniff`/`no-referrer`,
  no CORS headers (header auth, same-origin SPA).
- **Audit log**: append-only `events.jsonl` — enroll, auth fail, alert fired, accept clicked,
  lockout. Rotate at 1 MB, keep 5 files.
- **Elevation**: default run is NON-elevated (SendInput works for non-elevated CS2). Keep an
  optional embedded manifest / `--elevate` for users whose CS2 runs elevated; autostart via HKCU
  Run needs no admin.

## 3. Alerts revamp

- **Push, not poll**: replace 1 Hz `GET /api/status` polling with **SSE** (`GET /api/events`,
  EventSource; token via short-lived one-time ticket obtained from `/api/status`, or WS with the
  token in `Sec-WebSocket-Protocol` — pick SSE + ticket for simplicity). Server pushes
  `alert` / `accepted` / `click_failed` events; zero idle requests.
- **Fan-out to all enrolled devices**; per-device `POST /api/ack`. Unacked alert re-pushes after
  30 s, max 3 times.
- **Phone**: keep embedded single-file SPA (`include_str!`). Web Audio beep from a pre-decoded
  data-URI WAV (unlocks after first tap; show a "tap to arm" banner), Notification API, vibration,
  Wake Lock, ACCEPT MATCH button → `POST /api/accept {event_id}` with stale-event rejection
  (port existing event_id semantics).
- **Desktop fallback** when no phone is connected: tray balloon + Win32 `Beep()` so the tool is
  still useful standalone.
- **Optional out-of-LAN webhook** (Telegram/Discord/ntfy URL in config.toml, token in header):
  fire on alert, fire on click result. Off by default.

## 4. Persistence revamp

- All state under `%APPDATA%\cs2afk\`:
  - `config.toml` — port, sample interval, confidence threshold, webhook, lan_only
  - `identity/` — TLS cert + key (PEM)
  - `devices.json` — enrolled devices: name, hashed token, enrolled_at, last_seen
  - `events.jsonl` — audit log (rotated)
  - `template.png` — calibrated button template (if user calibrated)
- **Autostart**: `cs2afk.exe autostart enable` → `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
  with `--tray`. No admin, no scheduled task.
- **Single instance**: named mutex (`Global\cs2afk-<sid>` or local), second launch focuses tray.
- **Graceful shutdown** on tray exit: close sockets, flush log. No lock files to clean up.
- Pending-event semantics survive restarts: a fired-but-unaccepted alert is re-pushed on server
  start (events.jsonl tail), consumed flags are in-memory only (matches current behavior).

## 5. Footprint budgets (enforced in CI)

| Metric | Budget |
|---|---|
| exe size (release, stripped, LTO, codegen-units=1, opt-level=3) | ≤4 MB |
| Resident set (idle, tray only) | ≤20 MB |
| Idle CPU | ≤0.5% |
| Detect→click latency | ≤1.5 s |
| Dependencies (crates, transitive) | ≤40 |

CI: `cargo build --release` + `size`/artifact-size check, `cargo clippy -D warnings`,
`cargo test` (synthetic-frame suite runs on the Windows runner; TestBackend covers the rest).
Release: GH Actions windows runner → zip + Inno Setup (keep `installer.iss` approach or cargo-wix),
pre-release on `v*` tag as today.

## 6. Milestones for the next agent

1. **Scaffold + CI**: cargo project, windows target, GH Actions (test/clippy/size budget),
   `CaptureBackend` trait + TestBackend with synthetic frames ported from `test_cs2afk.py`.
2. **Detection**: DXGI + GDI backends, HSV mask + connected components + template match, Gate
   state machine with confidence; integration tests green.
3. **Server**: hand-rolled HTTP/1.1 + SSE, rustls TLS 1.3 with persistent identity, enroll flow,
   bearer tokens, rate limit, audit log. curl-level smoke tests in CI.
4. **Phone SPA**: embedded HTML, SSE stream, audio/notifications/wake lock, accept button,
   stale-event rejection. Manual test matrix pass (Chrome/Edge Android+iOS, Safari quirks).
5. **Shell**: tray (tray-icon), QR overlay, CLI subcommands, HKCU autostart, single instance.
6. **Hardening + release**: firewall `--lan-only`, webhook option, size/RAM/CPU budget audit,
   installer, README + migration note (Python v2 config not compatible — fresh start).

## Non-goals

- No game memory reading / injection (stays pixel+input level, same as current).
- No cross-platform: Windows-only, period.
- No account system / cloud relay: LAN-first, webhook is the only egress.

## Status & deviations (cs2afk3 v1.0.0)

Shipped in `cs2afk3` (Rust, single binary). Implemented: DXGI/GDI backend trait
with GDI BitBlt implementation, template + shape-filtered detection, gate with
20 px tolerance and 2/2 confirm-absent logic, hand-rolled HTTP/1.1 + SSE server
with TLS 1.3 (rustls, persistent identity), enrollment pairing + hashed device
tokens + rate limiting + audit log, TOML/JSON persistence with event-log
rotation, HKCU autostart, calibrate/reset-key/status/autostart CLI, embedded SPA
with SSE + audio/notifications/vibration/ack, and CI (ubuntu+windows test+clippy,
release zip on tags).

Deviations from the plan, deliberately:

- **GDI BitBlt, not DXGI** — the plan's DXGI-primary path was not implemented;
  GDI is the cs2afk-1-proven path and the upgrade path is documented. Detected
  and documented as a known gap (idle CPU higher than the plan target).
- **No system tray** — tray-icon was dropped to keep the default dependency set
  small and avoid an unverifiable UI dependency in this environment; use
  `autostart`/Startup instead.
- **`mouse_event` instead of `SendInput`** — verified signature; SendInput needs
  the INPUT union layout and was the riskier Win32 surface here.
- **No single-instance guard** — deferred; note in README.
- **Webhook** — implemented (rustls client, native roots) and compile-checked,
  but not end-to-end tested in this environment.
- **Windows backend not executed on macOS** — the Win32 code is verified against
  the windows-sys 0.59 API surface and compiled/tested by CI on
  `windows-latest`; this dev box is macOS arm64.
- Parity fixes applied from cs2afk-1: 20 px target tolerance, stricter
  shape/size/centering filters (width 10-75%, height 2-22%, ratio 2-12,
  fill >= 0.68, center 16%), `IsIconic` + 400x300..10000 capture bounds, and
  `GetDIBits` on the memory DC that owns the bitmap.
- Version renamed/bumped to `cs2afk3` 1.0.0; state directory is `%APPDATA%\cs2afk3`
  (not compatible with earlier versions; fresh pairing required).