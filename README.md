# cs2afk3 — Rust rewrite (final)

Accept CS2 match prompts from your phone over your own Wi-Fi. One static binary,
Windows-only runtime, no injection and no game-memory access: it samples the
foreground CS2 window's client area, detects the green Accept button, and turns
a phone tap into a single OS-level mouse click after a fresh recheck.

```
phone (SPA + SSE)  --HTTPS TLS1.3-->  cs2afk3.exe  --GDI BitBlt + SendInput/mouse_event-->  CS2
                     ^                    |
                     +---- alert/ack ----+
```

## Status

- **v1.0.0** — Rust rewrite; 6 tests pass (detection heuristics, gate state
  machine, and a full HTTP/SSE e2e: enroll -> alert -> accept -> exactly one
  click), `clippy -D warnings` clean, release binary ~1.8 MB (macOS dev build).
- The Win32 capture/click backend is compiled and exercised by CI on
  `windows-latest`; on the macOS dev machine it is stubbed (`unavailable`) and
  tests use a fake backend.
- Verified against cs2afk-1 parity: 20 px target tolerance, stricter button
  shape/size/centering filters, `IsIconic`/min-size capture bounds, `GetDIBits`
  on the memory DC.

## Build (Windows)

Requirements: Rust stable (MSVC toolchain), Windows 10/11 x64.

```powershell
git clone <this repo> && cd cs2afk3
cargo build --release
# -> target\release\cs2afk3.exe
```

GitHub Actions produces release archives on `v*` tags (`.github/workflows/release.yml`).

## Run

```powershell
cs2afk3.exe            # start server + detector; prints QR + pairing code
cs2afk3.exe status     # fingerprint, devices, pairing code, config
cs2afk3.exe calibrate   # save the current Accept button as a template
cs2afk3.exe reset-key   # rotate the TLS identity (restart to serve it)
cs2afk3.exe autostart enable|disable   # HKCU Run key (no admin)
```

1. Run `cs2afk3.exe` (approve UAC only if you want the elevated variant; normal
   operation is non-elevated and works when CS2 is not elevated).
2. Open the printed `https://<lan-ip>:8777/#<code>` URL on your phone (or scan
   the terminal QR), or run `cs2afk3.exe enroll` to rotate the pairing code
   and re-print the QR.
3. Tap **Enroll** with the pairing code (single use, 10 min TTL). The phone
   gets a bearer token stored in its browser.
4. Tap **Enable alerts** (first tap unlocks audio) and keep the page visible.
5. When the match-accept dialog appears, the phone alerts. Tap **ACCEPT MATCH**;
   the PC re-checks the frame and clicks once. **Disconnect/ack** clears a stale alert.

State lives in `%APPDATA%\cs2afk3\` (`config.toml`, `identity/tls.crt|key`,
`devices.json`, `pairing.json`, `template.json`, `logs/events.jsonl`).

## Security model

- **TLS 1.3 only** (rustls), persistent per-install identity (EC P-256 self-signed,
  SAN `localhost` + LAN IP); fingerprint printed for verification.
- **Enrollment**: single-use 10-min pairing code -> per-device 32-byte bearer
  token; tokens stored SHA-256-hashed; `reset-key` / `enroll` rotate.
- **Auth**: `Authorization: Bearer` header (no cookies -> no CSRF), constant-time
  compare, 10 failed attempts/min/IP -> 60 s lockout, audited.
- **SSE tickets**: one-time, 60 s, IP-bound.
- Hardening: request body cap, strict paths, `no-store`/`nosniff`/`no-referrer`,
  no CORS; LAN-only by design (firewall: allow only private networks).
- **Privacy**: screen samples stay in memory, never saved or uploaded; audit log
  records enroll/auth-fail/alert/accept/ack events only.
- Optional outbound webhook (Telegram/Discord/ntfy) is off by default.

## Detection & alerts

- Capture: GDI BitBlt of the foreground CS2 client area (per-monitor DPI aware,
  skips minimized windows, 400x300..10000 px bounds). DXGI Desktop Duplication
  is the documented upgrade path for dirty-rect-only updates.
- Detection: green mask (ported band) + connected components + cs2afk-1-style
  shape/size/centering filters (width 10-75%, height 2-22%, ratio 2-12,
  fill >= 0.68, center within 16% of screen center); optional calibrated
  template (`calibrate`) confirms/repositions.
- Gate: 2 stable observations to arm (20 px tolerance), pre-click recheck with a
  fresh frame (same window/title/rect within 20 px, TTL default 60 s), exactly
  one click per event, consumed until 2 absences, TTL expiry.
- Alerts: SSE push (no polling) to all enrolled devices, per-device ack, desktop
  banner + Web Audio beep (after first tap), Notification API, vibration, Wake
  Lock; phone SPA is embedded and single-file.

## Tests & verification

```powershell
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

Coverage: synthetic-frame detection (finds, ignores non-green, ignores tiny
specks), gate arm/disarm/consume/other-window, and an end-to-end HTTP/SSE test
with a fake backend (enroll, auth 401/409, alert delivery, single click, duplicate
reject). The Windows backend and tray-free build are compiled by CI on
`windows-latest`.

## Known gaps / deferred

- GDI BitBlt, not DXGI (dirty-rect-only capture) — higher idle CPU than the
  documented target, still far below the Python runtime.
- `mouse_event` instead of `SendInput` for the synthetic click (works; SendInput
  is the preferred upgrade).
- No system-tray integration, no single-instance guard (use Task Scheduler/Startup
  manually; `autostart` writes the HKCU Run key).
- Webhook client is compile-checked and unit-simple but not end-to-end exercised
  here; the Windows backend runs on Windows (CI), not on this macOS dev box.
- Config/state format is new — not compatible with cs2afk/cs2afk-1 (fresh setup).

## License

MIT — see `LICENSE`.