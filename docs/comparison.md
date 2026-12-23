# cs2afk vs cs2afk-1 vs cs2afk2 vs cs2afk3 — evaluation & final build notes

## Repos compared

| | cs2afk (v1.0.0) | cs2afk-1 (v2.0.0) | cs2afk2 (Rust rewrite, intermediate) | cs2afk3 (final, v1.0.0) |
| --- | --- | --- | --- | --- |
| Language | Python 3 (stdlib) | Python 3.11+ (stdlib + qrcode/cryptography/pystray/Pillow) | Rust (single binary) | Rust (single binary) |
| Shape | single file `cs2afk.py` | `cs2afk.py` + `windows_capture.py` + `local_tls.py` + tests + CI + Inno installer | same architecture as cs2afk-1, ported to Rust | cs2afk2 + parity/quality fixes + CI/release/installer/docs |
| Detection | fixed normalized coordinate from `config.json`, scaled to live resolution; `--dry-run` | foreground-window probe: green-rect connected components (downsampled `step`), shape/size/centering filters, `WindowFromPoint`/`GetAncestor` ownership check, `IsIconic`, min-size bounds | same detection (ported) + optional calibrated template; cs2afk-1 filters ported in cs2afk3 | + 20 px target tolerance (cs2afk-1 parity), stricter filters, `GetDIBits` on the memory DC |
| Gate | none (click on tap) | `VisualGate`: 2 confirmations, `absent_samples`, `consumed`, `MAX_SAMPLE_AGE` 2.5 s, `MIN_SAMPLE_INTERVAL` 0.75 | same gate | same |
| Transport | plain HTTP, no auth | HTTPS with ephemeral self-signed EC cert per start + per-start key in URL hash | TLS 1.3, persistent per-install identity, enrollment pairing -> per-device hashed bearer tokens, SSE (no polling), rate limit, audit log | same |
| Alerts | polling page, beep/notify/vibrate | SPA with arm/disarm, notifications, sounds, QR + tray | SSE push, embedded SPA, audio/notify/vibrate/wake lock, ack, optional webhook | same |
| Persistence | `config.json` next to script | in-memory + per-start key; no device registry | `%APPDATA%\cs2afk2`: TOML config, identity, devices.json, pairing.json, template.json, rotated JSONL audit | `%APPDATA%\cs2afk3` (same scheme) |
| Click | `mouse_event` | `SendInput` | `mouse_event` (verified signature) | `mouse_event` (known gap: SendInput preferred) |
| Footprint | Python runtime + interpreter | PyInstaller onefile (~tens of MB) | ~1.8 MB release (LTO/strip/abort) | same |
| Tests | `test_cs2afk.py` (synthetic frames + fake mouse) | `test_cs2afk.py` (synthetic frames + fake mouse), CI smoke tests | 6 tests incl. full HTTP/SSE e2e with fake backend | same, plus CI on Windows that compiles the Win32 backend |

## What the evaluation found

- **cs2afk (v1.0.0)** is a minimal fixed-coordinate clicker: zero dependencies,
  easy to run, but no detection, no auth/TLS (any LAN device can click), and
  coordinate calibration is manual and resolution-fraction based.
- **cs2afk-1 (v2.0.0)** is the mature Python design: real detection with a
  VisualGate (confirm/absorb/consume), ownership-checked clicks, ephemeral TLS
  + per-start key, tray/calibrate UX, installer and CI. Its weak points: Python
  runtime footprint, per-start TLS TOFU (re-trust every start), no persistent
  device identity, polling-based alerts, and no audit log/registry of devices.
- **cs2afk2** implemented the rewrite plan in Rust: persistent TLS identity,
  single-use enrollment -> hashed device tokens, SSE push, audit log, TOML/JSON
  persistence, template calibration, CLI subcommands, 6 tests (incl. e2e), and a
  ~1.8 MB release binary. Build/test fixes needed along the way: e2e never
  started the game loop, `rustls-pki-types` imports, rustls 0.23 builder chain,
  `rustls-native-certs` `certs` field, webhook arg borrowing, clippy cleanups
  (`while let`/straight-line serving, `is_some_and`, let-else), and the
  `GetDIBits` DC fix (memory DC that owns the bitmap).
- **cs2afk3** is the final: cs2afk2 plus cs2afk-1 parity work (20 px tolerance,
  cs2afk-1 shape/size/centering filters, `IsIconic`/min-size bounds, memory-DC
  `GetDIBits`), version/rename to 1.0.0, CI (ubuntu + windows: test + clippy
  `-D warnings`; windows compiles the Win32 backend), release workflow
  (zip + checksum + GitHub release on tags), Inno installer script, MIT license,
  and this documentation.

## Deliberate non-changes

- No game injection/memory access (pixel + input only).
- Windows-only runtime (developed/tested on macOS arm64 with a stub backend and
  fake-backend tests; Windows paths compile in CI).
- LAN-first; the only egress is the optional webhook.
- Deferred: DXGI capture, system tray, single-instance guard, SendInput, end-to-end
  webhook test — listed in `README.md` and `docs/rewrite-plan.md`.