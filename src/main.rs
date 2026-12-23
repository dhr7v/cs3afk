//! cs2afk3 CLI.
//!
//!   cs2afk3 [run] [--port N] [--interval MS]   server + detector (default)
//!   cs2afk3 enroll [--port N]                  rotate pairing code, print QR, run
//!   cs2afk3 status                             show state, fingerprint, devices
//!   cs2afk3 calibrate                          save the current Accept button as template
//!   cs2afk3 reset-key                          rotate the TLS identity
//!   cs2afk3 autostart enable|disable            HKCU Run key (no admin)

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use cs2afk3::backend;
use cs2afk3::detect;
use cs2afk3::server::{self, App};
use cs2afk3::store::{self, Store, Template};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(|s| s.as_str()) {
        None | Some("run") => run(&args, false),
        Some("enroll") => run(&args, true),
        Some("status") => cmd_status(),
        Some("calibrate") => cmd_calibrate(),
        Some("reset-key") => cmd_reset_key(),
        Some("autostart") => cmd_autostart(&args),
        Some("--help") | Some("-h") | Some("help") => {
            print_help();
            Ok(())
        }
        Some(other) => {
            eprintln!("unknown command: {other}\n");
            print_help();
            std::process::exit(2);
        }
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn print_help() {
    println!(
        "cs2afk3 {VERSION} - accept CS2 match prompts from your phone over LAN

USAGE:
  cs2afk3 [run] [--port N] [--interval MS]   start server + detector (default)
  cs2afk3 enroll [--port N]                  rotate pairing code, print QR, run
  cs2afk3 status                             show state, fingerprint, devices
  cs2afk3 calibrate                          save current Accept button as template
  cs2afk3 reset-key                          rotate TLS identity (restart to serve it)
  cs2afk3 autostart enable|disable            HKCU Run key (no admin)

ENV:
  state lives in %APPDATA%\\cs2afk3 (or $XDG_DATA_HOME/cs2afk3 / ~/.local/share/cs2afk3)
"
    );
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn run(args: &[String], rotate_pairing: bool) -> Result<(), String> {
    let port = flag_value(args, "--port").and_then(|v| v.parse::<u16>().ok());
    let interval = flag_value(args, "--interval").and_then(|v| v.parse::<u64>().ok());

    let store = Arc::new(Store::load_or_init()?);
    let mut cfg = store.config().clone();
    let mut dirty = false;
    if let Some(p) = port {
        cfg.port = p;
        dirty = true;
    }
    if let Some(iv) = interval {
        cfg.sample_interval_ms = iv;
        dirty = true;
    }
    if dirty {
        let s = toml::to_string(&cfg).map_err(|e| e.to_string())?;
        std::fs::write(store.dir().join("config.toml"), s).map_err(|e| e.to_string())?;
    }

    let backend = backend::default_backend();
    let backend_name = backend.name();
    if backend_name == "unavailable" {
        eprintln!(
            "warning: no capture backend on this platform; server/enroll work, auto-accept will not"
        );
    }

    if rotate_pairing {
        store.rotate_pairing();
    } else {
        let (code, created) = store.pairing_state();
        let expired = code.is_empty() || store::now_ms().saturating_sub(created) > store::PAIRING_TTL_MS;
        if expired {
            store.rotate_pairing();
        }
    }

    let app = App::new(store.clone(), backend);
    app.start_loop();

    let (code, _) = store.pairing_state();
    let ip = store::lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
    let url = format!("https://{ip}:{}/#{code}", cfg.port);

    println!();
    println!("  cs2afk3 {VERSION}  (backend: {backend_name})");
    println!("  data dir:      {}", store.dir().display());
    println!("  fingerprint:   {}", store.fingerprint());
    println!("  phone URL:     {url}");
    println!("  pairing code:  {code} (single use, 10 min)");
    println!("  press Ctrl-C to stop");
    println!();
    print_qr(&url);

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.port);
    server::serve(app, addr, true)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn print_qr(text: &str) {
    let qr = match qrcode::QrCode::new(text) {
        Ok(q) => q,
        Err(e) => {
            eprintln!("qr error: {e}");
            return;
        }
    };
    let width = qr.width();
    let colors = qr.to_colors();
    let mut out = String::new();
    for y in 0..width {
        for x in 0..width {
            let dark = colors[y * width + x] == qrcode::Color::Dark;
            out.push_str(if dark { "██" } else { "  " });
        }
        out.push('\n');
    }
    println!("{out}");
}

fn cmd_status() -> Result<(), String> {
    let store = Store::load_or_init()?;
    let cfg = store.config();
    println!("data dir:       {}", store.dir().display());
    println!("version:        {VERSION}");
    println!("fingerprint:    {}", store.fingerprint());
    println!("devices:        {}", store.devices_len());
    println!("port:           {}", cfg.port);
    println!("expected title: {}", cfg.expected_title);
    println!("sample ms:      {}", cfg.sample_interval_ms);
    println!("alert ttl ms:   {}", cfg.alert_ttl_ms);
    println!("webhook:        {}", if cfg.webhook.is_some() { "configured" } else { "off" });
    let (code, created) = store.pairing_state();
    if code.is_empty() {
        println!("pairing:        none (rotate with: cs2afk3 enroll)");
    } else {
        let age_s = store::now_ms().saturating_sub(created) / 1000;
        println!("pairing:        {code} (age {age_s}s)");
    }
    Ok(())
}

fn cmd_calibrate() -> Result<(), String> {
    let store = Store::load_or_init()?;
    let backend = backend::default_backend();
    let frame = backend
        .capture()
        .ok_or("no frame captured (no foreground window or unsupported platform)")?;
    let rect = detect::find_button(&frame, None)
        .ok_or("no Accept button found in the current frame - put the CS2 window in the foreground and retry")?;
    let tpl = Template {
        width: frame.width,
        height: frame.height,
        x: rect.x,
        y: rect.y,
        w: rect.w,
        h: rect.h,
        bgra: frame.bgra.clone(),
    };
    store.save_template(&tpl);
    println!(
        "template saved: {}x{} at ({},{})",
        rect.w, rect.h, rect.x, rect.y
    );
    Ok(())
}

fn cmd_reset_key() -> Result<(), String> {
    let _store = Store::load_or_init()?;
    let (cert, key) = store::generate_identity()?;
    let dir = store::data_dir().join("identity");
    std::fs::write(dir.join("tls.crt"), &cert).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("tls.key"), &key).map_err(|e| e.to_string())?;
    println!("new TLS fingerprint: {}", store::sha256_hex(&cert));
    println!("restart cs2afk3 to serve the new certificate");
    Ok(())
}

fn cmd_autostart(args: &[String]) -> Result<(), String> {
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    match mode {
        "enable" => {
            let val = format!("\"{}\"", exe.display());
            let ok = std::process::Command::new("reg")
                .args(["add", key, "/v", "cs2afk3", "/t", "REG_SZ", "/d", &val, "/f"])
                .status()
                .map_err(|e| e.to_string())?
                .success();
            if ok {
                println!("autostart enabled (HKCU Run, no admin)");
            } else {
                return Err("reg add failed".into());
            }
        }
        "disable" => {
            let ok = std::process::Command::new("reg")
                .args(["delete", key, "/v", "cs2afk3", "/f"])
                .status()
                .map_err(|e| e.to_string())?
                .success();
            if ok {
                println!("autostart disabled");
            } else {
                return Err("reg delete failed".into());
            }
        }
        _ => return Err("usage: cs2afk3 autostart enable|disable".into()),
    }
    Ok(())
}