//! HTTP/1.1 + SSE server with TLS 1.3 (rustls).
//!
//! Routes:
//!   GET  /                  embedded phone SPA
//!   GET  /api/status        auth; state, fingerprint, active alert
//!   GET  /api/session       auth; one-time SSE ticket (60 s, single use)
//!   GET  /api/events?t=..   SSE stream of alert/accepted/click_failed/expired/acked
//!   POST /api/enroll        no auth; pairing code -> device token
//!   POST /api/accept         auth; recheck + click for an active alert
//!   POST /api/ack            auth; clear the active alert
//!
//! Hard-rolled on purpose: no tokio/axum, std threads + blocking I/O, ~400 LOC.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::mpsc::{channel, Receiver, Sender, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rand::RngCore;
use rustls::StreamOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::backend::Rect;
use crate::detect::{self, Gate};
use crate::store::{now_ms, sha256_hex, Store};
use crate::webhook;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------- App state

pub struct App {
    store: Arc<Store>,
    backend: Box<dyn crate::backend::Backend>,
    gate: Mutex<Gate>,
    bus: Bus,
    tickets: Mutex<HashMap<String, (IpAddr, u64)>>,
    fails: Mutex<HashMap<IpAddr, FailState>>,
}

struct FailState {
    fails: u32,
    locked_until: u64,
}

impl App {
    pub fn new(store: Arc<Store>, backend: Box<dyn crate::backend::Backend>) -> Arc<App> {
        let gate = Gate::new(store.config().expected_title.clone());
        Arc::new(App {
            store,
            backend,
            gate: Mutex::new(gate),
            bus: Bus::new(),
            tickets: Mutex::new(HashMap::new()),
            fails: Mutex::new(HashMap::new()),
        })
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn backend(&self) -> &dyn crate::backend::Backend {
        self.backend.as_ref()
    }

    pub fn gate(&self) -> MutexGuard<'_, Gate> {
        self.gate.lock().unwrap()
    }

    pub fn bus(&self) -> &Bus {
        &self.bus
    }

    /// Spawn the detect -> alert -> click loop (idempotent per process).
    pub fn start_loop(self: &Arc<Self>) {
        let app = Arc::clone(self);
        std::thread::spawn(move || game_loop(&app));
    }
}

pub struct Bus {
    subs: Mutex<Vec<Sender<String>>>,
}

impl Bus {
    fn new() -> Self {
        Bus {
            subs: Mutex::new(Vec::new()),
        }
    }

    fn subscribe(&self) -> Receiver<String> {
        let (tx, rx) = channel();
        self.subs.lock().unwrap().push(tx);
        rx
    }

    fn publish(&self, event: &str, data: Value) {
        let msg = format!("event: {event}\ndata: {data}\n\n");
        let mut subs = self.subs.lock().unwrap();
        subs.retain(|tx| tx.send(msg.clone()).is_ok());
    }
}

// ---------------------------------------------------------------- Game loop

fn game_loop(app: &Arc<App>) {
    let interval = Duration::from_millis(app.store.config().sample_interval_ms.max(100));
    let ttl = app.store.config().alert_ttl_ms;
    loop {
        std::thread::sleep(interval);
        let now = now_ms();
        let template = app.store.template().clone();
        let frame = app.backend.capture();
        let rect = frame
            .as_ref()
            .and_then(|f| detect::find_button(f, template.as_ref()));
        let alert = {
            let mut gate = app.gate.lock().unwrap();
            gate.observe(frame.as_ref(), rect.as_ref(), now)
        };
        if let Some(alert) = alert {
            publish_alert(app, &alert);
        }
        let expired = {
            let mut gate = app.gate.lock().unwrap();
            match gate.active() {
                Some(a) if !a.consumed && now.saturating_sub(a.created_ms) > ttl => {
                    gate.disarm();
                    true
                }
                _ => false,
            }
        };
        if expired {
            app.bus.publish("expired", json!({ "reason": "ttl" }));
            app.store.append_event(json!({ "ts": now, "ev": "expired" }));
        }
    }
}

fn publish_alert(app: &App, alert: &crate::detect::ActiveAlert) {
    let payload = json!({
        "event_id": alert.event_id,
        "rect": { "x": alert.rect.x, "y": alert.rect.y, "w": alert.rect.w, "h": alert.rect.h },
        "created_ms": alert.created_ms,
    });
    app.bus.publish("alert", payload.clone());
    app.store
        .append_event(json!({ "ts": now_ms(), "ev": "alert", "event_id": alert.event_id }));

    let cfg = app.store.config().clone();
    if let Some(wh) = &cfg.webhook {
        let payload = payload.to_string();
        let url = wh.url.clone();
        let bearer = wh.bearer.clone();
        std::thread::spawn(move || {
            let _ = webhook::post_json(&url, bearer.as_deref(), &payload);
        });
    }
}

// ---------------------------------------------------------------- HTTP parsing

struct Request {
    method: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn find_subsequence(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn read_request<R: Read>(r: &mut R) -> std::io::Result<Option<Request>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 8192 {
            return Ok(None);
        }
        match r.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(None)
            }
            Err(e) => return Err(e),
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target, None),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }

    let body_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(4096);
    let mut body = buf[header_end..].to_vec();
    while body.len() < body_len {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(body_len);

    Ok(Some(Request {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn parse_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, serde_json::Error> {
    serde_json::from_slice(body)
}

// ---------------------------------------------------------------- Auth

fn authenticate(app: &App, headers: &HashMap<String, String>, ip: IpAddr) -> Result<String, u16> {
    {
        let fails = app.fails.lock().unwrap();
        if let Some(f) = fails.get(&ip) {
            if f.locked_until > now_ms() {
                return Err(429);
            }
        }
    }
    let auth = headers.get("authorization").cloned().unwrap_or_default();
    let token = auth
        .strip_prefix("Bearer ")
        .ok_or::<u16>(401)?
        .to_string();
    if token.is_empty() {
        note_failure(app, ip);
        return Err(401);
    }
    let hash = sha256_hex(token.as_bytes());
    match app.store.find_device(&hash) {
        Some(d) => {
            app.fails.lock().unwrap().remove(&ip);
            Ok(d.name)
        }
        None => {
            note_failure(app, ip);
            Err(401)
        }
    }
}

fn note_failure(app: &App, ip: IpAddr) {
    let mut fails = app.fails.lock().unwrap();
    let f = fails.entry(ip).or_insert(FailState {
        fails: 0,
        locked_until: 0,
    });
    f.fails += 1;
    if f.fails >= 10 {
        f.locked_until = now_ms() + 60_000;
        f.fails = 0;
    }
}

fn consume_ticket(app: &App, ticket: &str, ip: IpAddr) -> bool {
    if ticket.is_empty() {
        return false;
    }
    let mut tickets = app.tickets.lock().unwrap();
    match tickets.remove(ticket) {
        Some((t_ip, exp)) => t_ip == ip && now_ms() < exp,
        None => false,
    }
}

fn generate_token() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------- Routing

enum Reply {
    Bytes(u16, &'static str, Vec<u8>),
}

fn json_reply(status: u16, v: &Value) -> Reply {
    Reply::Bytes(status, "application/json", v.to_string().into_bytes())
}

fn route(app: &Arc<App>, req: &Request, peer: IpAddr) -> Reply {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => Reply::Bytes(
            200,
            "text/html; charset=utf-8",
            crate::spa::PHONE.as_bytes().to_vec(),
        ),
        ("GET", "/api/status") => match authenticate(app, &req.headers, peer) {
            Ok(_) => {
                let gate = app.gate.lock().unwrap();
                let active = gate.active().map(|a| {
                    json!({
                        "event_id": a.event_id,
                        "rect": { "x": a.rect.x, "y": a.rect.y, "w": a.rect.w, "h": a.rect.h },
                        "consumed": a.consumed,
                    })
                });
                json_reply(
                    200,
                    &json!({
                        "version": VERSION,
                        "fingerprint": app.store.fingerprint(),
                        "devices": app.store.devices_len(),
                        "alert": active,
                        "now_ms": now_ms(),
                    }),
                )
            }
            Err(code) => json_reply(code, &json!({ "error": "unauthorized" })),
        },
        ("GET", "/api/session") => match authenticate(app, &req.headers, peer) {
            Ok(_) => {
                let ticket = generate_token();
                app.tickets
                    .lock()
                    .unwrap()
                    .insert(ticket.clone(), (peer, now_ms() + 60_000));
                json_reply(200, &json!({ "ticket": ticket }))
            }
            Err(code) => json_reply(code, &json!({ "error": "unauthorized" })),
        },
        ("GET", "/api/events") => Reply::Bytes(200, "text/event-stream", Vec::new()), // handled separately
        ("POST", "/api/enroll") => {
            #[derive(Deserialize)]
            struct EnrollBody {
                code: String,
                #[serde(default)]
                name: String,
            }
            match parse_body::<EnrollBody>(&req.body) {
                Ok(body) => {
                    if !app.store.consume_pairing(&body.code) {
                        json_reply(400, &json!({ "error": "invalid or expired pairing code" }))
                    } else {
                        let token = generate_token();
                        let hash = sha256_hex(token.as_bytes());
                        let name = if body.name.is_empty() {
                            "device".to_string()
                        } else {
                            body.name
                        };
                        app.store.add_device(&name, &hash);
                        app.store.append_event(json!({ "ts": now_ms(), "ev": "enroll", "name": name }));
                        json_reply(
                            200,
                            &json!({ "token": token, "fingerprint": app.store.fingerprint() }),
                        )
                    }
                }
                Err(_) => json_reply(400, &json!({ "error": "invalid JSON" })),
            }
        }
        ("POST", "/api/accept") => handle_accept(app, req, peer),
        ("POST", "/api/ack") => {
            #[derive(Deserialize)]
            struct AckBody {
                #[serde(default)]
                event_id: String,
            }
            let device = match authenticate(app, &req.headers, peer) {
                Ok(d) => d,
                Err(code) => return json_reply(code, &json!({ "error": "unauthorized" })),
            };
            let body: AckBody = match parse_body(&req.body) {
                Ok(b) => b,
                Err(_) => return json_reply(400, &json!({ "error": "invalid JSON" })),
            };
            let mut gate = app.gate.lock().unwrap();
            let matches = gate.active().is_some_and(|a| a.event_id == body.event_id);
            if matches {
                gate.disarm();
                drop(gate);
                app.bus.publish("acked", json!({ "event_id": body.event_id }));
                app.store.append_event(json!({ "ts": now_ms(), "ev": "ack", "event_id": body.event_id, "device": device }));
                json_reply(200, &json!({ "ok": true }))
            } else {
                json_reply(409, &json!({ "ok": false, "error": "no matching alert" }))
            }
        }
        _ => json_reply(404, &json!({ "error": "not found" })),
    }
}

fn handle_accept(app: &Arc<App>, req: &Request, peer: IpAddr) -> Reply {
    #[derive(Deserialize)]
    struct AcceptBody {
        event_id: String,
    }
    let device = match authenticate(app, &req.headers, peer) {
        Ok(d) => d,
        Err(code) => return json_reply(code, &json!({ "error": "unauthorized" })),
    };
    let event_id = match parse_body::<AcceptBody>(&req.body) {
        Ok(b) => b.event_id,
        Err(_) => return json_reply(400, &json!({ "error": "invalid JSON" })),
    };

    let now = now_ms();
    let cfg = app.store.config().clone();
    let alert = {
        let gate = app.gate.lock().unwrap();
        match gate.active() {
            Some(a)
                if a.event_id == event_id && !a.consumed && now.saturating_sub(a.created_ms) <= cfg.alert_ttl_ms =>
            {
                a.clone()
            }
            _ => return json_reply(409, &json!({ "ok": false, "error": "no active alert" })),
        }
    };

    // Pre-click recheck: fresh frame, same window, button still there.
    let template = app.store.template().clone();
    let fresh = app.backend.capture();
    let ok = match &fresh {
        Some(f) => {
            let rect_ok = detect::find_button(f, template.as_ref())
                .is_some_and(|r: Rect| r.overlaps_tolerance(&alert.rect, detect::TARGET_TOL_PX));
            rect_ok && f.hwnd == alert.hwnd && f.title == alert.title
        }
        None => false,
    };

    if ok {
        let (x, y) = alert.rect.center();
        if app.backend.click_client(alert.hwnd, x, y) {
            app.gate.lock().unwrap().mark_consumed(&event_id);
            app.store.append_event(json!({
                "ts": now, "ev": "accept", "event_id": event_id, "device": device
            }));
            app.bus.publish("accepted", json!({ "event_id": event_id, "device": device }));
            json_reply(200, &json!({ "ok": true, "event_id": event_id }))
        } else {
            app.bus.publish("click_failed", json!({ "event_id": event_id, "reason": "click failed" }));
            json_reply(500, &json!({ "ok": false, "error": "click failed" }))
        }
    } else {
        app.gate.lock().unwrap().mark_consumed(&event_id);
        app.store.append_event(json!({ "ts": now, "ev": "accept_failed", "event_id": event_id }));
        app.bus.publish("click_failed", json!({ "event_id": event_id, "reason": "stale" }));
        json_reply(409, &json!({ "ok": false, "error": "stale alert" }))
    }
}

// ---------------------------------------------------------------- Serving

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

fn write_response<S: Write>(w: &mut S, status: u16, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    write!(
        w,
        "HTTP/1.1 {status} {}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        reason(status),
        body.len()
    )?;
    w.write_all(body)
}

fn serve_connection<S: Read + Write>(
    app: &Arc<App>,
    stream: &mut S,
    peer: IpAddr,
) -> std::io::Result<()> {
    let Some(req) = read_request(stream)? else {
        return Ok(());
    };

    if req.method == "GET" && req.path == "/api/events" {
        let ticket = req
            .query
            .as_deref()
            .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("t=")))
            .unwrap_or("");
        if !consume_ticket(app, ticket, peer) {
            write_response(stream, 401, "application/json", b"{\"error\":\"unauthorized\"}")?;
            return Ok(());
        }
        let rx = app.bus.subscribe();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        )?;
        loop {
            match rx.recv_timeout(Duration::from_secs(15)) {
                Ok(msg) => {
                    if stream.write_all(msg.as_bytes()).is_err() {
                        return Ok(());
                    }
                    let _ = stream.flush();
                }
                Err(RecvTimeoutError::Timeout) => {
                    if stream.write_all(b": ping\n\n").is_err() {
                        return Ok(());
                    }
                    let _ = stream.flush();
                }
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    }

    match route(app, &req, peer) {
        Reply::Bytes(status, ctype, body) => write_response(stream, status, ctype, &body)?,
    }
    Ok(())
}

fn handle_tcp(app: &Arc<App>, mut stream: TcpStream) -> std::io::Result<()> {
    let peer = stream
        .peer_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    serve_connection(app, &mut stream, peer)
}

fn handle_tls(app: &Arc<App>, stream: TcpStream, cfg: Arc<rustls::ServerConfig>) -> std::io::Result<()> {
    let peer = stream
        .peer_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let conn = rustls::ServerConnection::new(cfg)
        .map_err(std::io::Error::other)?;
    let mut stream = StreamOwned::new(conn, stream);
    serve_connection(app, &mut stream, peer)
}

#[allow(deprecated)]
pub fn build_tls_config(store: &Store) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs = vec![rustls_pki_types::CertificateDer::from(store.cert_der().to_vec())];
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
        store.key_der().to_vec(),
    ));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls config: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Serve on an existing listener (blocking). Used by `serve` and tests.
pub fn serve_on(
    app: Arc<App>,
    listener: std::net::TcpListener,
    tls: bool,
) -> std::io::Result<()> {
    let tls_config = if tls {
        Some(build_tls_config(app.store()).map_err(std::io::Error::other)?)
    } else {
        None
    };

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let app = Arc::clone(&app);
                let cfg = tls_config.clone();
                std::thread::spawn(move || {
                    let res = match cfg {
                        Some(ref c) => handle_tls(&app, stream, Arc::clone(c)),
                        None => handle_tcp(&app, stream),
                    };
                    if let Err(e) = res {
                        eprintln!("connection error: {e}");
                    }
                });
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

/// Bind, then accept in a loop (blocking). Returns the bound address so callers
/// can use port 0 and learn the real port.
pub fn serve(app: Arc<App>, addr: SocketAddr, tls: bool) -> std::io::Result<SocketAddr> {
    let listener = std::net::TcpListener::bind(addr)?;
    let actual = listener.local_addr()?;
    serve_on(app, listener, tls)?;
    Ok(actual)
}

/// Test helper: construct the TLS config for a store (also used by CI smoke tests).
pub fn tls_config_for(store: &Store) -> Result<Arc<rustls::ServerConfig>, String> {
    build_tls_config(store)
}

#[allow(dead_code)]
fn _rect_marker(_: Rect) {}