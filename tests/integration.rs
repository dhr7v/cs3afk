// Integration tests: detection heuristics, gate state machine, and a full
// HTTP/SSE round-trip (enroll -> alert -> accept -> click) against a fake backend.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cs2afk3::backend::{Backend, Frame, Rect};
use cs2afk3::detect::{self, Gate};
use cs2afk3::server::{self, App};
use cs2afk3::store::Store;

// ---------------------------------------------------------------- fakes

fn make_frame(w: u32, h: u32, painter: impl Fn(u32, u32) -> [u8; 4]) -> Frame {
    let mut bgra = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            bgra.extend_from_slice(&painter(x, y));
        }
    }
    Frame {
        width: w,
        height: h,
        bgra,
        hwnd: 4242,
        title: "Counter-Strike 2".to_string(),
    }
}

fn clean_frame() -> Frame {
    make_frame(640, 480, |_, _| [10, 10, 10, 255])
}

fn button_frame() -> Frame {
    // Green rect x 200..400, y 150..250 (BGRA: B=80 G=180 R=60 A=255).
    make_frame(640, 480, |x, y| {
        if (200..400).contains(&x) && (150..250).contains(&y) {
            [80, 180, 60, 255]
        } else {
            [10, 10, 10, 255]
        }
    })
}

#[derive(Clone)]
struct FakeBackend {
    state: Arc<Mutex<FakeState>>,
}

struct FakeState {
    current: Option<Frame>,
    clicks: Vec<(i32, i32)>,
}

impl FakeBackend {
    fn new() -> Self {
        FakeBackend {
            state: Arc::new(Mutex::new(FakeState {
                current: Some(clean_frame()),
                clicks: Vec::new(),
            })),
        }
    }

    fn set_frame(&self, f: Option<Frame>) {
        self.state.lock().unwrap().current = f;
    }

    fn clicks(&self) -> Vec<(i32, i32)> {
        self.state.lock().unwrap().clicks.clone()
    }
}

impl Backend for FakeBackend {
    fn capture(&self) -> Option<Frame> {
        self.state.lock().unwrap().current.clone()
    }
    fn click_client(&self, _hwnd: usize, x: i32, y: i32) -> bool {
        self.state.lock().unwrap().clicks.push((x, y));
        true
    }
    fn name(&self) -> &'static str {
        "fake"
    }
}

// ---------------------------------------------------------------- detection

#[test]
fn detects_green_button() {
    let frame = button_frame();
    let rect = detect::find_button(&frame, None).expect("should find the green button");
    assert_eq!((rect.w, rect.h), (200, 100));
    assert!(rect.x <= 200 && rect.x + rect.w >= 400);
    assert!(rect.y <= 150 && rect.y + rect.h >= 250);
}

#[test]
fn ignores_non_green_content() {
    // Red "button" and gray noise must not match the green band.
    let frame = make_frame(320, 240, |x, y| {
        if (20..100).contains(&x) && (20..100).contains(&y) {
            [60, 40, 200, 255] // red-ish: R high, G low
        } else {
            [120, 120, 120, 255] // gray
        }
    });
    assert!(detect::find_button(&frame, None).is_none());
}

#[test]
fn ignores_tiny_green_specks() {
    // A few green pixels are far below the 400px area threshold.
    let frame = make_frame(64, 64, |x, y| {
        if x < 4 && y < 4 {
            [80, 180, 60, 255]
        } else {
            [10, 10, 10, 255]
        }
    });
    assert!(detect::find_button(&frame, None).is_none());
}

// ---------------------------------------------------------------- gate

#[test]
fn gate_arms_after_two_samples_and_disarms() {
    let mut gate = Gate::new("Counter-Strike 2".to_string());
    let frame = clean_frame();
    let rect = Rect::new(100, 80, 200, 60);

    assert!(gate.observe(Some(&frame), None, 0).is_none(), "no rect yet");
    assert!(gate.observe(Some(&frame), Some(&rect), 1).is_none(), "first stable sample");
    let alert = gate
        .observe(Some(&frame), Some(&rect), 2)
        .expect("arms on second stable sample");
    assert_eq!(alert.rect.w, 200);
    assert!(!alert.consumed);

    // Duplicate observations while armed must not re-arm a second event.
    assert!(gate.observe(Some(&frame), Some(&rect), 3).is_none());

    // Consumed: stays silent while the button is still there...
    gate.mark_consumed(&alert.event_id);
    assert!(gate.observe(Some(&frame), Some(&rect), 4).is_none());
    // ...and disarms after two absences.
    assert!(gate.observe(Some(&frame), None, 5).is_none());
    assert!(gate.observe(Some(&frame), None, 6).is_none());
    assert!(gate.active().is_none());

    // And re-arms cleanly afterwards.
    assert!(gate.observe(Some(&frame), Some(&rect), 7).is_none());
    assert!(gate.observe(Some(&frame), Some(&rect), 8).is_some());
}

#[test]
fn gate_ignores_other_windows() {
    let mut gate = Gate::new("Counter-Strike 2".to_string());
    let mut frame = clean_frame();
    frame.title = "Some Other Window".to_string();
    let rect = Rect::new(10, 10, 100, 40);
    for i in 0..10 {
        assert!(gate.observe(Some(&frame), Some(&rect), i).is_none());
    }
    assert!(gate.active().is_none());
}

// ---------------------------------------------------------------- e2e

#[test]
fn e2e_enroll_alert_accept() {
    let dir = std::env::temp_dir().join(format!("cs2afk3_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::env::set_var("APPDATA", &dir); // single e2e test: no parallel store users

    let store = Arc::new(Store::load_or_init().expect("store init"));
    let fake = FakeBackend::new();
    let app = App::new(store.clone(), Box::new(fake.clone()));
    app.start_loop();

    let code = store.rotate_pairing();
    assert_eq!(code.len(), 8);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || server::serve_on(app, listener, false).unwrap());

    // enroll with the pairing code
    let (status, _, body) = http(
        addr,
        "POST",
        "/api/enroll",
        &[],
        Some(&format!(r#"{{"code":"{code}","name":"test-phone"}}"#)),
    );
    assert_eq!(status, 200, "enroll failed: {body}");
    assert!(body.contains("token"));
    let token = extract_json_string(&body, "token").expect("token in response");

    // bad code is rejected
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/enroll",
        &[],
        Some(r#"{"code":"XXXXXXXX","name":"x"}"#),
    );
    assert_eq!(status, 400);

    // accept with no active alert
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/accept",
        &[("Authorization", &format!("Bearer {token}"))],
        Some(r#"{"event_id":"deadbeefdeadbeef"}"#),
    );
    assert_eq!(status, 409);

    // unauthorized accept
    let (status, _, _) = http(
        addr,
        "POST",
        "/api/accept",
        &[],
        Some(r#"{"event_id":"deadbeefdeadbeef"}"#),
    );
    assert_eq!(status, 401);

    // show the button on the fake backend and watch the SSE stream
    fake.set_frame(Some(button_frame()));
    let (status, _, body) = http(
        addr,
        "GET",
        "/api/session",
        &[("Authorization", &format!("Bearer {token}"))],
        None,
    );
    assert_eq!(status, 200, "session: {body}");
    let ticket = extract_json_string(&body, "ticket").expect("ticket");

    let sse = sse_event(addr, &ticket, "alert", Duration::from_secs(6));
    assert!(sse.contains("event: alert"), "no alert on stream: {sse}");
    let event_id = extract_json_string(&sse, "event_id").expect("event_id in alert");

    // accept the alert -> backend click at the button center
    let (status, _, body) = http(
        addr,
        "POST",
        "/api/accept",
        &[("Authorization", &format!("Bearer {token}"))],
        Some(&format!(r#"{{"event_id":"{event_id}"}}"#)),
    );
    assert_eq!(status, 200, "accept failed: {body}");
    let clicks = fake.clicks();
    assert_eq!(clicks.len(), 1, "expected exactly one click, got {clicks:?}");
    assert!(clicks[0].0 >= 200 && clicks[0].0 < 400, "x outside button: {:?}", clicks[0]);
    assert!(clicks[0].1 >= 150 && clicks[0].1 < 250, "y outside button: {:?}", clicks[0]);

    // duplicate accept for the same event is rejected
    let (status, _, body) = http(
        addr,
        "POST",
        "/api/accept",
        &[("Authorization", &format!("Bearer {token}"))],
        Some(&format!(r#"{{"event_id":"{event_id}"}}"#)),
    );
    assert_eq!(status, 409, "duplicate accept should conflict: {body}");

    // stop modifying the frame; the alert should disarm after absences
    fake.set_frame(Some(clean_frame()));
}

// ---------------------------------------------------------------- helpers

fn http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    use std::io::{Read, Write};

    let mut s = std::net::TcpStream::connect(addr).expect("connect");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    s.write_all(req.as_bytes()).expect("write");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).expect("read");

    let (head, rest) = resp.split_once("\r\n\r\n").unwrap_or((resp.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    let hdrs: String = head.to_string();
    (status, hdrs, rest.to_string())
}

/// Open an SSE stream and return everything received until the named event shows up.
fn sse_event(addr: std::net::SocketAddr, ticket: &str, want: &str, timeout: Duration) -> String {
    use std::io::{Read, Write};

    let mut s = std::net::TcpStream::connect(addr).expect("connect sse");
    let req = format!(
        "GET /api/events?t={ticket} HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).expect("write sse");
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let deadline = Instant::now() + timeout;
    let mut buf = String::new();
    while Instant::now() < deadline {
        let mut chunk = [0u8; 4096];
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
                if buf.contains(&format!("event: {want}")) {
                    break;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(_) => break,
        }
    }
    buf
}

fn extract_json_string(body: &str, key: &str) -> Option<String> {
    let key_pat = format!("\"{key}\":\"");
    let start = body.find(&key_pat)? + key_pat.len();
    let rest = &body[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}