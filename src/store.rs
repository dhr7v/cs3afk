//! Persistent state: config, TLS identity, enrolled devices, pairing code,
//! button template, and the append-only audit log.
//!
//! All state lives under the OS data dir (`%APPDATA%\cs2afk3` on Windows,
//! `$XDG_DATA_HOME/cs2afk3` or `~/.local/share/cs2afk3` elsewhere).

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

/// Constant-time equality for byte slices (avoids leaking match position).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

pub fn data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("cs2afk3");
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("cs2afk3");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".local/share/cs2afk3")
}

/// Best-effort LAN IP for display/QR purposes (UDP connect sends no packets).
pub fn lan_ip() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    s.local_addr().ok().map(|a| a.ip().to_string())
}

fn default_port() -> u16 {
    8777
}
fn default_title() -> String {
    "Counter-Strike 2".to_string()
}
fn default_interval() -> u64 {
    750
}
fn default_ttl() -> u64 {
    60_000
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Webhook {
    pub url: String,
    #[serde(default)]
    pub bearer: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_title")]
    pub expected_title: String,
    #[serde(default = "default_interval")]
    pub sample_interval_ms: u64,
    #[serde(default = "default_ttl")]
    pub alert_ttl_ms: u64,
    #[serde(default)]
    pub webhook: Option<Webhook>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            port: default_port(),
            expected_title: default_title(),
            sample_interval_ms: default_interval(),
            alert_ttl_ms: default_ttl(),
            webhook: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Device {
    pub name: String,
    pub token_hash: String,
    pub enrolled_at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Pairing {
    pub code: String,
    pub created_ms: u64,
}

/// Pairing codes are single-use and expire after 10 minutes.
pub const PAIRING_TTL_MS: u64 = 600_000;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Template {
    pub width: u32,
    pub height: u32,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub bgra: Vec<u8>,
}

pub struct Store {
    dir: PathBuf,
    config: Config,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    fingerprint: String,
    devices: Mutex<Vec<Device>>,
    pairing: Mutex<Pairing>,
    template: Mutex<Option<Template>>,
}

fn generate_code() -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ"; // 32 chars, ambiguous removed
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..8)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

pub fn generate_identity() -> Result<(Vec<u8>, Vec<u8>), String> {
    let key_pair = rcgen::KeyPair::generate().map_err(|e| format!("rcgen key: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .map_err(|e| format!("rcgen params: {e}"))?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "cs2afk3");
    if let Some(ip) = lan_ip() {
        if let Ok(ip_addr) = ip.parse::<std::net::IpAddr>() {
            params.subject_alt_names.push(rcgen::SanType::IpAddress(ip_addr));
        }
    }
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("rcgen cert: {e}"))?;
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();
    Ok((cert_der, key_der))
}

impl Store {
    pub fn load_or_init() -> Result<Store, String> {
        let dir = data_dir();
        fs::create_dir_all(dir.join("identity")).map_err(|e| format!("create {}: {e}", dir.display()))?;
        fs::create_dir_all(dir.join("logs")).map_err(|e| e.to_string())?;

        let config = {
            let p = dir.join("config.toml");
            if p.exists() {
                let s = fs::read_to_string(&p).map_err(|e| e.to_string())?;
                toml::from_str(&s).unwrap_or_default()
            } else {
                Config::default()
            }
        };

        let identity = dir.join("identity");
        let (cert_der, key_der, fingerprint) = {
            let c = identity.join("tls.crt");
            let k = identity.join("tls.key");
            if c.exists() && k.exists() {
                let cert = fs::read(&c).map_err(|e| e.to_string())?;
                let fp = sha256_hex(&cert);
                let key = fs::read(&k).map_err(|e| e.to_string())?;
                (cert, key, fp)
            } else {
                let (cert, key) = generate_identity()?;
                let fp = sha256_hex(&cert);
                fs::write(&c, &cert).map_err(|e| e.to_string())?;
                fs::write(&k, &key).map_err(|e| e.to_string())?;
                (cert, key, fp)
            }
        };

        let devices: Vec<Device> = {
            let p = dir.join("devices.json");
            if p.exists() {
                let s = fs::read_to_string(&p).map_err(|e| e.to_string())?;
                serde_json::from_str(&s).unwrap_or_default()
            } else {
                Vec::new()
            }
        };

        let pairing: Pairing = {
            let p = dir.join("pairing.json");
            if p.exists() {
                let s = fs::read_to_string(&p).map_err(|e| e.to_string())?;
                serde_json::from_str(&s).unwrap_or(Pairing {
                    code: String::new(),
                    created_ms: 0,
                })
            } else {
                Pairing {
                    code: generate_code(),
                    created_ms: now_ms(),
                }
            }
        };

        let template: Option<Template> = {
            let p = dir.join("template.json");
            if p.exists() {
                fs::read_to_string(&p)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
            } else {
                None
            }
        };

        Ok(Store {
            dir,
            config,
            cert_der,
            key_der,
            fingerprint,
            devices: Mutex::new(devices),
            pairing: Mutex::new(pairing),
            template: Mutex::new(template),
        })
    }

    pub fn dir(&self) -> &PathBuf {
        &self.dir
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn key_der(&self) -> &[u8] {
        &self.key_der
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn devices_len(&self) -> usize {
        self.devices.lock().unwrap().len()
    }

    pub fn find_device(&self, token_hash: &str) -> Option<Device> {
        self.devices
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.token_hash == token_hash)
            .cloned()
    }

    fn persist_devices(&self) {
        let devices = self.devices.lock().unwrap();
        if let Ok(json) = serde_json::to_string(&*devices) {
            let tmp = self.dir.join("devices.json.tmp");
            if let Ok(mut f) = fs::File::create(&tmp) {
                let _ = f.write_all(json.as_bytes());
                let _ = f.sync_all();
            }
            let _ = fs::rename(&tmp, self.dir.join("devices.json"));
        }
    }

    pub fn add_device(&self, name: &str, token_hash: &str) {
        let mut devices = self.devices.lock().unwrap();
        devices.push(Device {
            name: name.to_string(),
            token_hash: token_hash.to_string(),
            enrolled_at: now_ms(),
        });
        drop(devices);
        self.persist_devices();
    }

    pub fn rotate_pairing(&self) -> String {
        let mut p = self.pairing.lock().unwrap();
        p.code = generate_code();
        p.created_ms = now_ms();
        let _ = fs::write(
            self.dir.join("pairing.json"),
            serde_json::to_string(&*p).unwrap_or_default(),
        );
        p.code.clone()
    }

    pub fn pairing_code(&self) -> String {
        self.pairing.lock().unwrap().code.clone()
    }

    pub fn pairing_state(&self) -> (String, u64) {
        let p = self.pairing.lock().unwrap();
        (p.code.clone(), p.created_ms)
    }

    /// Validate and consume a pairing code (single use, 10 min TTL).
    pub fn consume_pairing(&self, code: &str) -> bool {
        let mut p = self.pairing.lock().unwrap();
        if p.code.is_empty() {
            return false;
        }
        let ok = ct_eq(p.code.as_bytes(), code.as_bytes())
            && now_ms().saturating_sub(p.created_ms) < PAIRING_TTL_MS;
        if ok {
            p.code.clear();
            let _ = fs::write(
                self.dir.join("pairing.json"),
                serde_json::to_string(&*p).unwrap_or_default(),
            );
        }
        ok
    }

    pub fn save_template(&self, t: &Template) {
        let _ = fs::write(
            self.dir.join("template.json"),
            serde_json::to_vec_pretty(t).unwrap_or_default(),
        );
        *self.template.lock().unwrap() = Some(t.clone());
    }

    pub fn template(&self) -> MutexGuard<'_, Option<Template>> {
        self.template.lock().unwrap()
    }

    /// Append one JSON line to the audit log (rotates at 1 MB, keeps 1 backup).
    pub fn append_event(&self, ev: serde_json::Value) {
        let path = self.dir.join("logs").join("events.jsonl");
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() > 1_000_000 {
                let _ = fs::rename(&path, self.dir.join("logs").join("events.1.jsonl"));
            }
        }
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = writeln!(f, "{ev}");
        }
    }
}