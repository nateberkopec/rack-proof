//! File-based observation and response protocol shared by the Rust HTTP probes.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

const SYNC_PREFIX: &[u8] = b"/__rack_proof__/";

pub struct Shared {
    log_path: Option<String>,
    respond_path: Option<String>,
    log_mu: Mutex<()>,
    respond_mu: Mutex<()>,
    in_flight: AtomicI64,
}

#[derive(Serialize)]
pub struct HttpObs {
    pub method: String,
    pub target: String,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub fields: Vec<[String; 2]>,
}

#[derive(Serialize)]
struct LogRecord {
    http: HttpObs,
    body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    in_flight: Option<i64>,
}

#[derive(Deserialize)]
pub struct RespondDirective {
    pub status: Option<u16>,
    #[serde(default)]
    pub headers: Vec<[String; 2]>,
    pub body: Option<String>,
    pub reads_body: Option<bool>,
    #[serde(default)]
    pub delay_ms: u64,
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

impl Shared {
    pub fn new() -> Self {
        Self {
            log_path: env::var("RACK_PROOF_LOG").ok(),
            respond_path: env::var("RACK_PROOF_RESPOND").ok(),
            log_mu: Mutex::new(()),
            respond_mu: Mutex::new(()),
            in_flight: AtomicI64::new(0),
        }
    }

    // Markers drain the log without advancing a list of scripted responses.
    pub fn sync(&self, method: &[u8], target: &[u8], protocol: &[u8]) -> bool {
        if !target.starts_with(SYNC_PREFIX) {
            return false;
        }
        self.append_log(&LogRecord {
            http: HttpObs {
                method: to_hex(method),
                target: to_hex(target),
                protocol: to_hex(protocol),
                host: None,
                fields: Vec::new(),
            },
            body: String::new(),
            in_flight: Some(self.in_flight.load(Ordering::SeqCst)),
        });
        true
    }

    pub fn begin(&self) -> InFlightGuard<'_> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        InFlightGuard(&self.in_flight)
    }

    pub fn record(&self, http: HttpObs, body: &[u8]) -> String {
        self.append_log(&LogRecord {
            http,
            body: to_hex(body),
            in_flight: None,
        })
    }

    fn append_log(&self, rec: &LogRecord) -> String {
        let line = serde_json::to_string(rec).unwrap_or_default();
        if let Some(ref path) = self.log_path {
            let _guard = self.log_mu.lock().unwrap();
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{}", line);
            }
        }
        line
    }

    pub fn next_respond_directive(&self) -> Option<RespondDirective> {
        let path = self.respond_path.as_ref()?;
        let _guard = self.respond_mu.lock().unwrap();
        let raw = fs::read_to_string(path).ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.starts_with('[') {
            let mut list: Vec<RespondDirective> = serde_json::from_str(trimmed).ok()?;
            if list.is_empty() {
                return None;
            }
            let count_path = format!("{}.count", path);
            let idx = fs::read_to_string(&count_path)
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let _ = fs::write(&count_path, (idx + 1).to_string());
            let chosen = idx.min(list.len() - 1);
            Some(list.swap_remove(chosen))
        } else {
            serde_json::from_str(trimmed).ok()
        }
    }
}

pub struct InFlightGuard<'a>(&'a AtomicI64);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
