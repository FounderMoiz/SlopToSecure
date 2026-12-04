use crate::rules::Finding;
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use tokio::sync::broadcast;
use uuid::Uuid;

#[derive(Clone, Serialize, Debug)]
pub struct LogLine {
    pub seq: u64,
    pub ts: String,
    pub level: &'static str,
    pub msg: String,
}

#[derive(Clone, Copy, Serialize, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Queued,
    Running,
    Completed,
    Failed,
}

#[derive(Clone, Serialize, Default, Debug)]
pub struct Stats {
    pub files_scanned: usize,
    pub lines_scanned: usize,
    pub modules_run: usize,
    pub signatures: usize,
    pub checks_performed: u64,
    pub packages_checked: usize,
    pub languages: Vec<(String, usize)>,
    pub frameworks: Vec<String>,
    pub duration_ms: u128,
}

struct Inner {
    status: Status,
    logs: Vec<LogLine>,
    findings: Vec<Finding>,
    stats: Stats,
    error: Option<String>,
}

pub struct Scan {
    pub id: Uuid,
    pub user_id: i64,
    pub source: String,
    pub created: Instant,
    pub created_at: String,
    /// Workspace folder for this scan (upload + extracted/cloned project).
    pub workdir: PathBuf,
    pub project_dir: Mutex<Option<PathBuf>>,
    pub tx: broadcast::Sender<LogLine>,
    inner: Mutex<Inner>,
}

pub struct Snapshot {
    pub status: Status,
    pub findings: Vec<Finding>,
    pub stats: Stats,
    pub error: Option<String>,
}

impl Scan {
    pub fn new(id: Uuid, user_id: i64, source: String, workdir: PathBuf) -> Self {
        let (tx, _) = broadcast::channel(8192);
        Scan {
            id,
            user_id,
            source,
            created: Instant::now(),
            created_at: chrono::Utc::now().to_rfc3339(),
            workdir,
            project_dir: Mutex::new(None),
            tx,
            inner: Mutex::new(Inner { status: Status::Queued, logs: Vec::new(), findings: Vec::new(), stats: Stats::default(), error: None }),
        }
    }

    pub fn log(&self, level: &'static str, msg: impl Into<String>) {
        let mut inner = self.inner.lock().unwrap();
        let line = LogLine {
            seq: inner.logs.len() as u64,
            ts: chrono::Local::now().format("%H:%M:%S%.3f").to_string(),
            level,
            msg: msg.into(),
        };
        inner.logs.push(line.clone());
        let _ = self.tx.send(line);
    }

    /// Returns all past log lines plus a receiver for new ones, with no gap or overlap.
    pub fn subscribe(&self) -> (Vec<LogLine>, broadcast::Receiver<LogLine>) {
        let inner = self.inner.lock().unwrap();
        (inner.logs.clone(), self.tx.subscribe())
    }

    pub fn set_status(&self, s: Status) {
        self.inner.lock().unwrap().status = s;
    }

    pub fn complete(&self, findings: Vec<Finding>, stats: Stats) {
        let mut inner = self.inner.lock().unwrap();
        inner.findings = findings;
        inner.stats = stats;
        inner.status = Status::Completed;
    }

    pub fn fail(&self, err: String) {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.status = Status::Failed;
            inner.error = Some(err.clone());
        }
        self.log("error", format!("Scan failed: {err}"));
        self.log("done", "failed");
    }

    pub fn logs(&self) -> Vec<LogLine> {
        self.inner.lock().unwrap().logs.clone()
    }

    pub fn snapshot(&self) -> Snapshot {
        let inner = self.inner.lock().unwrap();
        Snapshot { status: inner.status, findings: inner.findings.clone(), stats: inner.stats.clone(), error: inner.error.clone() }
    }
}

/// OAuth app credentials (GitHub or Google).
#[derive(Clone)]
pub struct OauthApp {
    pub client_id: String,
    pub client_secret: String,
}

pub struct Config {
    pub public_url: String,
    pub cookie_secure: bool,
    pub trust_proxy: bool,
    #[allow(dead_code)]
    pub admin_emails: Vec<String>,
    /// Daily scan quota per account (SCANS_PER_DAY).
    pub scans_per_day: i64,
    pub github: Option<OauthApp>,
    pub google: Option<OauthApp>,
}

pub struct AppState {
    pub scans: RwLock<HashMap<Uuid, Arc<Scan>>>,
    pub work_root: PathBuf,
    pub db: crate::db::Db,
    pub cfg: Config,
    pub limits: Mutex<HashMap<String, Vec<Instant>>>,
}

pub type Shared = Arc<AppState>;
