//! SQLite persistence: users, sessions, scan history and upgrade requests.

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;

pub struct Db(Mutex<Connection>);

#[derive(Clone, Serialize, Debug)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub plan: String,
    pub billing: String,
    #[serde(skip)]
    pub password_hash: Option<String>,
    pub github_linked: bool,
    pub created_at: String,
}

#[derive(Serialize, Clone)]
pub struct Site {
    pub id: i64,
    pub origin: String,
    pub token: String,
    pub verified: bool,
}

#[derive(Serialize)]
pub struct ScanRow {
    pub id: String,
    pub source: String,
    pub status: String,
    pub score: Option<i64>,
    pub grade: Option<String>,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub total: i64,
    pub created_at: String,
}

pub fn now_ts() -> i64 {
    chrono::Utc::now().timestamp()
}

fn map_user(r: &rusqlite::Row) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        email: r.get(1)?,
        name: r.get(2)?,
        avatar_url: r.get(3)?,
        plan: r.get(4)?,
        password_hash: r.get(5)?,
        github_linked: r.get::<_, Option<i64>>(6)?.is_some(),
        created_at: r.get(7)?,
        billing: r.get(8)?,
    })
}

const USER_COLS: &str = "id, email, name, avatar_url, plan, password_hash, github_id, created_at, billing";

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Db> {
        if let Some(p) = path.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                name TEXT NOT NULL,
                avatar_url TEXT,
                plan TEXT NOT NULL DEFAULT 'free',
                password_hash TEXT,
                github_id INTEGER UNIQUE,
                created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                score INTEGER, grade TEXT,
                critical INTEGER NOT NULL DEFAULT 0, high INTEGER NOT NULL DEFAULT 0,
                medium INTEGER NOT NULL DEFAULT 0, low INTEGER NOT NULL DEFAULT 0,
                total INTEGER NOT NULL DEFAULT 0,
                view_json TEXT, logs_json TEXT, report_html TEXT,
                created_at TEXT NOT NULL, created_ts INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS scans_user ON scans(user_id, created_ts DESC);
             CREATE TABLE IF NOT EXISTS upgrade_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                plan TEXT NOT NULL,
                created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                origin TEXT NOT NULL,
                token TEXT NOT NULL,
                verified_at TEXT,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, origin)
             );
             UPDATE scans SET status='failed' WHERE status IN ('queued','running');",
        )?;
        // Additive migrations; "duplicate column" errors on already-migrated databases are expected.
        for m in [
            "ALTER TABLE users ADD COLUMN billing TEXT NOT NULL DEFAULT 'month'",
            "ALTER TABLE scans ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE upgrade_requests ADD COLUMN billing TEXT NOT NULL DEFAULT 'month'",
            "ALTER TABLE users ADD COLUMN google_id TEXT",
            "CREATE UNIQUE INDEX IF NOT EXISTS users_google ON users(google_id)",
        ] {
            let _ = conn.execute(m, []);
        }
        Ok(Db(Mutex::new(conn)))
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ── users ──
    pub fn user_by_id(&self, id: i64) -> Option<User> {
        self.c().query_row(&format!("SELECT {USER_COLS} FROM users WHERE id=?1"), [id], map_user).optional().ok().flatten()
    }
    pub fn user_by_email(&self, email: &str) -> Option<User> {
        self.c().query_row(&format!("SELECT {USER_COLS} FROM users WHERE email=?1"), [email], map_user).optional().ok().flatten()
    }
    pub fn user_by_github(&self, gid: i64) -> Option<User> {
        self.c().query_row(&format!("SELECT {USER_COLS} FROM users WHERE github_id=?1"), [gid], map_user).optional().ok().flatten()
    }
    pub fn create_user(&self, email: &str, name: &str, password_hash: Option<&str>, github_id: Option<i64>, avatar: Option<&str>, plan: &str) -> rusqlite::Result<i64> {
        let c = self.c();
        c.execute(
            "INSERT INTO users (email, name, password_hash, github_id, avatar_url, plan, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![email, name, password_hash, github_id, avatar, plan, chrono::Utc::now().to_rfc3339()],
        )?;
        Ok(c.last_insert_rowid())
    }
    pub fn user_by_google(&self, sub: &str) -> Option<User> {
        self.c().query_row(&format!("SELECT {USER_COLS} FROM users WHERE google_id=?1"), [sub], map_user).optional().ok().flatten()
    }
    pub fn link_google(&self, user_id: i64, sub: &str, avatar: Option<&str>) {
        let _ = self.c().execute("UPDATE users SET google_id=?1, avatar_url=COALESCE(avatar_url, ?2) WHERE id=?3", params![sub, avatar, user_id]);
    }
    pub fn link_github(&self, user_id: i64, gid: i64, avatar: Option<&str>) {
        let _ = self.c().execute("UPDATE users SET github_id=?1, avatar_url=COALESCE(avatar_url, ?2) WHERE id=?3", params![gid, avatar, user_id]);
    }
    pub fn set_plan(&self, user_id: i64, plan: &str) {
        let _ = self.c().execute("UPDATE users SET plan=?1 WHERE id=?2", params![plan, user_id]);
    }

    // ── sessions ──
    pub fn create_session(&self, token_hash: &str, user_id: i64, ttl_secs: i64) {
        let c = self.c();
        let _ = c.execute("DELETE FROM sessions WHERE expires_at < ?1", [now_ts()]);
        let _ = c.execute("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?1,?2,?3)", params![token_hash, user_id, now_ts() + ttl_secs]);
    }
    pub fn session_user(&self, token_hash: &str) -> Option<i64> {
        self.c()
            .query_row("SELECT user_id FROM sessions WHERE token_hash=?1 AND expires_at > ?2", params![token_hash, now_ts()], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    }
    pub fn delete_session(&self, token_hash: &str) {
        let _ = self.c().execute("DELETE FROM sessions WHERE token_hash=?1", [token_hash]);
    }

    // ── scans ──
    pub fn insert_scan(&self, id: &str, user_id: i64, source: &str, created_at: &str) {
        let _ = self.c().execute(
            "INSERT INTO scans (id, user_id, source, status, created_at, created_ts) VALUES (?1,?2,?3,'running',?4,?5)",
            params![id, user_id, source, created_at, now_ts()],
        );
    }
    #[allow(clippy::too_many_arguments)]
    pub fn finish_scan(&self, id: &str, status: &str, score: i64, grade: &str, counts: [i64; 5], view_json: &str, logs_json: &str, report_html: &str) {
        let _ = self.c().execute(
            "UPDATE scans SET status=?2, score=?3, grade=?4, critical=?5, high=?6, medium=?7, low=?8, total=?9, view_json=?10, logs_json=?11, report_html=?12 WHERE id=?1",
            params![id, status, score, grade, counts[0], counts[1], counts[2], counts[3], counts[4], view_json, logs_json, report_html],
        );
    }
    pub fn scan_report_html(&self, id: &str) -> Option<String> {
        self.c().query_row("SELECT report_html FROM scans WHERE id=?1", [id], |r| r.get(0)).optional().ok().flatten()
    }
    pub fn scan_owner(&self, id: &str) -> Option<i64> {
        self.c().query_row("SELECT user_id FROM scans WHERE id=?1 AND deleted=0", [id], |r| r.get(0)).optional().ok().flatten()
    }
    /// The most recent completed scan of the same project, started before `id`.
    pub fn previous_scan(&self, user_id: i64, id: &str) -> Option<(String, String, String)> {
        self.c()
            .query_row(
                "SELECT p.id, p.created_at, p.view_json FROM scans s JOIN scans p ON p.user_id=s.user_id AND p.source=s.source
                 WHERE s.id=?1 AND s.user_id=?2 AND p.id<>s.id AND p.deleted=0 AND p.status='completed' AND p.view_json IS NOT NULL
                   AND p.created_ts<=s.created_ts
                 ORDER BY p.created_ts DESC, p.created_at DESC LIMIT 1",
                params![id, user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten()
    }
    pub fn scan_json(&self, id: &str) -> Option<(Option<String>, Option<String>)> {
        self.c().query_row("SELECT view_json, logs_json FROM scans WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).optional().ok().flatten()
    }
    pub fn list_scans(&self, user_id: i64, since_ts: i64, limit: i64) -> Vec<ScanRow> {
        let c = self.c();
        let Ok(mut st) = c.prepare(
            "SELECT id, source, status, score, grade, critical, high, medium, low, total, created_at FROM scans
             WHERE user_id=?1 AND deleted=0 AND created_ts>=?2 ORDER BY created_ts DESC LIMIT ?3",
        ) else {
            return vec![];
        };
        st.query_map(params![user_id, since_ts, limit], |r| {
            Ok(ScanRow {
                id: r.get(0)?,
                source: r.get(1)?,
                status: r.get(2)?,
                score: r.get(3)?,
                grade: r.get(4)?,
                critical: r.get(5)?,
                high: r.get(6)?,
                medium: r.get(7)?,
                low: r.get(8)?,
                total: r.get(9)?,
                created_at: r.get(10)?,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }
    pub fn scans_since(&self, user_id: i64, since_ts: i64) -> i64 {
        self.c().query_row("SELECT COUNT(*) FROM scans WHERE user_id=?1 AND created_ts>=?2", params![user_id, since_ts], |r| r.get(0)).unwrap_or(0)
    }
    /// Soft delete: results are wiped but the row stays so it still counts toward the usage quota.
    pub fn delete_scan(&self, id: &str) {
        let _ = self.c().execute("UPDATE scans SET deleted=1, view_json=NULL, logs_json=NULL, report_html=NULL WHERE id=?1", [id]);
    }

    // ── live-scan sites ──
    pub fn add_site(&self, user_id: i64, origin: &str, token: &str) -> Option<Site> {
        let _ = self.c().execute(
            "INSERT OR IGNORE INTO sites (user_id, origin, token, created_at) VALUES (?1,?2,?3,?4)",
            params![user_id, origin, token, chrono::Utc::now().to_rfc3339()],
        );
        self.sites(user_id).into_iter().find(|s| s.origin == origin)
    }
    pub fn sites(&self, user_id: i64) -> Vec<Site> {
        let c = self.c();
        let Ok(mut st) = c.prepare("SELECT id, origin, token, verified_at FROM sites WHERE user_id=?1 ORDER BY id DESC") else { return vec![] };
        st.query_map([user_id], |r| Ok(Site { id: r.get(0)?, origin: r.get(1)?, token: r.get(2)?, verified: r.get::<_, Option<String>>(3)?.is_some() }))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }
    pub fn site_verified(&self, id: i64) {
        let _ = self.c().execute("UPDATE sites SET verified_at=?1 WHERE id=?2", params![chrono::Utc::now().to_rfc3339(), id]);
    }
    pub fn delete_site(&self, user_id: i64, id: i64) {
        let _ = self.c().execute("DELETE FROM sites WHERE id=?1 AND user_id=?2", params![id, user_id]);
    }

    pub fn request_upgrade(&self, user_id: i64, plan: &str, billing: &str) {
        let _ = self.c().execute(
            "INSERT INTO upgrade_requests (user_id, plan, billing, created_at) VALUES (?1,?2,?3,?4)",
            params![user_id, plan, billing, chrono::Utc::now().to_rfc3339()],
        );
    }
}
