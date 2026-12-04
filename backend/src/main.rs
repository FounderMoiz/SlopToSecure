mod auth;
#[cfg(test)]
mod bench;
mod db;
mod deps;
mod dast;
mod fixer;
mod osv;
mod report;
mod rules;
mod scanner;
mod state;
mod taint;

use auth::{err, require_user, ApiError};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream::{self, BoxStream, StreamExt};
use serde::Deserialize;
use serde_json::json;
use state::{AppState, Config, OauthApp, Scan, Shared, Status};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_stream::wrappers::BroadcastStream;
use uuid::Uuid;

const MAX_UPLOAD: usize = 100 * 1024 * 1024;
/// How long project files stay on disk (needed for the auto-fix download).
const PROJECT_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_CONCURRENT_SCANS: usize = 20;
const MAX_SCANS_PER_USER_RUNNING: usize = 2;

static GITHUB_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^https://github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+?(\.git)?/?$").unwrap());

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

#[tokio::main]
async fn main() {
    let data_dir = std::path::PathBuf::from(env("DATA_DIR").unwrap_or_else(|| "data".into()));
    let work_root = data_dir.join("scans");
    let _ = std::fs::remove_dir_all(&work_root);
    std::fs::create_dir_all(&work_root).expect("create work dir");
    // One-time rename of the pre-rebrand database file.
    let db_path = data_dir.join("sloptosecure.db");
    if !db_path.exists() && data_dir.join("secureforge.db").exists() {
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::rename(data_dir.join(format!("secureforge.db{ext}")), data_dir.join(format!("sloptosecure.db{ext}")));
        }
    }
    let db = db::Db::open(&db_path).expect("open database");

    let public_url = env("PUBLIC_URL").unwrap_or_else(|| "http://localhost:3000".into()).trim_end_matches('/').to_string();
    let cfg = Config {
        cookie_secure: public_url.starts_with("https://"),
        public_url,
        trust_proxy: env("TRUST_PROXY").is_some_and(|v| v == "1" || v == "true"),
        admin_emails: env("ADMIN_EMAILS").map(|v| v.split(',').map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect()).unwrap_or_default(),
        github: match (env("GITHUB_CLIENT_ID"), env("GITHUB_CLIENT_SECRET")) {
            (Some(client_id), Some(client_secret)) => Some(OauthApp { client_id, client_secret }),
            _ => None,
        },
        google: match (env("GOOGLE_CLIENT_ID"), env("GOOGLE_CLIENT_SECRET")) {
            (Some(client_id), Some(client_secret)) => Some(OauthApp { client_id, client_secret }),
            _ => None,
        },
    };
    let on = |b: bool| if b { "on" } else { "off" };
    println!("Public URL: {}  | GitHub login: {} | Google login: {}", cfg.public_url, on(cfg.github.is_some()), on(cfg.google.is_some()));

    let state: Shared = Arc::new(AppState { scans: RwLock::new(HashMap::new()), work_root, db, cfg, limits: Mutex::new(HashMap::new()) });

    // Drop finished scans (and their project files) from memory after PROJECT_TTL; results stay in the database.
    {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(600)).await;
                let expired: Vec<Arc<Scan>> = {
                    let mut map = state.scans.write().unwrap();
                    let ids: Vec<Uuid> = map.iter().filter(|(_, s)| s.created.elapsed() > PROJECT_TTL).map(|(k, _)| *k).collect();
                    ids.iter().filter_map(|id| map.remove(id)).collect()
                };
                for s in expired {
                    let _ = tokio::fs::remove_dir_all(&s.workdir).await;
                }
            }
        });
    }

    let app = Router::new()
        .route("/api/health", get(|| async { Json(json!({ "ok": true })) }))
        .route("/api/modules", get(modules))
        .route("/api/auth/config", get(auth::config))
        .route("/api/auth/signup", post(auth::signup))
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/me", get(auth::me))
        .route("/api/auth/github", get(auth::github_start))
        .route("/api/auth/github/callback", get(auth::github_callback))
        .route("/api/auth/google", get(auth::google_start))
        .route("/api/auth/google/callback", get(auth::google_callback))
        .route("/api/billing/upgrade", post(auth::upgrade))
        .route("/api/scans", get(list_scans))
        .route("/api/scans/upload", post(upload))
        .route("/api/scans/github", post(github))
        .route("/api/scans/url", post(scan_url))
        .route("/api/sites", get(list_sites).post(add_site))
        .route("/api/sites/{id}", axum::routing::delete(delete_site))
        .route("/api/sites/{id}/verify", post(verify_site))
        .route("/api/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/api/scans/{id}/events", get(events))
        .route("/api/scans/{id}/report", get(get_report))
        .route("/api/scans/{id}/fix", post(fix))
        .route("/api/scans/{id}/compare", get(compare))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD))
        .with_state(state);

    let addr = env("BIND_ADDR").unwrap_or_else(|| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    println!("SlopToSecure API listening on http://{addr}  ({} signatures loaded)", rules::RULES.len() + deps::advisory_count());
    axum::serve(listener, app).await.unwrap();
}

async fn modules() -> Json<serde_json::Value> {
    let list: Vec<_> = rules::ALL_CATEGORIES
        .iter()
        .map(|c| {
            let n = rules::RULES.iter().filter(|r| r.cat == *c).count();
            let n = if *c == rules::Category::Dependencies { deps::advisory_count() } else { n };
            json!({ "name": c.name(), "owasp": c.owasp(), "signatures": n })
        })
        .collect();
    Json(json!({ "modules": list, "signatures": rules::RULES.len() + deps::advisory_count(), "languages": rules::LANGUAGE_NAMES }))
}

// ───────────────────────── Scan lifecycle ─────────────────────────

fn new_scan(state: &Shared, user: &db::User, source: String) -> Result<Arc<Scan>, ApiError> {
    let plan = auth::plan_of(user);
    let limit = auth::scan_limit(user);
    if auth::scans_used(state, user) >= limit {
        let period = auth::billing_of(user);
        let next = if plan.id == "free" { "Upgrade to keep scanning." } else { "Your quota resets at the start of the next period." };
        return Err(err(StatusCode::PAYMENT_REQUIRED, format!("You've used all {limit} scans in the {} plan this {period}. {next}", plan.name)));
    }
    {
        let map = state.scans.read().unwrap();
        let running: Vec<_> = map.values().filter(|s| matches!(s.snapshot().status, Status::Queued | Status::Running)).collect();
        if running.len() >= MAX_CONCURRENT_SCANS {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, "The scan engine is busy. Try again in a minute."));
        }
        if running.iter().filter(|s| s.user_id == user.id).count() >= MAX_SCANS_PER_USER_RUNNING {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, "You already have scans running. Wait for them to finish."));
        }
    }
    let id = Uuid::new_v4();
    let workdir = state.work_root.join(id.to_string());
    std::fs::create_dir_all(&workdir).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let scan = Arc::new(Scan::new(id, user.id, source, workdir));
    state.db.insert_scan(&id.to_string(), user.id, &scan.source, &scan.created_at);
    state.scans.write().unwrap().insert(id, scan.clone());
    Ok(scan)
}

fn start(state: Shared, scan: Arc<Scan>, job: scanner::Job) {
    tokio::task::spawn_blocking(move || {
        scanner::run(scan.clone(), job);
        // Persist results so history survives restarts.
        let snap = scan.snapshot();
        let status = match snap.status {
            Status::Completed => "completed",
            _ => "failed",
        };
        let view = report::view(&scan, snap);
        let html = if status == "completed" { report::html(&view) } else { String::new() };
        let c = &view.counts;
        state.db.finish_scan(
            &view.id,
            status,
            view.score as i64,
            view.grade,
            [c.critical as i64, c.high as i64, c.medium as i64, c.low as i64, c.total as i64],
            &serde_json::to_string(&view).unwrap_or_default(),
            &serde_json::to_string(&scan.logs()).unwrap_or_default(),
            &html,
        );
    });
}

async fn upload(State(state): State<Shared>, headers: HeaderMap, mut mp: Multipart) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    while let Some(mut field) = mp.next_field().await.map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))? {
        if field.name() != Some("file") {
            continue;
        }
        let filename = field.file_name().unwrap_or("upload.zip").to_string();
        if !filename.to_lowercase().ends_with(".zip") {
            return Err(err(StatusCode::BAD_REQUEST, "Please upload a .zip file"));
        }
        let display: String = filename.chars().filter(|c| !c.is_control()).take(120).collect();
        let scan = new_scan(&state, &user, format!("ZIP upload: {display}"))?;
        let zip_path = scan.workdir.join("upload.zip");
        let mut file = tokio::fs::File::create(&zip_path).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let mut size = 0usize;
        while let Some(chunk) = field.chunk().await.map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))? {
            size += chunk.len();
            if size > MAX_UPLOAD {
                return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "ZIP is larger than 100 MB"));
            }
            file.write_all(&chunk).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        }
        file.flush().await.ok();
        scan.log("info", format!("Received {display} ({:.2} MB)", size as f64 / 1_048_576.0));
        start(state.clone(), scan.clone(), scanner::Job::Zip(zip_path));
        return Ok(Json(json!({ "id": scan.id })));
    }
    Err(err(StatusCode::BAD_REQUEST, "Missing 'file' field"))
}

#[derive(Deserialize)]
struct GithubReq {
    url: String,
    /// Optional read-only token for private repositories (Team plan). Used for the clone only, never stored.
    token: Option<String>,
}

async fn github(State(state): State<Shared>, headers: HeaderMap, Json(req): Json<GithubReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    let url = req.url.trim().trim_end_matches('/').to_string();
    if !GITHUB_RE.is_match(&url) {
        return Err(err(StatusCode::BAD_REQUEST, "Enter a public GitHub repository URL like https://github.com/owner/repo"));
    }
    let token = req.token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    if let Some(t) = &token {
        if !auth::plan_of(&user).private_repos {
            return Err(err(StatusCode::PAYMENT_REQUIRED, "Private repository scanning is a Team plan feature"));
        }
        if t.len() < 20 || t.len() > 255 || !t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(err(StatusCode::BAD_REQUEST, "That doesn't look like a GitHub access token"));
        }
    }
    let scan = new_scan(&state, &user, format!("GitHub: {url}"))?;
    start(state.clone(), scan.clone(), scanner::Job::Git { url, token });
    Ok(Json(json!({ "id": scan.id })))
}

// ───────────────────────── Live URL scans ─────────────────────────

#[derive(Deserialize)]
struct SiteReq {
    url: String,
}

async fn list_sites(State(state): State<Shared>, headers: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    Ok(Json(json!({ "sites": state.db.sites(user.id), "verify_file": dast::VERIFY_FILE, "verify_meta": dast::VERIFY_META })))
}

async fn add_site(State(state): State<Shared>, headers: HeaderMap, Json(req): Json<SiteReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    let origin = dast::normalize_origin(&req.url).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    if state.db.sites(user.id).len() >= 20 {
        return Err(err(StatusCode::BAD_REQUEST, "You can add up to 20 sites"));
    }
    let token = format!("sts-{}", &auth::random_token()[..32]);
    let site = state.db.add_site(user.id, &origin, &token).ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "Could not save the site"))?;
    Ok(Json(json!({ "site": site, "verify_file": dast::VERIFY_FILE, "verify_meta": dast::VERIFY_META })))
}

async fn delete_site(State(state): State<Shared>, headers: HeaderMap, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    state.db.delete_site(user.id, id);
    Ok(Json(json!({ "ok": true })))
}

async fn verify_site(State(state): State<Shared>, headers: HeaderMap, Path(id): Path<i64>) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    if !auth::rate_ok(&state, format!("verify:{}", user.id), 20, Duration::from_secs(600)) {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "Too many verification attempts. Try again in a few minutes."));
    }
    let site = state.db.sites(user.id).into_iter().find(|s| s.id == id).ok_or_else(|| err(StatusCode::NOT_FOUND, "Site not found"))?;
    let (origin, token) = (site.origin.clone(), site.token.clone());
    let ok = tokio::task::spawn_blocking(move || dast::verify_ownership(&origin, &token))
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    if ok {
        state.db.site_verified(id);
        Ok(Json(json!({ "verified": true })))
    } else {
        Err(err(StatusCode::BAD_REQUEST, format!("Verification token not found on {}. Add the meta tag to your home page or upload the file, deploy, and try again.", site.origin)))
    }
}

#[derive(Deserialize)]
struct UrlScanReq {
    site_id: i64,
}

async fn scan_url(State(state): State<Shared>, headers: HeaderMap, Json(req): Json<UrlScanReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    let site = state.db.sites(user.id).into_iter().find(|s| s.id == req.site_id).ok_or_else(|| err(StatusCode::NOT_FOUND, "Site not found"))?;
    if !site.verified {
        return Err(err(StatusCode::FORBIDDEN, "Verify that you own this site before scanning it"));
    }
    let scan = new_scan(&state, &user, format!("Live: {}", site.origin))?;
    start(state.clone(), scan.clone(), scanner::Job::Url(site.origin));
    Ok(Json(json!({ "id": scan.id })))
}

async fn list_scans(State(state): State<Shared>, headers: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    let since = db::now_ts() - auth::plan_of(&user).history_days as i64 * 86_400;
    Ok(Json(json!({ "scans": state.db.list_scans(user.id, since, 100) })))
}

/// Ownership check: returns the in-memory scan if it is still loaded.
fn authorize(state: &Shared, user: &db::User, id: &str) -> Result<Option<Arc<Scan>>, ApiError> {
    let uuid = Uuid::parse_str(id).map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid scan id"))?;
    let owner = state.db.scan_owner(&uuid.to_string()).ok_or_else(|| err(StatusCode::NOT_FOUND, "Scan not found"))?;
    if owner != user.id {
        return Err(err(StatusCode::NOT_FOUND, "Scan not found"));
    }
    Ok(state.scans.read().unwrap().get(&uuid).cloned())
}

async fn get_scan(State(state): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Result<Response, ApiError> {
    let user = require_user(&state, &headers)?;
    let mut v: serde_json::Value = match authorize(&state, &user, &id)? {
        Some(scan) => serde_json::to_value(report::view(&scan, scan.snapshot())).unwrap_or_default(),
        None => state
            .db
            .scan_json(&id)
            .and_then(|(v, _)| v)
            .and_then(|v| serde_json::from_str(&v).ok())
            .ok_or_else(|| err(StatusCode::GONE, "This scan was interrupted by a server restart. Please run it again."))?,
    };
    if !auth::plan_of(&user).autofix {
        report::redact_fixes(&mut v);
    }
    Ok(Json(v).into_response())
}

async fn delete_scan(State(state): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    if let Some(scan) = authorize(&state, &user, &id)? {
        if matches!(scan.snapshot().status, Status::Running | Status::Queued) {
            return Err(err(StatusCode::CONFLICT, "Wait for the scan to finish before deleting it"));
        }
        state.scans.write().unwrap().remove(&scan.id);
        let _ = tokio::fs::remove_dir_all(&scan.workdir).await;
    }
    state.db.delete_scan(&id);
    Ok(Json(json!({ "ok": true })))
}

async fn events(State(state): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    let user = require_user(&state, &headers)?;
    let s: BoxStream<'static, Result<Event, Infallible>> = match authorize(&state, &user, &id)? {
        Some(scan) => {
            let (history, rx) = scan.subscribe();
            let to_event = |l: state::LogLine| Ok::<_, Infallible>(Event::default().json_data(&l).unwrap_or_default());
            let live = BroadcastStream::new(rx).filter_map(|r| async move { r.ok() });
            stream::iter(history).chain(live).map(to_event).boxed()
        }
        None => {
            let logs: Vec<serde_json::Value> = state.db.scan_json(&id).and_then(|(_, l)| l).and_then(|l| serde_json::from_str(&l).ok()).unwrap_or_default();
            stream::iter(logs).map(|l| Ok::<_, Infallible>(Event::default().json_data(&l).unwrap_or_default())).boxed()
        }
    };
    // no-transform stops proxies (Next.js rewrites, Caddy, Cloudflare) from gzip-buffering the
    // stream; X-Accel-Buffering does the same for nginx.
    Ok((
        [(header::CACHE_CONTROL, "no-cache, no-transform"), (header::HeaderName::from_static("x-accel-buffering"), "no")],
        Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))),
    ))
}

#[derive(Deserialize)]
struct ReportQuery {
    format: Option<String>,
}

async fn get_report(State(state): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<ReportQuery>) -> Result<Response, ApiError> {
    let user = require_user(&state, &headers)?;
    let plan = auth::plan_of(&user);
    authorize(&state, &user, &id)?;
    let short = &id[..8.min(id.len())];
    let json_fmt = q.format.as_deref() == Some("json");
    if json_fmt && !plan.json_export {
        return Err(err(StatusCode::PAYMENT_REQUIRED, "JSON export is available on the Pro plan"));
    }
    let body = if json_fmt { state.db.scan_json(&id).and_then(|(v, _)| v) } else { state.db.scan_report_html(&id) };
    let body = if !json_fmt && !plan.autofix { body.map(|h| report::strip_fixes(&h)) } else { body };
    let body = body.filter(|b| !b.is_empty()).ok_or_else(|| err(StatusCode::CONFLICT, "Scan is not finished yet"))?;
    let (ctype, ext) = if json_fmt { ("application/json", "json") } else { ("text/html; charset=utf-8", "html") };
    Ok((
        [
            (header::CONTENT_TYPE, ctype.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"security-report-{short}.{ext}\"")),
        ],
        body,
    )
        .into_response())
}

#[derive(Deserialize, Default)]
struct FixReq {
    ids: Option<Vec<String>>,
}

async fn fix(State(state): State<Shared>, headers: HeaderMap, Path(id): Path<String>, body: Option<Json<FixReq>>) -> Result<Response, ApiError> {
    let user = require_user(&state, &headers)?;
    if !auth::plan_of(&user).autofix {
        return Err(err(StatusCode::PAYMENT_REQUIRED, "Auto-fix is available on the Pro and Team plans"));
    }
    let scan = authorize(&state, &user, &id)?.ok_or_else(|| err(StatusCode::GONE, "Project files are kept for 24 hours. Run the scan again to download fixes."))?;
    let snap = scan.snapshot();
    if snap.status != Status::Completed {
        return Err(err(StatusCode::CONFLICT, "Scan is not finished yet"));
    }
    let project = scan.project_dir.lock().unwrap().clone().ok_or_else(|| err(StatusCode::GONE, "Project files are no longer available"))?;
    let ids: Option<HashSet<String>> = body.and_then(|b| b.0.ids).filter(|v| !v.is_empty()).map(|v| v.into_iter().collect());
    let result = tokio::task::spawn_blocking(move || fixer::build_fixed_zip(&project, &snap.findings, ids.as_ref(), osv::enabled()))
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let v = &result.verification;
    scan.log("ok", format!("Auto-fix: applied {} fix(es), {} skipped", result.applied, result.skipped));
    scan.log(
        if v.still_present + v.new_issues == 0 { "ok" } else { "warn" },
        format!(
            "Fix verification (full re-scan): {} verified, {} still detected, {} new issue(s) · score {} → {} ({})",
            v.verified, v.still_present, v.new_issues, v.score_before, v.score_after, v.grade_after
        ),
    );
    let short = scan.id.to_string()[..8].to_string();
    Ok(Response::builder()
        .header("x-fix-verification", serde_json::to_string(v).unwrap_or_default())
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"fixed-project-{short}.zip\""))
        .header("x-fixes-applied", result.applied.to_string())
        .header("x-fixes-skipped", result.skipped.to_string())
        .body(Body::from(result.zip))
        .unwrap())
}

fn fingerprint(f: &serde_json::Value) -> (String, String, String) {
    let g = |k: &str| f.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    (g("rule_id"), g("file"), g("snippet"))
}

fn at_line(f: &serde_json::Value) -> (String, String, u64) {
    let g = |k: &str| f.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    (g("rule_id"), g("file"), f.get("line").and_then(|v| v.as_u64()).unwrap_or(0))
}

fn brief(f: &serde_json::Value) -> serde_json::Value {
    json!({ "title": f["title"], "severity": f["severity"], "file": f["file"], "line": f["line"] })
}

/// Team plan: what changed since the previous scan of the same project.
async fn compare(State(state): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    if !auth::plan_of(&user).scan_compare {
        return Err(err(StatusCode::PAYMENT_REQUIRED, "Scan comparison is a Team plan feature"));
    }
    authorize(&state, &user, &id)?;
    let current: serde_json::Value = state
        .db
        .scan_json(&id)
        .and_then(|(v, _)| v)
        .and_then(|v| serde_json::from_str(&v).ok())
        .ok_or_else(|| err(StatusCode::CONFLICT, "Scan is not finished yet"))?;
    let Some((prev_id, prev_at, prev_json)) = state.db.previous_scan(user.id, &id) else {
        return Ok(Json(json!({ "previous": null })));
    };
    let prev: serde_json::Value = serde_json::from_str(&prev_json).unwrap_or_default();
    let list = |v: &serde_json::Value| v["findings"].as_array().cloned().unwrap_or_default();
    let (cur_f, prev_f) = (list(&current), list(&prev));
    // Same issue = same rule in the same file with the same code, or (if the line was edited) at the same line.
    let keys = |l: &[serde_json::Value]| -> (HashSet<(String, String, String)>, HashSet<(String, String, u64)>) {
        (l.iter().map(fingerprint).collect(), l.iter().map(at_line).collect())
    };
    let (prev_code, prev_line) = keys(&prev_f);
    let (cur_code, cur_line) = keys(&cur_f);
    let new_issues: Vec<_> = cur_f.iter().filter(|f| !prev_code.contains(&fingerprint(f)) && !prev_line.contains(&at_line(f))).map(brief).collect();
    let fixed: Vec<_> = prev_f.iter().filter(|f| !cur_code.contains(&fingerprint(f)) && !cur_line.contains(&at_line(f))).map(brief).collect();
    Ok(Json(json!({
        "previous": { "id": prev_id, "created_at": prev_at, "score": prev["score"], "grade": prev["grade"] },
        "score_before": prev["score"],
        "score_after": current["score"],
        "new_issues": new_issues,
        "fixed": fixed,
    })))
}
