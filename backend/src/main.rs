mod deps;
mod fixer;
mod report;
mod rules;
mod scanner;
mod state;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream::{self, Stream, StreamExt};
use serde::Deserialize;
use serde_json::json;
use state::{AppState, Scan, Shared, Status};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::cors::{AllowOrigin, CorsLayer};
use uuid::Uuid;

const MAX_UPLOAD: usize = 100 * 1024 * 1024;
const SCAN_TTL: Duration = Duration::from_secs(2 * 60 * 60);
const MAX_CONCURRENT_SCANS: usize = 50;

static GITHUB_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^https://github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+?(\.git)?/?$").unwrap());

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    (code, Json(json!({ "error": msg.into() })))
}

#[tokio::main]
async fn main() {
    // Scan workspaces live next to the backend by default (override with WORK_DIR).
    let work_root = std::env::var("WORK_DIR").map(std::path::PathBuf::from).unwrap_or_else(|_| std::path::PathBuf::from("data/scans"));
    let _ = std::fs::remove_dir_all(&work_root);
    std::fs::create_dir_all(&work_root).expect("create work dir");

    let state: Shared = Arc::new(AppState { scans: RwLock::new(HashMap::new()), work_root });

    // Background cleanup of old scans and their files.
    {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(300)).await;
                let expired: Vec<Arc<Scan>> = {
                    let mut map = state.scans.write().unwrap();
                    let ids: Vec<Uuid> = map.iter().filter(|(_, s)| s.created.elapsed() > SCAN_TTL).map(|(k, _)| *k).collect();
                    ids.iter().filter_map(|id| map.remove(id)).collect()
                };
                for s in expired {
                    let _ = tokio::fs::remove_dir_all(&s.workdir).await;
                }
            }
        });
    }

    let origins = std::env::var("FRONTEND_ORIGIN").unwrap_or_else(|_| "http://localhost:3000,http://127.0.0.1:3000".into());
    let origins: Vec<HeaderValue> = origins.split(',').filter_map(|o| o.trim().parse().ok()).collect();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE])
        .expose_headers([header::CONTENT_DISPOSITION, "x-fixes-applied".parse().unwrap(), "x-fixes-skipped".parse().unwrap()]);

    let app = Router::new()
        .route("/api/health", get(|| async { Json(json!({ "ok": true })) }))
        .route("/api/modules", get(modules))
        .route("/api/scans/upload", post(upload))
        .route("/api/scans/github", post(github))
        .route("/api/scans/{id}", get(get_scan))
        .route("/api/scans/{id}/events", get(events))
        .route("/api/scans/{id}/report", get(get_report))
        .route("/api/scans/{id}/fix", post(fix))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD))
        .layer(cors)
        .with_state(state);

    let addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    println!("SecureForge API listening on http://{addr}  ({} signatures loaded)", rules::RULES.len());
    axum::serve(listener, app).await.unwrap();
}

async fn modules() -> Json<serde_json::Value> {
    let list: Vec<_> = rules::ALL_CATEGORIES
        .iter()
        .map(|c| {
            let n = rules::RULES.iter().filter(|r| r.cat == *c).count();
            json!({ "name": c.name(), "owasp": c.owasp(), "signatures": n })
        })
        .collect();
    Json(json!({ "modules": list, "signatures": rules::RULES.len() + deps::advisory_count() }))
}

fn new_scan(state: &Shared, source: String) -> Result<Arc<Scan>, ApiError> {
    let running = state.scans.read().unwrap().values().filter(|s| matches!(s.snapshot().status, Status::Queued | Status::Running)).count();
    if running >= MAX_CONCURRENT_SCANS {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "Too many scans running, try again in a minute"));
    }
    let id = Uuid::new_v4();
    let workdir = state.work_root.join(id.to_string());
    std::fs::create_dir_all(&workdir).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let scan = Arc::new(Scan::new(id, source, workdir));
    state.scans.write().unwrap().insert(id, scan.clone());
    Ok(scan)
}

fn start(scan: Arc<Scan>, job: scanner::Job) {
    tokio::task::spawn_blocking(move || scanner::run(scan, job));
}

async fn upload(State(state): State<Shared>, mut mp: Multipart) -> Result<Json<serde_json::Value>, ApiError> {
    while let Some(mut field) = mp.next_field().await.map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))? {
        if field.name() != Some("file") {
            continue;
        }
        let filename = field.file_name().unwrap_or("upload.zip").to_string();
        if !filename.to_lowercase().ends_with(".zip") {
            return Err(err(StatusCode::BAD_REQUEST, "Please upload a .zip file"));
        }
        let display: String = filename.chars().filter(|c| !c.is_control()).take(120).collect();
        let scan = new_scan(&state, format!("ZIP upload: {display}"))?;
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
        start(scan.clone(), scanner::Job::Zip(zip_path));
        return Ok(Json(json!({ "id": scan.id })));
    }
    Err(err(StatusCode::BAD_REQUEST, "Missing 'file' field"))
}

#[derive(Deserialize)]
struct GithubReq {
    url: String,
}

async fn github(State(state): State<Shared>, Json(req): Json<GithubReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let url = req.url.trim().trim_end_matches('/').to_string();
    if !GITHUB_RE.is_match(&url) {
        return Err(err(StatusCode::BAD_REQUEST, "Enter a public GitHub repository URL like https://github.com/owner/repo"));
    }
    let scan = new_scan(&state, format!("GitHub: {url}"))?;
    start(scan.clone(), scanner::Job::Git(url));
    Ok(Json(json!({ "id": scan.id })))
}

fn find(state: &Shared, id: &str) -> Result<Arc<Scan>, ApiError> {
    let id = Uuid::parse_str(id).map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid scan id"))?;
    state.scans.read().unwrap().get(&id).cloned().ok_or_else(|| err(StatusCode::NOT_FOUND, "Scan not found (scans expire after 2 hours)"))
}

async fn get_scan(State(state): State<Shared>, Path(id): Path<String>) -> Result<Json<report::ScanView>, ApiError> {
    let scan = find(&state, &id)?;
    let snap = scan.snapshot();
    Ok(Json(report::view(&scan, snap)))
}

async fn events(State(state): State<Shared>, Path(id): Path<String>) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let scan = find(&state, &id)?;
    let (history, rx) = scan.subscribe();
    let to_event = |l: state::LogLine| Ok::<_, Infallible>(Event::default().json_data(&l).unwrap_or_default());
    let live = BroadcastStream::new(rx).filter_map(|r| async move { r.ok() });
    let s = stream::iter(history).chain(live).map(to_event);
    Ok(Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

#[derive(Deserialize)]
struct ReportQuery {
    format: Option<String>,
}

async fn get_report(State(state): State<Shared>, Path(id): Path<String>, Query(q): Query<ReportQuery>) -> Result<Response, ApiError> {
    let scan = find(&state, &id)?;
    let snap = scan.snapshot();
    if snap.status != Status::Completed {
        return Err(err(StatusCode::CONFLICT, "Scan is not finished yet"));
    }
    let v = report::view(&scan, snap);
    let short = &v.id[..8];
    let resp = match q.format.as_deref().unwrap_or("html") {
        "json" => (
            [
                (header::CONTENT_TYPE, "application/json".to_string()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"security-report-{short}.json\"")),
            ],
            serde_json::to_string_pretty(&v).unwrap_or_default(),
        )
            .into_response(),
        _ => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"security-report-{short}.html\"")),
            ],
            report::html(&v),
        )
            .into_response(),
    };
    Ok(resp)
}

#[derive(Deserialize, Default)]
struct FixReq {
    ids: Option<Vec<String>>,
}

async fn fix(State(state): State<Shared>, Path(id): Path<String>, body: Option<Json<FixReq>>) -> Result<Response, ApiError> {
    let scan = find(&state, &id)?;
    let snap = scan.snapshot();
    if snap.status != Status::Completed {
        return Err(err(StatusCode::CONFLICT, "Scan is not finished yet"));
    }
    let project = scan.project_dir.lock().unwrap().clone().ok_or_else(|| err(StatusCode::GONE, "Project files are no longer available"))?;
    let ids: Option<HashSet<String>> = body.and_then(|b| b.0.ids).filter(|v| !v.is_empty()).map(|v| v.into_iter().collect());
    let scan2 = scan.clone();
    let result = tokio::task::spawn_blocking(move || fixer::build_fixed_zip(&project, &snap.findings, ids.as_ref()))
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    scan2.log("ok", format!("Auto-fix: applied {} fix(es), {} skipped → fixed project packaged", result.applied, result.skipped));
    let short = scan.id.to_string()[..8].to_string();
    Ok(Response::builder()
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"fixed-project-{short}.zip\""))
        .header("x-fixes-applied", result.applied.to_string())
        .header("x-fixes-skipped", result.skipped.to_string())
        .body(Body::from(result.zip))
        .unwrap())
}
