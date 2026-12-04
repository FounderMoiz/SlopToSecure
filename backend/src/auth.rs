//! Accounts: email/password (argon2), GitHub OAuth, cookie sessions, plans and brute-force limits.

use crate::db::User;
use crate::state::Shared;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| hash_password("timing-equalizer-password"));

pub const SESSION_COOKIE: &str = "sts_session";
const OAUTH_COOKIE: &str = "sts_oauth_state";
const GOOGLE_COOKIE: &str = "sts_google_state";
const SESSION_TTL: i64 = 30 * 24 * 3600;

pub type ApiError = (StatusCode, Json<serde_json::Value>);
pub fn err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    (code, Json(json!({ "error": msg.into() })))
}

// ───────────────────────── Plans ─────────────────────────
#[derive(Serialize, Clone, Copy)]
pub struct Plan {
    pub id: &'static str,
    pub name: &'static str,
    pub price_month: u32,
    pub price_week: u32,
    /// Scan quota per calendar month (monthly billing) or per ISO week (weekly billing).
    pub scans_per_month: i64,
    pub scans_per_week: i64,
    /// Rule-based fixes are shown and applied (fixed lines, one-click fixed ZIP).
    pub autofix: bool,
    /// Every applied fix is proven by a full re-scan of the patched project.
    pub verified_fix: bool,
    pub json_export: bool,
    /// Scan private GitHub repositories with a read-only access token.
    pub private_repos: bool,
    /// Compare a scan with the previous scan of the same project (new vs. fixed issues).
    pub scan_compare: bool,
    pub history_days: u32,
}

pub const PLANS: &[Plan] = &[
    Plan { id: "free", name: "Free", price_month: 0, price_week: 0, scans_per_month: 5, scans_per_week: 5, autofix: false, verified_fix: false, json_export: false, private_repos: false, scan_compare: false, history_days: 7 },
    Plan { id: "pro", name: "Pro", price_month: 19, price_week: 6, scans_per_month: 150, scans_per_week: 40, autofix: true, verified_fix: true, json_export: true, private_repos: false, scan_compare: false, history_days: 365 },
    Plan { id: "team", name: "Team", price_month: 59, price_week: 18, scans_per_month: 600, scans_per_week: 150, autofix: true, verified_fix: true, json_export: true, private_repos: true, scan_compare: true, history_days: 365 },
];

pub fn plan_of(user: &User) -> Plan {
    *PLANS.iter().find(|p| p.id == user.plan).unwrap_or(&PLANS[0])
}

/// Free accounts are always counted per month; paid accounts per their billing period.
pub fn billing_of(user: &User) -> &'static str {
    if user.plan != "free" && user.billing == "week" {
        "week"
    } else {
        "month"
    }
}

fn period_start_ts(period: &str) -> i64 {
    use chrono::Datelike;
    let n = chrono::Utc::now();
    let day = if period == "week" {
        n.date_naive() - chrono::Duration::days(n.weekday().num_days_from_monday() as i64)
    } else {
        chrono::NaiveDate::from_ymd_opt(n.year(), n.month(), 1).unwrap()
    };
    day.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp()
}

pub fn scan_limit(user: &User) -> i64 {
    let p = plan_of(user);
    if billing_of(user) == "week" { p.scans_per_week } else { p.scans_per_month }
}

/// Counts every scan started this period, including deleted ones, so deleting history never refunds quota.
pub fn scans_used(state: &Shared, user: &User) -> i64 {
    state.db.scans_since(user.id, period_start_ts(billing_of(user)))
}

// ───────────────────────── Helpers ─────────────────────────
pub fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn sha(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn hash_password(pw: &str) -> String {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Argon2::default().hash_password(pw.as_bytes(), &salt).expect("argon2").to_string()
}

fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash).map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

fn set_cookie(state: &Shared, name: &str, value: &str, max_age: i64) -> String {
    let secure = if state.cfg.cookie_secure { "; Secure" } else { "" };
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

pub fn current_user(state: &Shared, headers: &HeaderMap) -> Option<User> {
    let token = cookie_value(headers, SESSION_COOKIE)?;
    let uid = state.db.session_user(&sha(&token))?;
    state.db.user_by_id(uid)
}

pub fn require_user(state: &Shared, headers: &HeaderMap) -> Result<User, ApiError> {
    current_user(state, headers).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Please log in"))
}

fn client_ip(state: &Shared, headers: &HeaderMap) -> String {
    if state.cfg.trust_proxy {
        if let Some(ip) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()) {
            return ip.trim().to_string();
        }
    }
    "local".into()
}

/// Sliding-window limiter: returns false once `max` hits happened within `window`.
pub fn rate_ok(state: &Shared, key: String, max: usize, window: Duration) -> bool {
    let mut map = state.limits.lock().unwrap();
    let now = Instant::now();
    let v = map.entry(key).or_default();
    v.retain(|t| now.duration_since(*t) < window);
    if v.len() >= max {
        return false;
    }
    v.push(now);
    if map.len() > 50_000 {
        map.retain(|_, v| v.last().is_some_and(|t| now.duration_since(*t) < Duration::from_secs(3600)));
    }
    true
}

fn start_session(state: &Shared, user_id: i64) -> String {
    let token = random_token();
    state.db.create_session(&sha(&token), user_id, SESSION_TTL);
    set_cookie(state, SESSION_COOKIE, &token, SESSION_TTL)
}

fn initial_plan(state: &Shared, email: &str) -> &'static str {
    if state.cfg.admin_emails.iter().any(|a| a.eq_ignore_ascii_case(email)) {
        "team"
    } else {
        "free"
    }
}

#[derive(Serialize)]
pub struct Me {
    pub user: User,
    pub plan: Plan,
    pub billing: &'static str,
    pub scans_used: i64,
    pub scan_limit: i64,
}

pub fn me_of(state: &Shared, user: User) -> Me {
    // Admins configured via ADMIN_EMAILS always get the top plan.
    let mut user = user;
    if initial_plan(state, &user.email) == "team" && user.plan != "team" {
        state.db.set_plan(user.id, "team");
        user.plan = "team".into();
    }
    Me { plan: plan_of(&user), billing: billing_of(&user), scans_used: scans_used(state, &user), scan_limit: scan_limit(&user), user }
}

// ───────────────────────── Handlers ─────────────────────────
#[derive(Deserialize)]
pub struct SignupReq {
    email: String,
    password: String,
    name: Option<String>,
}

pub async fn signup(State(state): State<Shared>, headers: HeaderMap, Json(req): Json<SignupReq>) -> Result<Response, ApiError> {
    if !rate_ok(&state, format!("signup:{}", client_ip(&state, &headers)), 10, Duration::from_secs(3600)) {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "Too many sign-ups from this network. Try again later."));
    }
    let email = req.email.trim().to_lowercase();
    let valid_email = email.len() <= 254 && email.split_once('@').is_some_and(|(a, d)| !a.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.'));
    if !valid_email {
        return Err(err(StatusCode::BAD_REQUEST, "Enter a valid email address"));
    }
    if req.password.chars().count() < 8 || req.password.len() > 256 {
        return Err(err(StatusCode::BAD_REQUEST, "Password must be at least 8 characters"));
    }
    if state.db.user_by_email(&email).is_some() {
        return Err(err(StatusCode::CONFLICT, "An account with this email already exists. Log in instead."));
    }
    let name: String = req.name.unwrap_or_default().trim().chars().filter(|c| !c.is_control()).take(80).collect();
    let name = if name.is_empty() { email.split('@').next().unwrap_or("").to_string() } else { name };
    let pw = req.password.clone();
    let hash = tokio::task::spawn_blocking(move || hash_password(&pw)).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let id = state
        .db
        .create_user(&email, &name, Some(&hash), None, None, initial_plan(&state, &email))
        .map_err(|_| err(StatusCode::CONFLICT, "Could not create account"))?;
    let cookie = start_session(&state, id);
    let user = state.db.user_by_id(id).ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "user missing"))?;
    Ok(([(header::SET_COOKIE, cookie)], Json(me_of(&state, user))).into_response())
}

#[derive(Deserialize)]
pub struct LoginReq {
    email: String,
    password: String,
}

pub async fn login(State(state): State<Shared>, headers: HeaderMap, Json(req): Json<LoginReq>) -> Result<Response, ApiError> {
    let email = req.email.trim().to_lowercase();
    let ip = client_ip(&state, &headers);
    if !rate_ok(&state, format!("login-ip:{ip}"), 30, Duration::from_secs(900)) || !rate_ok(&state, format!("login:{email}"), 8, Duration::from_secs(900)) {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "Too many login attempts. Wait 15 minutes and try again."));
    }
    let user = state.db.user_by_email(&email);
    let hash = user.as_ref().and_then(|u| u.password_hash.clone());
    let pw = req.password.clone();
    // Always run a hash verification so response time doesn't reveal whether the email exists.
    let ok = tokio::task::spawn_blocking(move || match hash {
        Some(h) => verify_password(&pw, &h),
        None => {
            let _ = verify_password(&pw, &DUMMY_HASH);
            false
        }
    })
    .await
    .unwrap_or(false);
    let Some(user) = user.filter(|_| ok) else {
        return Err(err(StatusCode::UNAUTHORIZED, "Wrong email or password"));
    };
    let cookie = start_session(&state, user.id);
    Ok(([(header::SET_COOKIE, cookie)], Json(me_of(&state, user))).into_response())
}

pub async fn logout(State(state): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(t) = cookie_value(&headers, SESSION_COOKIE) {
        state.db.delete_session(&sha(&t));
    }
    ([(header::SET_COOKIE, set_cookie(&state, SESSION_COOKIE, "", 0))], Json(json!({ "ok": true }))).into_response()
}

pub async fn me(State(state): State<Shared>, headers: HeaderMap) -> Result<Json<Me>, ApiError> {
    let user = require_user(&state, &headers)?;
    Ok(Json(me_of(&state, user)))
}

pub async fn config(State(state): State<Shared>) -> Json<serde_json::Value> {
    Json(json!({ "github_login": state.cfg.github.is_some(), "google_login": state.cfg.google.is_some(), "plans": PLANS }))
}

#[derive(Deserialize)]
pub struct UpgradeReq {
    plan: String,
    billing: Option<String>,
}

pub async fn upgrade(State(state): State<Shared>, headers: HeaderMap, Json(req): Json<UpgradeReq>) -> Result<Json<serde_json::Value>, ApiError> {
    let user = require_user(&state, &headers)?;
    if !PLANS.iter().any(|p| p.id == req.plan && p.price_month > 0) {
        return Err(err(StatusCode::BAD_REQUEST, "Unknown plan"));
    }
    let billing = match req.billing.as_deref() {
        Some("week") => "week",
        None | Some("month") => "month",
        Some(_) => return Err(err(StatusCode::BAD_REQUEST, "Billing must be week or month")),
    };
    state.db.request_upgrade(user.id, &req.plan, billing);
    Ok(Json(json!({ "ok": true, "message": "You're on the list. We'll email you as soon as paid plans open." })))
}

// ───────────────────────── GitHub OAuth ─────────────────────────
pub async fn github_start(State(state): State<Shared>) -> Result<Response, ApiError> {
    let gh = state.cfg.github.as_ref().ok_or_else(|| err(StatusCode::NOT_FOUND, "GitHub login is not configured"))?;
    let st = random_token();
    let redirect = format!("{}/api/auth/github/callback", state.cfg.public_url);
    let url = format!(
        "https://github.com/login/oauth/authorize?client_id={}&redirect_uri={}&scope=read:user%20user:email&state={}",
        gh.client_id,
        enc(&redirect),
        st
    );
    Ok(([(header::SET_COOKIE, set_cookie(&state, OAUTH_COOKIE, &st, 600))], Redirect::to(&url)).into_response())
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[derive(Deserialize)]
pub struct CallbackQ {
    code: Option<String>,
    state: Option<String>,
}

#[derive(Deserialize)]
struct GhToken {
    access_token: Option<String>,
}
#[derive(Deserialize)]
struct GhUser {
    id: i64,
    login: String,
    name: Option<String>,
    avatar_url: Option<String>,
}
#[derive(Deserialize)]
struct GhEmail {
    email: String,
    primary: bool,
    verified: bool,
}

pub async fn github_callback(State(state): State<Shared>, headers: HeaderMap, Query(q): Query<CallbackQ>) -> Response {
    let fail = |msg: &str| Redirect::to(&format!("/login?error={}", enc(msg))).into_response();
    let Some(gh) = state.cfg.github.clone() else { return fail("GitHub login is not configured") };
    let expected = cookie_value(&headers, OAUTH_COOKIE);
    let (Some(code), Some(st)) = (q.code, q.state) else { return fail("GitHub login was cancelled") };
    if expected.as_deref() != Some(st.as_str()) {
        return fail("Login session expired, please try again");
    }
    let client = reqwest::Client::builder().user_agent("SlopToSecure").timeout(Duration::from_secs(15)).build().unwrap();
    let token: Option<String> = async {
        client
            .post("https://github.com/login/oauth/access_token")
            .header("Accept", "application/json")
            .form(&[("client_id", gh.client_id.as_str()), ("client_secret", gh.client_secret.as_str()), ("code", code.as_str())])
            .send()
            .await
            .ok()?
            .json::<GhToken>()
            .await
            .ok()?
            .access_token
    }
    .await;
    let Some(token) = token else { return fail("GitHub did not accept the login") };
    let gh_user: Option<GhUser> = async { client.get("https://api.github.com/user").bearer_auth(&token).send().await.ok()?.json().await.ok() }.await;
    let Some(gh_user) = gh_user else { return fail("Could not read your GitHub profile") };
    let emails: Vec<GhEmail> = async { client.get("https://api.github.com/user/emails").bearer_auth(&token).send().await.ok()?.json().await.ok() }
        .await
        .unwrap_or_default();
    let verified_email = emails.iter().find(|e| e.primary && e.verified).or_else(|| emails.iter().find(|e| e.verified)).map(|e| e.email.to_lowercase());

    let user_id = if let Some(u) = state.db.user_by_github(gh_user.id) {
        u.id
    } else if let Some(email) = verified_email {
        if let Some(u) = state.db.user_by_email(&email) {
            state.db.link_github(u.id, gh_user.id, gh_user.avatar_url.as_deref());
            u.id
        } else {
            let name = gh_user.name.clone().unwrap_or(gh_user.login.clone());
            match state.db.create_user(&email, &name, None, Some(gh_user.id), gh_user.avatar_url.as_deref(), initial_plan(&state, &email)) {
                Ok(id) => id,
                Err(_) => return fail("Could not create your account"),
            }
        }
    } else {
        return fail("Your GitHub account has no verified email");
    };
    oauth_done(&state, user_id, OAUTH_COOKIE)
}

/// Logs the user in after an OAuth flow and clears its one-time state cookie.
fn oauth_done(state: &Shared, user_id: i64, state_cookie: &str) -> Response {
    let session = start_session(state, user_id);
    let clear_state = set_cookie(state, state_cookie, "", 0);
    let mut resp = Redirect::to("/dashboard").into_response();
    resp.headers_mut().append(header::SET_COOKIE, session.parse().unwrap());
    resp.headers_mut().append(header::SET_COOKIE, clear_state.parse().unwrap());
    resp
}

// ───────────────────────── Google OAuth (OpenID Connect) ─────────────────────────
fn google_redirect(state: &Shared) -> String {
    format!("{}/api/auth/google/callback", state.cfg.public_url)
}

pub async fn google_start(State(state): State<Shared>) -> Result<Response, ApiError> {
    let g = state.cfg.google.as_ref().ok_or_else(|| err(StatusCode::NOT_FOUND, "Google login is not configured"))?;
    let st = random_token();
    let url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?client_id={}&redirect_uri={}&response_type=code&scope=openid%20email%20profile&state={}&prompt=select_account",
        enc(&g.client_id),
        enc(&google_redirect(&state)),
        st
    );
    Ok(([(header::SET_COOKIE, set_cookie(&state, GOOGLE_COOKIE, &st, 600))], Redirect::to(&url)).into_response())
}

#[derive(Deserialize)]
struct GoogleUser {
    sub: String,
    email: Option<String>,
    email_verified: Option<bool>,
    name: Option<String>,
    picture: Option<String>,
}

pub async fn google_callback(State(state): State<Shared>, headers: HeaderMap, Query(q): Query<CallbackQ>) -> Response {
    let fail = |msg: &str| Redirect::to(&format!("/login?error={}", enc(msg))).into_response();
    let Some(g) = state.cfg.google.clone() else { return fail("Google login is not configured") };
    let expected = cookie_value(&headers, GOOGLE_COOKIE);
    let (Some(code), Some(st)) = (q.code, q.state) else { return fail("Google login was cancelled") };
    if expected.as_deref() != Some(st.as_str()) {
        return fail("Login session expired, please try again");
    }
    let client = reqwest::Client::builder().user_agent("SlopToSecure").timeout(Duration::from_secs(15)).build().unwrap();
    let redirect = google_redirect(&state);
    let token: Option<String> = async {
        client
            .post("https://oauth2.googleapis.com/token")
            .form(&[
                ("code", code.as_str()),
                ("client_id", g.client_id.as_str()),
                ("client_secret", g.client_secret.as_str()),
                ("redirect_uri", redirect.as_str()),
                ("grant_type", "authorization_code"),
            ])
            .send()
            .await
            .ok()?
            .json::<GhToken>()
            .await
            .ok()?
            .access_token
    }
    .await;
    let Some(token) = token else { return fail("Google did not accept the login") };
    let gu: Option<GoogleUser> =
        async { client.get("https://openidconnect.googleapis.com/v1/userinfo").bearer_auth(&token).send().await.ok()?.json().await.ok() }.await;
    let Some(gu) = gu else { return fail("Could not read your Google profile") };
    // Only a Google-verified email may sign in to (or get linked with) an account using that email.
    let Some(email) = gu.email.filter(|_| gu.email_verified == Some(true)).map(|e| e.to_lowercase()) else {
        return fail("Your Google account has no verified email");
    };

    let user_id = if let Some(u) = state.db.user_by_google(&gu.sub) {
        u.id
    } else if let Some(u) = state.db.user_by_email(&email) {
        state.db.link_google(u.id, &gu.sub, gu.picture.as_deref());
        u.id
    } else {
        let name: String = gu.name.unwrap_or_else(|| email.split('@').next().unwrap_or("").to_string()).chars().filter(|c| !c.is_control()).take(80).collect();
        match state.db.create_user(&email, &name, None, None, gu.picture.as_deref(), initial_plan(&state, &email)) {
            Ok(id) => {
                state.db.link_google(id, &gu.sub, None);
                id
            }
            Err(_) => return fail("Could not create your account"),
        }
    };
    oauth_done(&state, user_id, GOOGLE_COOKIE)
}
