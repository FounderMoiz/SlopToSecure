//! Live URL scan (DAST) of a site whose ownership the user has verified.
//!
//! Safety rules: GET/HEAD only (plus one read-only GraphQL introspection POST), a hard request
//! budget, no private/internal addresses (the resolved IP is pinned to stop DNS rebinding), and
//! data found exposed is never stored: only table/column names and counts are reported.

use crate::rules::{Category, CtxLine, Finding, Severity, RULES};
use crate::state::{Scan, Stats};
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const MAX_REQUESTS: usize = 90;
const MAX_BODY: usize = 3 * 1024 * 1024;
pub const VERIFY_FILE: &str = "/.well-known/sloptosecure.txt";
pub const VERIFY_META: &str = "sloptosecure-verification";

fn re(s: &str) -> Regex {
    Regex::new(s).unwrap()
}

/// Normalizes user input to an origin like https://example.com (no path).
pub fn normalize_origin(input: &str) -> Result<String, String> {
    let s = input.trim().trim_end_matches('/');
    let with_scheme = if s.starts_with("http://") || s.starts_with("https://") { s.to_string() } else { format!("https://{s}") };
    let (scheme, rest) = with_scheme.split_once("://").ok_or("Enter a URL like https://example.com")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("").to_lowercase();
    let valid = !host.is_empty() && host.len() <= 253 && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':')) && !host.starts_with('.') && !host.contains("..");
    if !valid {
        return Err("Enter a valid domain like https://example.com".into());
    }
    Ok(format!("{scheme}://{host}"))
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            let documentation = matches!((o[0], o[1], o[2]), (192, 0, 2) | (198, 51, 100) | (203, 0, 113));
            !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.is_multicast() || documentation
                || o[0] == 0 || (o[0] == 100 && (64..128).contains(&o[1])) || (o[0] == 192 && o[1] == 0 && o[2] == 0) || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let seg = v.segments()[0];
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || (seg & 0xfe00) == 0xfc00 || (seg & 0xffc0) == 0xfe80)
        }
    }
}

/// HTTP client pinned to a vetted public IP for the origin's host.
pub struct Probe {
    origin: String,
    client: reqwest::blocking::Client,
    pub requests: usize,
    deadline: Instant,
}

pub struct Resp {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: String,
}

impl Probe {
    pub fn new(origin: &str) -> Result<Probe, String> {
        let rest = origin.split_once("://").map(|x| x.1).unwrap_or(origin);
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
            _ => (rest.to_string(), if origin.starts_with("http://") { 80 } else { 443 }),
        };
        let addrs: Vec<SocketAddr> = (host.as_str(), port).to_socket_addrs().map_err(|_| format!("Could not resolve {host}"))?.collect();
        let allow_local = std::env::var("ALLOW_LOCAL_DAST").is_ok_and(|v| v == "1");
        let addr = addrs.iter().find(|a| allow_local || is_public(a.ip())).copied().ok_or("That address points to a private or internal network, which cannot be scanned.")?;
        let client = reqwest::blocking::Client::builder()
            .user_agent("SlopToSecure-LiveScan/1.0 (+ownership-verified security scan)")
            .timeout(Duration::from_secs(12))
            .redirect(reqwest::redirect::Policy::none())
            .resolve(&host, addr)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Probe { origin: origin.to_string(), client, requests: 0, deadline: Instant::now() + Duration::from_secs(120) })
    }

    fn send(&mut self, req: reqwest::blocking::RequestBuilder) -> Option<Resp> {
        if self.requests >= MAX_REQUESTS || Instant::now() > self.deadline {
            return None;
        }
        self.requests += 1;
        let r = req.send().ok()?;
        let status = r.status().as_u16();
        let headers = r.headers().clone();
        let mut bytes = r.bytes().ok()?.to_vec();
        bytes.truncate(MAX_BODY);
        Some(Resp { status, headers, body: String::from_utf8_lossy(&bytes).into_owned() })
    }

    /// GET a same-origin path (or absolute URL on the same host), following up to 3 same-host redirects.
    pub fn get(&mut self, path_or_url: &str, extra: &[(&str, &str)]) -> Option<Resp> {
        let mut url = if path_or_url.starts_with("http") { path_or_url.to_string() } else { format!("{}{}", self.origin, path_or_url) };
        for _ in 0..4 {
            let mut req = self.client.get(&url);
            for (k, v) in extra {
                req = req.header(*k, *v);
            }
            let r = self.send(req)?;
            if (300..400).contains(&r.status) {
                let loc = r.headers.get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let next = if loc.starts_with('/') { format!("{}{}", self.origin, loc) } else { loc };
                let same_host = |u: &str| u.split("://").nth(1).and_then(|r| r.split('/').next()) == self.origin.split("://").nth(1);
                if next.is_empty() || !same_host(&next) {
                    return Some(r);
                }
                url = next;
                continue;
            }
            return Some(r);
        }
        None
    }

    fn post_json(&mut self, path: &str, body: &str) -> Option<Resp> {
        let req = self.client.post(format!("{}{}", self.origin, path)).header("content-type", "application/json").body(body.to_string());
        self.send(req)
    }

    /// Requests to third-party APIs discovered in the bundle (Supabase/Firebase): a separate, unpinned client.
    fn external(&mut self, url: &str, headers: &[(&str, &str)]) -> Option<Resp> {
        let host = url.split("://").nth(1)?.split('/').next()?;
        let ok_host = host.ends_with(".supabase.co") || host.ends_with(".firebaseio.com") || host.ends_with(".firebasedatabase.app") || host == "firestore.googleapis.com";
        if !ok_host {
            return None;
        }
        let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(12)).redirect(reqwest::redirect::Policy::none()).build().ok()?;
        let mut req = client.get(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        self.send(req)
    }
}

/// Checks the verification token on the site (meta tag on the home page or the well-known file).
pub fn verify_ownership(origin: &str, token: &str) -> Result<bool, String> {
    let mut p = Probe::new(origin)?;
    if let Some(r) = p.get(VERIFY_FILE, &[]) {
        if r.status == 200 && r.body.trim() == token {
            return Ok(true);
        }
    }
    if let Some(r) = p.get("/", &[]) {
        let meta = re(&format!(r#"<meta[^>]+name=["']{VERIFY_META}["'][^>]+content=["']{}["']|<meta[^>]+content=["']{}["'][^>]+name=["']{VERIFY_META}["']"#, regex::escape(token), regex::escape(token)));
        if meta.is_match(&r.body) {
            return Ok(true);
        }
    }
    Ok(false)
}

struct Ctx<'a> {
    scan: &'a Scan,
    origin: String,
    findings: Vec<Finding>,
    idx: usize,
}

impl Ctx<'_> {
    #[allow(clippy::too_many_arguments)]
    fn add(&mut self, id: &str, cat: Category, sev: Severity, cwe: &str, where_: &str, title: &str, desc: &str, fix: &str, example: &str, evidence: &str) {
        self.idx += 1;
        self.scan.log("vuln", format!("  ✗ [{}] {} → {}", sev.label(), title, where_));
        self.findings.push(Finding {
            id: format!("L{}", self.idx),
            rule_id: id.into(),
            title: title.into(),
            category: cat.name().into(),
            owasp: cat.owasp().into(),
            severity: sev,
            cwe: cwe.into(),
            file: where_.into(),
            line: 0,
            snippet: evidence.chars().take(300).collect(),
            context: if evidence.is_empty() { vec![] } else { vec![CtxLine { n: 0, text: evidence.chars().take(300).collect(), hit: true }] },
            description: desc.into(),
            fix_hint: fix.into(),
            secure_example: example.into(),
            fixed_line: None,
            auto_fixable: false,
            original_line: String::new(),
        });
    }
}

fn mask(s: &str) -> String {
    let keep: String = s.chars().take(6).collect();
    format!("{keep}{}", "*".repeat(s.chars().count().saturating_sub(6).min(20)))
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn jwt_role(jwt: &str) -> Option<String> {
    let payload = jwt.split('.').nth(1)?;
    let v: Value = serde_json::from_slice(&b64url_decode(payload)?).ok()?;
    v["role"].as_str().map(String::from)
}

static SCRIPT_SRC: LazyLock<Regex> = LazyLock::new(|| re(r#"<script[^>]+src=["']([^"']+\.m?js[^"']*)["']"#));
static SUPABASE_URL: LazyLock<Regex> = LazyLock::new(|| re(r"https://([a-z0-9]{15,30})\.supabase\.co"));
static JWT: LazyLock<Regex> = LazyLock::new(|| re(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"));
static SB_PUBLISHABLE: LazyLock<Regex> = LazyLock::new(|| re(r"sb_publishable_[A-Za-z0-9_-]{20,}"));
static RTDB_URL: LazyLock<Regex> = LazyLock::new(|| re(r"https://[a-z0-9-]+\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)"));
static FIRESTORE_PROJECT: LazyLock<Regex> = LazyLock::new(|| re(r#"projectId["']?\s*:\s*["']([a-z0-9-]{4,40})["']"#));

pub fn run(scan: &Scan, origin: &str, started: Instant) -> Result<(Vec<Finding>, Stats), String> {
    scan.log("info", format!("Live scan of {origin} (ownership verified) - read-only checks, max {MAX_REQUESTS} requests"));
    let mut p = Probe::new(origin)?;
    let mut cx = Ctx { scan, origin: origin.to_string(), findings: Vec::new(), idx: 0 };
    let mut modules = 0usize;
    let module = |cx: &Ctx, n: &mut usize, name: &str| {
        *n += 1;
        cx.scan.log("attack", format!("[{:02}/10] Live check: {name}", *n));
    };

    // 1. Transport & headers
    module(&cx, &mut modules, "HTTPS & security headers");
    let home = p.get("/", &[]).ok_or("The site did not respond")?;
    scan.log("ok", format!("  Home page responded with HTTP {}", home.status));
    let h = |name: &str| home.headers.get(name).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    if origin.starts_with("http://") {
        cx.add("live-no-https", Category::Crypto, Severity::High, "CWE-319", origin, "Site is served without HTTPS",
            "Passwords, cookies and API tokens travel in plain text and can be read or modified on public Wi-Fi.", "Serve the site over HTTPS (free with Let's Encrypt / Caddy / Vercel / Cloudflare).", "", "");
    } else {
        let http = origin.replacen("https://", "http://", 1);
        if let Ok(mut hp) = Probe::new(&http) {
            if let Some(r) = hp.send(hp.client.get(format!("{http}/"))) {
                p.requests += 1;
                let loc = r.headers.get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
                if r.status == 200 || ((300..400).contains(&r.status) && !loc.starts_with("https://")) {
                    cx.add("live-http-no-redirect", Category::Crypto, Severity::Medium, "CWE-319", &format!("{http}/"), "HTTP is not redirected to HTTPS",
                        "Visitors who type the domain without https:// use an unencrypted connection.", "Redirect all HTTP requests to HTTPS (301) and enable HSTS.", "", &format!("HTTP {}", r.status));
                }
            }
        }
        if h("strict-transport-security").is_none() {
            cx.add("live-no-hsts", Category::Misconfig, Severity::Low, "CWE-319", origin, "Missing Strict-Transport-Security (HSTS)",
                "Without HSTS a network attacker can downgrade the first visit to HTTP.", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.", "Strict-Transport-Security: max-age=31536000; includeSubDomains", "");
        }
    }
    let csp = h("content-security-policy");
    if csp.is_none() {
        cx.add("live-no-csp", Category::Misconfig, Severity::Medium, "CWE-693", origin, "No Content-Security-Policy header",
            "CSP is the main safety net against XSS: it stops injected scripts from loading or sending data out.", "Add a Content-Security-Policy header (start with default-src 'self').", "Content-Security-Policy: default-src 'self'; img-src 'self' data: https:", "");
    }
    let frame_protected = h("x-frame-options").is_some() || csp.as_deref().is_some_and(|c| c.contains("frame-ancestors"));
    if !frame_protected {
        cx.add("live-clickjacking", Category::Misconfig, Severity::Low, "CWE-1021", origin, "Page can be framed by other sites (clickjacking)",
            "Another site can load your app in an invisible iframe and trick users into clicking buttons.", "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.", "X-Frame-Options: DENY", "");
    }
    if h("x-content-type-options").is_none() {
        cx.add("live-no-nosniff", Category::Misconfig, Severity::Low, "CWE-693", origin, "Missing X-Content-Type-Options: nosniff",
            "Browsers may interpret uploaded files as scripts.", "Send X-Content-Type-Options: nosniff.", "X-Content-Type-Options: nosniff", "");
    }
    for k in ["x-powered-by", "server"] {
        if let Some(v) = h(k).filter(|v| v.chars().any(|c| c.is_ascii_digit())) {
            cx.add("live-version-disclosure", Category::Misconfig, Severity::Low, "CWE-200", origin, &format!("Server version disclosed in `{k}` header"),
                "Exact versions help attackers pick working exploits.", "Remove or genericize the header.", "app.disable('x-powered-by')", &format!("{k}: {v}"));
        }
    }

    // 2. Cookies
    module(&cx, &mut modules, "Cookie flags");
    for c in home.headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()) {
        let lc = c.to_lowercase();
        let name = c.split('=').next().unwrap_or("cookie").trim().to_string();
        let sensitive = re(r"(?i)sess|auth|token|jwt|sid|login|remember").is_match(&name);
        let missing: Vec<&str> = [("Secure", lc.contains("secure")), ("HttpOnly", lc.contains("httponly")), ("SameSite", lc.contains("samesite"))]
            .iter()
            .filter(|(_, ok)| !ok)
            .map(|(n, _)| *n)
            .collect();
        if sensitive && !missing.is_empty() {
            cx.add("live-cookie-flags", Category::Misconfig, Severity::Medium, "CWE-1004", origin, &format!("Cookie `{name}` is missing {}", missing.join(", ")),
                "Session cookies without HttpOnly can be stolen by XSS; without Secure they leak over HTTP; without SameSite they help CSRF.", "Set Secure, HttpOnly and SameSite=Lax on session cookies.", "Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax", &name);
        }
    }

    // 3. CORS
    module(&cx, &mut modules, "CORS policy");
    let evil = "https://attacker.example";
    for path in ["/", "/api", "/api/health", "/api/user", "/api/me"] {
        let Some(r) = p.get(path, &[("Origin", evil)]) else { break };
        let acao = r.headers.get("access-control-allow-origin").and_then(|v| v.to_str().ok()).unwrap_or("");
        let acac = r.headers.get("access-control-allow-credentials").and_then(|v| v.to_str().ok()).unwrap_or("") == "true";
        if acao == evil && acac {
            cx.add("live-cors-reflect", Category::Misconfig, Severity::Critical, "CWE-942", &format!("{origin}{path}"), "CORS reflects any origin with credentials",
                "Any website can make logged-in requests to this API and read the responses, stealing user data.", "Only allow your own origins; never reflect the Origin header together with credentials.", "cors({ origin: ['https://app.example.com'], credentials: true })", &format!("Access-Control-Allow-Origin: {acao}"));
            break;
        } else if acao == evil {
            cx.add("live-cors-reflect-nocred", Category::Misconfig, Severity::Low, "CWE-942", &format!("{origin}{path}"), "CORS reflects any origin",
                "Any website can read this endpoint's responses (no cookies). Fine for public data, risky for anything else.", "Restrict allowed origins.", "", &format!("Access-Control-Allow-Origin: {acao}"));
            break;
        }
    }

    // 4. Exposed files
    module(&cx, &mut modules, "Exposed files (.env, .git, backups)");
    let html_like = |b: &str| b.trim_start().get(..15).is_some_and(|s| s.to_lowercase().starts_with("<!doctype") || s.to_lowercase().starts_with("<html"));
    let checks: &[(&str, &str, Severity, &str)] = &[
        ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}=\S", Severity::Critical, "Environment file (.env) is publicly downloadable"),
        ("/.env.local", r"(?m)^[A-Z][A-Z0-9_]{2,}=\S", Severity::Critical, "Environment file (.env.local) is publicly downloadable"),
        ("/.env.production", r"(?m)^[A-Z][A-Z0-9_]{2,}=\S", Severity::Critical, "Environment file (.env.production) is publicly downloadable"),
        ("/.git/config", r"\[core\]", Severity::High, "Git repository is exposed (.git)"),
        ("/.git/HEAD", r"^ref: refs/", Severity::High, "Git repository is exposed (.git)"),
        ("/.npmrc", r"_authToken", Severity::Critical, "npm credentials file (.npmrc) is exposed"),
        ("/.aws/credentials", r"aws_access_key_id", Severity::Critical, "AWS credentials file is exposed"),
        ("/docker-compose.yml", r"(?m)^services:", Severity::Medium, "docker-compose.yml is exposed"),
        ("/backup.sql", r"(?i)create table|insert into", Severity::Critical, "Database dump is publicly downloadable"),
        ("/dump.sql", r"(?i)create table|insert into", Severity::Critical, "Database dump is publicly downloadable"),
        ("/phpinfo.php", r"PHP Version", Severity::Medium, "phpinfo() page is public"),
        ("/.DS_Store", r"Bud1", Severity::Low, ".DS_Store file reveals the folder structure"),
    ];
    let mut git_reported = false;
    for (path, pat, sev, title) in checks {
        let Some(r) = p.get(path, &[]) else { break };
        if r.status == 200 && !html_like(&r.body) && re(pat).is_match(&r.body) {
            if path.starts_with("/.git") {
                if git_reported {
                    continue;
                }
                git_reported = true;
            }
            let evidence = if path.contains(".env") || path.contains("credentials") || path.contains("npmrc") {
                format!("{} lines, keys: {}", r.body.lines().count(), r.body.lines().filter_map(|l| l.split('=').next()).filter(|k| !k.trim().is_empty() && !k.starts_with('#')).take(6).collect::<Vec<_>>().join(", "))
            } else {
                r.body.lines().next().unwrap_or("").chars().take(80).collect()
            };
            cx.add("live-exposed-file", Category::Infrastructure, *sev, "CWE-538", &format!("{origin}{path}"), title,
                "This file is served to anyone who requests it. It typically contains passwords, API keys or your full source history.",
                "Delete it from the web root / block dotfiles in your server config, then rotate every secret it contained.", "location ~ /\\. { deny all; }", &evidence);
        }
    }

    // 5. JavaScript bundles: secrets, source maps, backend-as-a-service config
    module(&cx, &mut modules, "JavaScript bundle secrets & source maps");
    let mut bundles: Vec<(String, String)> = vec![("(inline HTML)".into(), home.body.clone())];
    let mut seen_src = HashSet::new();
    for c in SCRIPT_SRC.captures_iter(&home.body) {
        let src = c[1].to_string();
        let url = if src.starts_with("//") { format!("https:{src}") } else if src.starts_with('/') { format!("{origin}{src}") } else if src.starts_with("http") { src.clone() } else { format!("{origin}/{src}") };
        if !url.starts_with(origin) || !seen_src.insert(url.clone()) || seen_src.len() > 12 {
            continue;
        }
        if let Some(r) = p.get(&url, &[]) {
            if r.status == 200 {
                bundles.push((url, r.body));
            }
        }
    }
    scan.log("info", format!("  Downloaded {} JavaScript bundle(s)", bundles.len() - 1));
    let mut maps = 0;
    for (url, body) in bundles.iter().skip(1).take(4) {
        if let Some(m) = re(r"//# sourceMappingURL=(\S+\.map)").captures(body) {
            let map_url = if m[1].starts_with("http") { m[1].to_string() } else { format!("{}/{}", url.rsplit_once('/').map(|x| x.0).unwrap_or(origin), &m[1]) };
            if let Some(r) = p.get(&map_url, &[]) {
                if r.status == 200 && r.body.contains("\"sources\"") {
                    maps += 1;
                }
            }
        }
    }
    if maps > 0 {
        cx.add("live-source-maps", Category::Misconfig, Severity::Medium, "CWE-540", origin, "Source maps are public (your original source code is downloadable)",
            "Anyone can rebuild your readable source code, including comments, internal API routes and business logic.", "Disable production source maps or upload them privately to your error tracker.", "// next.config.js\nproductionBrowserSourceMaps: false", &format!("{maps} bundle(s) with a reachable .map file"));
    }
    let mut seen_secret = HashSet::new();
    for (url, body) in &bundles {
        for r in RULES.iter().filter(|r| r.cat == Category::Secrets && r.secret) {
            for c in r.re.captures_iter(body).take(3) {
                let Some(v) = c.name("v").or_else(|| c.get(0)) else { continue };
                let around = &body[v.start().saturating_sub(120)..(v.end() + 40).min(body.len())];
                if r.exclude.as_ref().is_some_and(|ex| ex.is_match(around)) || around.contains("anon") || !seen_secret.insert(v.as_str().to_string()) {
                    continue;
                }
                cx.add("live-bundle-secret", Category::Secrets, Severity::Critical, "CWE-798", url, &format!("{} in the JavaScript sent to browsers", r.title.trim_end_matches(" exposed").trim_end_matches(" committed to source")),
                    "This key is shipped to every visitor's browser. Anyone can copy it from DevTools and use it on your account.",
                    "Rotate the key now and move the call that needs it to a server route / edge function.", "// call your own /api route; keep the key in a server-only env var", &mask(v.as_str()));
            }
        }
    }
    let all_js: String = bundles.iter().map(|b| b.1.as_str()).collect::<Vec<_>>().join("\n");

    // 6. Supabase
    module(&cx, &mut modules, "Supabase data exposure");
    if let Some(sb) = SUPABASE_URL.find(&all_js).map(|m| m.as_str().to_string()) {
        let keys: Vec<String> = JWT.find_iter(&all_js).map(|m| m.as_str().to_string()).chain(SB_PUBLISHABLE.find_iter(&all_js).map(|m| m.as_str().to_string())).collect::<HashSet<_>>().into_iter().collect();
        if keys.iter().any(|k| jwt_role(k).as_deref() == Some("service_role")) {
            cx.add("live-supabase-service-role", Category::Secrets, Severity::Critical, "CWE-798", &sb, "Supabase service_role key is in the browser bundle",
                "The service_role key bypasses all Row Level Security. Anyone can read, change and delete every row in your database.",
                "Rotate the service_role key immediately (Supabase → Settings → API) and only use it in server code.", "", "role: service_role");
        }
        let anon = keys.iter().find(|k| jwt_role(k).as_deref() == Some("anon") || k.starts_with("sb_publishable_")).cloned();
        if let Some(key) = anon {
            scan.log("info", format!("  Found Supabase project {sb} and its public anon key - testing which tables anyone can read"));
            let auth = format!("Bearer {key}");
            let hdr = [("apikey", key.as_str()), ("Authorization", auth.as_str())];
            let tables: Vec<String> = p
                .external(&format!("{sb}/rest/v1/"), &hdr)
                .and_then(|r| serde_json::from_str::<Value>(&r.body).ok())
                .and_then(|v| v["paths"].as_object().map(|o| o.keys().filter(|k| *k != "/" && !k.starts_with("/rpc/")).map(|k| k.trim_start_matches('/').to_string()).collect()))
                .unwrap_or_default();
            scan.log("info", format!("  {} table(s)/view(s) visible in the public API schema", tables.len()));
            for t in tables.iter().take(25) {
                let Some(r) = p.external(&format!("{sb}/rest/v1/{t}?select=*&limit=1"), &hdr) else { break };
                if r.status != 200 {
                    continue;
                }
                let Ok(Value::Array(rows)) = serde_json::from_str::<Value>(&r.body) else { continue };
                if let Some(Value::Object(row)) = rows.first() {
                    let cols: Vec<&str> = row.keys().map(|k| k.as_str()).take(12).collect();
                    let sensitive = cols.iter().any(|c| re(r"(?i)email|phone|password|token|address|secret|key|ssn|card|stripe|salary|dob|birth").is_match(c));
                    cx.add("live-supabase-open-table", Category::AccessControl, if sensitive { Severity::Critical } else { Severity::High }, "CWE-284", &format!("{sb}/rest/v1/{t}"),
                        &format!("Supabase table `{t}` can be read by anyone on the internet"),
                        "Using only the public anon key from your website, this table returned real rows. Anyone can download the whole table with one request. (We read 1 row to confirm and did not store any values.)",
                        "Enable Row Level Security on the table and add policies that only return the current user's rows.",
                        &format!("alter table {t} enable row level security;\ncreate policy \"own rows\" on {t} for select using (auth.uid() = user_id);"),
                        &format!("columns exposed: {}", cols.join(", ")));
                }
            }
        }
    } else {
        scan.log("ok", "  No Supabase project detected");
    }

    // 7. Firebase
    module(&cx, &mut modules, "Firebase data exposure");
    if let Some(db) = RTDB_URL.find(&all_js).map(|m| m.as_str().to_string()) {
        if let Some(r) = p.external(&format!("{db}/.json?shallow=true"), &[]) {
            if r.status == 200 && r.body.trim() != "null" {
                let keys: Vec<String> = serde_json::from_str::<Value>(&r.body).ok().and_then(|v| v.as_object().map(|o| o.keys().take(10).cloned().collect())).unwrap_or_default();
                cx.add("live-firebase-rtdb-open", Category::AccessControl, Severity::Critical, "CWE-284", &db, "Firebase Realtime Database is readable by anyone",
                    "The database returns data without any login. Anyone can download all of it.", "Set rules that require auth and restrict each user to their own data.", "{ \"rules\": { \"users\": { \"$uid\": { \".read\": \"$uid === auth.uid\" } } } }", &format!("top-level keys: {}", keys.join(", ")));
            }
        }
    }
    if let Some(pid) = FIRESTORE_PROJECT.captures(&all_js).map(|c| c[1].to_string()) {
        for col in ["users", "profiles", "orders", "messages", "customers", "payments", "posts"] {
            let Some(r) = p.external(&format!("https://firestore.googleapis.com/v1/projects/{pid}/databases/(default)/documents/{col}?pageSize=1"), &[]) else { break };
            if r.status == 200 && r.body.contains("\"documents\"") {
                cx.add("live-firestore-open", Category::AccessControl, Severity::Critical, "CWE-284", &format!("firestore://{pid}/{col}"), &format!("Firestore collection `{col}` is readable without login"),
                    "Your Firestore security rules let anyone read this collection with the public project ID.", "Require auth and ownership in firestore.rules.", "match /users/{uid} { allow read, write: if request.auth.uid == uid; }", &format!("collection {col} returned documents"));
            }
        }
    }

    // 8. GraphQL introspection
    module(&cx, &mut modules, "GraphQL introspection");
    for path in ["/graphql", "/api/graphql"] {
        if let Some(r) = p.post_json(path, r#"{"query":"{__schema{queryType{name}}}"}"#) {
            if r.status == 200 && r.body.contains("__schema") {
                cx.add("live-graphql-introspection", Category::Misconfig, Severity::Medium, "CWE-200", &format!("{origin}{path}"), "GraphQL introspection is enabled in production",
                    "Anyone can download your full API schema, including hidden admin mutations.", "Disable introspection in production.", "new ApolloServer({ introspection: false })", "");
                break;
            }
        }
    }

    // 9. Directory listing
    module(&cx, &mut modules, "Directory listing");
    for path in ["/uploads/", "/static/", "/files/", "/backup/"] {
        if let Some(r) = p.get(path, &[]) {
            if r.status == 200 && (r.body.contains("Index of /") || r.body.contains("Directory listing for")) {
                cx.add("live-dir-listing", Category::Misconfig, Severity::Medium, "CWE-548", &format!("{origin}{path}"), "Directory listing is enabled",
                    "Anyone can browse and download every file in this folder.", "Disable autoindex / directory listing.", "autoindex off;", "");
            }
        }
    }

    // 10. Stack fingerprint (informational, used for the stats)
    module(&cx, &mut modules, "Technology fingerprint");
    let mut frameworks = Vec::new();
    if home.body.contains("/_next/") || h("x-powered-by").is_some_and(|v| v.contains("Next.js")) {
        frameworks.push("Next.js".to_string());
    }
    if h("x-powered-by").is_some_and(|v| v.contains("Express")) {
        frameworks.push("Express".to_string());
    }
    if all_js.contains("supabase.co") {
        frameworks.push("Supabase".to_string());
    }
    if all_js.contains("firebaseapp.com") || all_js.contains("firebaseio.com") {
        frameworks.push("Firebase".to_string());
    }

    let ctx = cx;
    let found = ctx.findings.len();
    scan.log(if found == 0 { "ok" } else { "warn" }, format!("Live checks done: {} requests, {} issue(s)", p.requests, found));
    let stats = Stats {
        files_scanned: bundles.len(),
        lines_scanned: 0,
        modules_run: modules,
        signatures: RULES.iter().filter(|r| r.cat == Category::Secrets).count() + 40,
        checks_performed: p.requests as u64,
        packages_checked: 0,
        languages: vec![("Live website".into(), 1)],
        frameworks,
        duration_ms: started.elapsed().as_millis(),
    };
    let _ = &ctx.origin;
    Ok((ctx.findings, stats))
}
