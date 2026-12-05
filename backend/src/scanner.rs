use crate::deps;
use crate::report;
use crate::taint;
use crate::rules::{Category, CtxLine, Finding, Lang, Rule, Severity, ALL_CATEGORIES, RULES};
use crate::state::{Scan, Stats, Status};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use walkdir::WalkDir;

const MAX_FILE_BYTES: u64 = 1_000_000;
const MAX_FILES: usize = 20_000;
const MAX_EXTRACT_BYTES: u64 = 500 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 50_000;
const MAX_FINDINGS: usize = 3_000;
const LOG_PER_MODULE: usize = 40;

pub const SKIP_DIRS: &[&str] = &[
    "node_modules", ".git", ".git-rewrite", ".history", "__MACOSX", ".next", "dist", "build", "out", "target", "vendor", "__pycache__", ".venv", "venv", "env",
    ".nuxt", ".svelte-kit", ".turbo", ".vercel", "coverage", ".cache", "bower_components", ".idea", ".vscode",
];

pub enum Job {
    Zip(PathBuf),
    Git { url: String, token: Option<String> },
    /// Live scan of a verified site origin.
    Url(String),
}

pub struct SourceFile {
    pub rel: String,
    pub lang: Lang,
    pub content: String,
}

pub fn run(scan: Arc<Scan>, job: Job) {
    let started = Instant::now();
    scan.set_status(Status::Running);
    scan.log("info", "SlopToSecure scan engine v0.3 starting");
    scan.log("info", format!("Scan ID: {}", scan.id));
    match pipeline(&scan, job, started) {
        Ok(()) => {}
        Err(e) => scan.fail(e),
    }
}

fn pause() {
    // Short pause between modules so the live terminal is readable.
    std::thread::sleep(Duration::from_millis(80));
}

fn pipeline(scan: &Scan, job: Job, started: Instant) -> Result<(), String> {
    if let Job::Url(origin) = &job {
        let (mut findings, stats) = crate::dast::run(scan, origin, started)?;
        findings.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.file.cmp(&b.file)));
        finish(scan, findings, stats);
        return Ok(());
    }
    let project_root = scan.workdir.join("project");
    fs::create_dir_all(&project_root).map_err(|e| e.to_string())?;

    match job {
        Job::Zip(zip_path) => {
            scan.log("info", "Extracting uploaded archive (zip-slip & zip-bomb protection on)...");
            let (n, bytes) = extract_zip(&zip_path, &project_root)?;
            let _ = fs::remove_file(&zip_path);
            scan.log("ok", format!("Extracted {n} entries ({:.1} MB)", bytes as f64 / 1_048_576.0));
        }
        Job::Git { url, token } => {
            let private = if token.is_some() { " with your access token (never stored)" } else { "" };
            scan.log("info", format!("Cloning {url}{private} (shallow, depth=1)..."));
            clone_repo(&url, token.as_deref(), &project_root)?;
            scan.log("ok", "Repository cloned");
        }
        Job::Url(_) => unreachable!("handled above"),
    }

    let project = unwrap_single_dir(&project_root);
    *scan.project_dir.lock().unwrap() = Some(project.clone());

    // ── Indexing ──
    scan.log("info", "Indexing source files...");
    let files = index(&project)?;
    if files.is_empty() {
        return Err("No supported source files found in the project.".into());
    }
    let mut lang_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut total_lines = 0usize;
    for f in &files {
        *lang_counts.entry(f.lang.name()).or_default() += 1;
        total_lines += f.content.lines().count();
    }
    let mut languages: Vec<(String, usize)> = lang_counts.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    languages.sort_by(|a, b| b.1.cmp(&a.1));
    scan.log("ok", format!("Indexed {} files, {} lines of code", files.len(), total_lines));
    for (l, n) in &languages {
        scan.log("info", format!("  {:<26} {n} files", l));
    }
    let frameworks = detect_frameworks(&files);
    if !frameworks.is_empty() {
        scan.log("info", format!("Detected stack: {}", frameworks.join(", ")));
    }
    pause();

    let a = analyze_with(&files, &frameworks, &|level, msg| scan.log(level, msg), true, crate::osv::enabled());
    let (findings, checks, modules_run, packages_checked) = (a.findings, a.checks, a.modules_run, a.packages_checked);

    let stats = Stats {
        files_scanned: files.len(),
        lines_scanned: total_lines,
        modules_run,
        signatures: RULES.len() + deps::advisory_count(),
        checks_performed: checks,
        packages_checked,
        languages,
        frameworks,
        duration_ms: started.elapsed().as_millis(),
    };

    finish(scan, findings, stats);
    Ok(())
}

fn finish(scan: &Scan, findings: Vec<Finding>, stats: Stats) {
    let counts = report::Counts::from(&findings);
    let (score, grade) = report::score(&findings);
    scan.log("info", "────────────────────────────────────────────");
    scan.log("info", format!("Modules run: {}   Signatures: {}   Checks performed: {}", stats.modules_run, stats.signatures, stats.checks_performed));
    scan.log(
        if counts.total == 0 { "ok" } else { "warn" },
        format!(
            "Findings: {} total  |  {} critical  {} high  {} medium  {} low   ({} auto-fixable)",
            counts.total, counts.critical, counts.high, counts.medium, counts.low, counts.auto_fixable
        ),
    );
    scan.log("ok", format!("Security score: {score}/100  (grade {grade})   Completed in {:.2}s", stats.duration_ms as f64 / 1000.0));
    scan.complete(findings, stats);
    scan.log("done", "completed");
}

pub struct Analysis {
    pub findings: Vec<Finding>,
    pub checks: u64,
    pub modules_run: usize,
    pub packages_checked: usize,
}

/// Runs every attack module over already-indexed files. Used by the live scan (with logging and
/// pacing) and by fix verification (silent re-scan of the patched project).
#[allow(dead_code)]
pub fn analyze(files: &[SourceFile], frameworks: &[String], log: &dyn Fn(&'static str, String), paced: bool) -> Analysis {
    analyze_with(files, frameworks, log, paced, false)
}

/// `online`: also query the OSV.dev vulnerability database for dependency CVEs.
pub fn analyze_with(files: &[SourceFile], frameworks: &[String], log: &dyn Fn(&'static str, String), paced: bool, online: bool) -> Analysis {
    let mut findings: Vec<Finding> = Vec::new();
    let mut checks: u64 = 0;
    let mut modules_run = 0usize;
    let mut idx = 0usize;

    let line_categories: Vec<Category> = ALL_CATEGORIES
        .iter()
        .copied()
        .filter(|c| !matches!(c, Category::Dependencies | Category::Infrastructure))
        .collect();
    let total_modules = ALL_CATEGORIES.len();
    // Data-flow traces, computed once per file and reported by the matching module.
    let t0 = Instant::now();
    let traces: Vec<Vec<taint::Hit>> = taint::trace_all(files);
    if std::env::var("SCAN_TIMING").is_ok() {
        eprintln!("timing: data-flow {} ms", t0.elapsed().as_millis());
    }
    let t_rules = Instant::now();
    checks += files.iter().filter(|f| !traces.is_empty() && matches!(f.lang, Lang::Js | Lang::Py | Lang::Php | Lang::Go | Lang::Ruby | Lang::Java)).map(|f| f.content.lines().count() as u64 * 45).sum::<u64>();

    // One RegexSet pass per line finds every signature that can match it; only those run fully.
    let candidates: Vec<HashMap<usize, Vec<usize>>> = files
        .iter()
        .map(|f| {
            let mut by_line: HashMap<usize, Vec<usize>> = HashMap::new();
            let Some(sets) = RULE_SETS.get(&f.lang) else { return by_line };
            for (i, line) in f.content.lines().enumerate() {
                if line.len() > 3000 {
                    continue; // minified / generated
                }
                let m: Vec<usize> = sets.iter().flat_map(|(set, ids)| set.matches(line).into_iter().map(move |k| ids[k])).collect();
                if !m.is_empty() {
                    by_line.insert(i, m);
                }
            }
            by_line
        })
        .collect();

    for cat in line_categories {
        modules_run += 1;
        let rules: Vec<&Rule> = RULES.iter().filter(|r| r.cat == cat).collect();
        let targets: Vec<&SourceFile> = files.iter().filter(|f| rules.iter().any(|r| r.applies_to(f.lang))).collect();
        log(
            "attack",
            format!("[{modules_run:02}/{total_modules}] Attack module: {}  ({} signatures × {} files)", cat.name(), rules.len(), targets.len()),
        );
        let before = findings.len();
        // One finding per line per weakness type (CWE): overlapping signatures for the same bug
        // collapse, but different bugs on one line are all reported.
        let mut seen: HashSet<(String, usize, &'static str)> = HashSet::new();
        for (fi, f) in files.iter().enumerate() {
            let applicable = rules.iter().filter(|r| r.applies_to(f.lang)).count();
            if applicable == 0 {
                continue;
            }
            let n_lines = f.content.lines().count();
            checks += (applicable * n_lines) as u64;
            let mut hit_lines: Vec<(&usize, &Vec<usize>)> = candidates[fi].iter().filter(|(_, ids)| ids.iter().any(|&ri| RULES[ri].cat == cat)).collect();
            if hit_lines.is_empty() {
                continue;
            }
            hit_lines.sort_by_key(|(i, _)| **i);
            let lines: Vec<&str> = f.content.lines().collect();
            for (&i, ids) in hit_lines {
                let line = lines[i];
                let trimmed = line.trim_start();
                let is_comment = f.lang.is_comment(trimmed);
                for r in ids.iter().map(|&ri| &RULES[ri]).filter(|r| r.cat == cat) {
                    if is_comment && !r.secret {
                        continue;
                    }
                    let Some(caps) = r.re.captures(line) else { continue };
                    if r.exclude.as_ref().is_some_and(|ex| ex.is_match(line)) {
                        continue;
                    }
                    if !seen.insert((f.rel.clone(), i, r.cwe)) {
                        continue;
                    }
                    if findings.len() >= MAX_FINDINGS {
                        break;
                    }
                    if suppressed(r, f, &lines, i, &caps) {
                        continue;
                    }
                    idx += 1;
                    let mut finding = build_finding(idx, r, f, &lines, i, &caps);
                    adjust(&mut finding, &caps);
                    // Credentials in test fixtures are usually fake: keep them visible but low priority.
                    if r.cat == Category::Secrets && TEST_PATH.is_match(&f.rel) && finding.severity < Severity::Low {
                        finding.severity = Severity::Low;
                        finding.description.push_str(" (Found in a test file: if this is a real credential, rotate it; if it's a fake fixture, you can ignore this.)");
                    }
                    if findings.len() - before < LOG_PER_MODULE {
                        log("vuln", format!("  ✗ [{}] {} → {}:{}", r.sev.label(), r.title, f.rel, i + 1));
                    }
                    findings.push(finding);
                }
            }
        }
        // Data-flow (taint) findings for this module, unless a signature already flagged that line.
        let mut flagged: HashSet<(String, usize)> = findings[before..].iter().map(|x| (x.file.clone(), x.line)).collect();
        for (fi, hits) in traces.iter().enumerate() {
            let f = &files[fi];
            let lines: Vec<&str> = f.content.lines().collect();
            for h in hits.iter().filter(|h| h.cat == cat) {
                if findings.len() >= MAX_FINDINGS || !flagged.insert((f.rel.clone(), h.line + 1)) {
                    continue;
                }
                idx += 1;
                if findings.len() - before < LOG_PER_MODULE {
                    log("vuln", format!("  ✗ [{}] {} → {}:{}  (data-flow)", h.sev.label(), h.title, f.rel, h.line + 1));
                }
                findings.push(taint_finding(idx, h, f, &lines));
            }
        }
        let found = findings.len() - before;
        if found > LOG_PER_MODULE {
            log("vuln", format!("  … and {} more", found - LOG_PER_MODULE));
        }
        if found == 0 {
            log("ok", "  ✓ No issues found".into());
        } else {
            log("warn", format!("  → {found} issue(s) found"));
        }
        if paced {
            if paced {
        pause();
    }
        }
    }

    if std::env::var("SCAN_TIMING").is_ok() {
        eprintln!("timing: line rules + reporting {} ms", t_rules.elapsed().as_millis());
    }
    // ── Dependencies ──
    modules_run += 1;
    log(
        "attack",
        format!(
            "[{modules_run:02}/{total_modules}] Attack module: {}  ({})",
            Category::Dependencies.name(),
            if online { "live OSV.dev database".to_string() } else { format!("{} built-in advisories", deps::advisory_count()) }
        ),
    );
    let osv = if online {
        log("info", "  Querying the OSV.dev vulnerability database (package names + versions only)...".into());
        crate::osv::audit(files, &mut idx)
    } else {
        None
    };
    let (dep_findings, packages_checked) = match osv {
        Some(r) => {
            log("ok", format!("  OSV.dev: {} packages checked live, {} published advisories match", r.packages, r.advisories));
            checks += r.packages as u64 * 1000;
            (r.findings, r.packages)
        }
        None => {
            if online {
                log("warn", "  OSV.dev unreachable: using the built-in advisory list".into());
            }
            let (f, n) = deps::audit(files, &mut idx);
            checks += (n * deps::advisory_count()) as u64;
            (f, n)
        }
    };
    log("info", format!("  Checked {packages_checked} declared packages"));
    for f in &dep_findings {
        log("vuln", format!("  ✗ [{}] {} → {}:{}", f.severity.label(), f.title, f.file, f.line));
    }
    if dep_findings.is_empty() {
        log("ok", "  ✓ No known-vulnerable package versions".into());
    } else {
        log("warn", format!("  → {} vulnerable package(s)", dep_findings.len()));
    }
    findings.extend(dep_findings);
    if paced {
        pause();
    }

    // ── Infrastructure / project-level ──
    modules_run += 1;
    log("attack", format!("[{modules_run:02}/{total_modules}] Attack module: {}", Category::Infrastructure.name()));
    let infra = infra_checks(&files, &frameworks, &mut idx);
    checks += 12;
    for f in &infra {
        log("vuln", format!("  ✗ [{}] {} → {}", f.severity.label(), f.title, f.file));
    }
    if infra.is_empty() {
        log("ok", "  ✓ No issues found".into());
    } else {
        log("warn", format!("  → {} issue(s) found", infra.len()));
    }
    findings.extend(infra);

    // Most severe first
    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    Analysis { findings, checks, modules_run, packages_checked }
}

static PAYMENT_SDK: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)stripe|checkout|payment_?intent|razorpay|paypal|lemonsqueezy|paddle|\bcharge").unwrap());
static CLIENT_PATH: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?:^|/)(?:components|hooks|pages|views|screens|ui)/|\.(?:jsx|tsx|vue|svelte)$").unwrap());
static SERVER_ONLY_PATH: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?:^|/)(?:scripts|tools|supabase/functions|functions|server|backend|api)/|\.(?:cjs|mjs)$").unwrap());
static TEST_PATH: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)(?:^|/)(?:_?tests?|testes?|__tests__|spec|fixtures?|mocks?|e2e|cypress|playwright)/|pgtap|\.(?:test|spec)\.[a-z]+$|(?:^|/)test[-_][^/]*$|[-_]test\.[a-z]+$").unwrap());
static LOCALE_PATH: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)(?:^|/)(?:locales?|i18n|lang|translations?|messages)/").unwrap());
static EXAMPLE_FILE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)\.(?:example|sample|template|dist)(?:\.|$)|example\.env").unwrap());
static BUILD_SCRIPT_PATH: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)(?:^|/)(?:scripts|tools|bin|build|\.github)/|(?:^|/)(?:vite|webpack|rollup|next|tailwind|postcss|babel|jest|vitest|playwright|eslint)\.config\.[a-z]+$").unwrap());

/// Context checks that a single-line signature can't express. Returns true to drop the match.
fn suppressed(r: &Rule, f: &SourceFile, lines: &[&str], i: usize, caps: &regex::Captures) -> bool {
    let line = lines[i];
    // The SQL statement (or a few lines of context) this line belongs to.
    let lookback = |n: usize| lines[i.saturating_sub(n)..=i].join("
").to_lowercase();
    if matches!(r.cat, Category::CommandInjection | Category::CodeInjection) && (BUILD_SCRIPT_PATH.is_match(&f.rel) || TEST_PATH.is_match(&f.rel)) && !line.contains("req.") && !line.contains("request.") {
        return true; // build/dev scripts run by the developer, not reachable by users
    }
    match r.id {
        "ac-supabase-policy-true" => {
            let stmt = lookback(6);
            let stmt = stmt.rsplit(';').nth(if line.trim_end().ends_with(';') { 1 } else { 0 }).unwrap_or(&stmt).to_string();
            stmt.contains("for select")
        }
        "secret-config-value" => {
            let v = caps.name("v").map(|m| m.as_str().to_lowercase()).unwrap_or_default();
            TEST_PATH.is_match(&f.rel)
                || EXAMPLE_FILE.is_match(&f.rel)
                || f.rel.contains(".github/")
                || !(f.rel.ends_with(".yml") || f.rel.ends_with(".yaml"))
                || ["test", "ci", "dummy", "local", "dev"].iter().any(|p| v.starts_with(p))
        }
        "auth-weak-secret-value" => EXAMPLE_FILE.is_match(&f.rel),
        // Code inside a string literal (examples, test data for sandboxes), not executed here.
        "cmdi-py-os-system" | "cmdi-js-exec" | "code-js-eval" | "code-py-eval" => {
            let t = line.trim_start();
            t.contains("=\"") && (t.contains("\\n") || t.contains("code")) || t.starts_with('"') || t.starts_with('\'')
        }
        "ai-agent-shell-tool" => !(f.content.contains("tool(") || f.content.contains("Tool(") || f.content.contains("tools:") || f.content.contains("@tool")),
        // shadcn/ui chart component injects generated CSS, not user content.
        "xss-react-dangerously" => f.rel.ends_with("components/ui/chart.tsx"),
        // NEXT_PUBLIC_/VITE_ names only leak when used in browser code or defined in .env files.
        "secret-public-env-exposure" => f.lang != Lang::Config && (SERVER_ONLY_PATH.is_match(&f.rel) || line.contains("Deno.env")),
        // Prices only matter where a payment is actually created on the server.
        "payment-amount-from-client" => !PAYMENT_SDK.is_match(&f.content) || f.content.contains("\"use client\"") || CLIENT_PATH.is_match(&f.rel),
        // Example/template files, comments and test fixtures hold placeholder connection strings.
        "secret-db-connection-string" | "secret-url-credentials" => {
            let t = line.trim_start();
            TEST_PATH.is_match(&f.rel)
                || EXAMPLE_FILE.is_match(&f.rel)
                || t.starts_with('#')
                || t.starts_with("//")
                || line.contains('<')
                || line.contains("user:password")
                || line.contains("username:password")
                || line.contains("Format")
                || line.contains("console.")
                || line.contains("print(")
        }
        "secret-generic" => {
            let v = caps.name("v").map(|m| m.as_str()).unwrap_or("");
            let k = caps.name("k").map(|m| m.as_str().to_uppercase()).unwrap_or_default();
            if k.contains("PUBLIC") || k.contains("PUBLISHABLE") || k.contains("DISABLED") {
                return true; // public by design, or explicitly not in use
            }
            // `ADMIN_PASSWORD_KEY = "app:adminPassword:v1"` names a storage slot; it is not a secret.
            let names_a_slot = ["STORAGE", "_NAME", "_FIELD", "_PARAM", "_HEADER", "_COOKIE", "_LS_KEY", "_POLICY", "_TYPE", "_MODE", "_LABEL", "_HINT", "_DESCRIPTION", "_MESSAGE", "_TEXT", "_PLACEHOLDER", "_PROMPT"].iter().any(|s| k.ends_with(s))
                || ["WEAK_", "EXAMPLE_", "SAMPLE_", "DUMMY_", "FAKE_", "INVALID_", "WRONG_", "BAD_"].iter().any(|p| k.starts_with(p))
                || (k.ends_with("_KEY") && ["PASSWORD", "TOKEN", "SECRET"].iter().any(|w| k[..k.len() - 4].contains(w)));
            let looks_like_name = !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || "_.:/-".contains(c)) && (v.contains([':', '.', '/']) || v.chars().all(|c| !c.is_ascii_uppercase()));
            TEST_PATH.is_match(&f.rel)
                || LOCALE_PATH.is_match(&f.rel)
                || (names_a_slot && looks_like_name)
                || names_a_slot && k.contains("POLICY")
                || lookback(5).contains("example")
                || v.starts_with('$')
                || v.starts_with('<')
                || v.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || "_.:-".contains(c))
        }
        // Supabase anon keys are public by design; only flag other roles.
        "secret-jwt-literal" => caps.name("v").and_then(|v| jwt_role(v.as_str())).is_some_and(|role| role == "anon"),
        _ => false,
    }
}

/// Adjusts a finding after context checks (e.g. a JWT that turns out to be a service key).
fn adjust(f: &mut Finding, caps: &regex::Captures) {
    if f.rule_id == "secret-jwt-literal" && caps.name("v").and_then(|v| jwt_role(v.as_str())).is_some_and(|r| r == "service_role") {
        f.severity = Severity::Critical;
        f.title = "Supabase service_role key hardcoded (bypasses all RLS)".into();
        f.description = "This JWT has role service_role: it bypasses every Row Level Security policy. Anyone with the code can read, change and delete all data.".into();
    }
}

fn jwt_role(jwt: &str) -> Option<String> {
    let payload = jwt.split('.').nth(1)?;
    let mut bytes = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in payload.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => break,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    serde_json::from_slice::<serde_json::Value>(&bytes).ok()?["role"].as_str().map(String::from)
}

fn mask(s: &str) -> String {
    let keep: String = s.chars().take(4).collect();
    format!("{keep}{}", "*".repeat(s.chars().count().saturating_sub(4).min(24)))
}

fn env_name_from_key(k: &str) -> String {
    let n: String = k.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    n.trim_matches('_').to_string()
}

fn build_finding(idx: usize, r: &Rule, f: &SourceFile, lines: &[&str], i: usize, caps: &regex::Captures) -> Finding {
    let line = lines[i];
    let m = caps.get(0).unwrap();

    // Displayed line: secrets are masked so reports never re-leak them.
    let display = |text: &str| -> String {
        let t = if r.secret {
            let target = caps.name("v").unwrap_or(m);
            text.replacen(target.as_str(), &mask(target.as_str()), 1)
        } else {
            text.to_string()
        };
        t.chars().take(400).collect()
    };

    let mut context = Vec::new();
    if r.secret {
        context.push(CtxLine { n: i + 1, text: display(line), hit: true });
    } else {
        let lo = i.saturating_sub(3);
        let hi = (i + 4).min(lines.len());
        for (j, l) in lines.iter().enumerate().take(hi).skip(lo) {
            context.push(CtxLine { n: j + 1, text: l.chars().take(400).collect(), hit: j == i });
        }
    }

    // Rule-based auto-fix
    let fixed_line = if r.secret {
        caps.name("v").and_then(|v| {
            let name = r.env_name.map(str::to_string).or_else(|| caps.name("k").map(|k| env_name_from_key(k.as_str())))?;
            let expr = f.lang.env_expr(&name)?;
            let (mut s, mut e) = (v.start(), v.end());
            let bytes = line.as_bytes();
            if s > 0 && e < bytes.len() && matches!(bytes[s - 1], b'"' | b'\'' | b'`') && bytes[e] == bytes[s - 1] {
                s -= 1;
                e += 1;
            } else {
                return None; // secret is embedded inside a larger string; needs manual fix
            }
            Some(format!("{}{}{}", &line[..s], expr, &line[e..]))
        })
    } else {
        r.auto.as_ref().and_then(|(re, rep)| {
            let new = re.replace(line, *rep).into_owned();
            (new != line).then_some(new)
        })
    };

    Finding {
        id: format!("F{idx}"),
        rule_id: r.id.into(),
        title: r.title.into(),
        category: r.cat.name().into(),
        owasp: r.cat.owasp().into(),
        severity: r.sev,
        cwe: r.cwe.into(),
        file: f.rel.clone(),
        line: i + 1,
        snippet: display(line.trim()),
        context,
        description: r.desc.into(),
        fix_hint: r.fix.into(),
        secure_example: r.example.into(),
        auto_fixable: fixed_line.is_some(),
        fixed_line,
        original_line: line.to_string(),
    }
}

fn taint_finding(idx: usize, h: &taint::Hit, f: &SourceFile, lines: &[&str]) -> Finding {
    let line = lines.get(h.line).copied().unwrap_or("");
    let lo = h.line.saturating_sub(3);
    let hi = (h.line + 4).min(lines.len());
    let context = (lo..hi).map(|j| CtxLine { n: j + 1, text: lines[j].chars().take(400).collect(), hit: j == h.line }).collect();
    Finding {
        id: format!("T{idx}"),
        rule_id: h.rule_id.into(),
        title: h.title.clone(),
        category: h.cat.name().into(),
        owasp: h.cat.owasp().into(),
        severity: h.sev,
        cwe: h.cwe.into(),
        file: f.rel.clone(),
        line: h.line + 1,
        snippet: line.trim().chars().take(400).collect(),
        context,
        description: h.desc.clone(),
        fix_hint: h.fix.into(),
        secure_example: h.example.into(),
        fixed_line: None,
        auto_fixable: false,
        original_line: line.to_string(),
    }
}

fn infra_finding(idx: &mut usize, id: &str, sev: Severity, cwe: &str, file: &str, title: &str, desc: &str, fix: &str, example: &str) -> Finding {
    *idx += 1;
    Finding {
        id: format!("I{idx}"),
        rule_id: id.into(),
        title: title.into(),
        category: Category::Infrastructure.name().into(),
        owasp: Category::Infrastructure.owasp().into(),
        severity: sev,
        cwe: cwe.into(),
        file: file.into(),
        line: 0,
        snippet: String::new(),
        context: vec![],
        description: desc.into(),
        fix_hint: fix.into(),
        secure_example: example.into(),
        fixed_line: None,
        auto_fixable: false,
        original_line: String::new(),
    }
}

fn infra_checks(files: &[SourceFile], frameworks: &[String], idx: &mut usize) -> Vec<Finding> {
    let mut out = Vec::new();
    let name_of = |f: &SourceFile| f.rel.rsplit('/').next().unwrap_or("").to_lowercase();
    let has_fw = |n: &str| frameworks.iter().any(|f| f == n);

    // Committed .env files
    let env_files: Vec<&SourceFile> = files
        .iter()
        .filter(|f| {
            let n = name_of(f);
            n.starts_with(".env") && !n.contains("example") && !n.contains("sample") && !n.contains("template")
        })
        .collect();
    for f in &env_files {
        out.push(infra_finding(
            idx, "infra-env-committed", Severity::High, "CWE-538", &f.rel,
            "Environment file committed to the project",
            "A .env file with real configuration is part of the uploaded code. These usually contain database passwords and API keys and end up on GitHub.",
            "Remove the file from the repo, add `.env*` to .gitignore, rotate every secret inside it, and commit a .env.example with placeholder values instead.",
            "# .gitignore\n.env\n.env.*\n!.env.example",
        ));
    }
    let gitignore = files.iter().find(|f| f.rel == ".gitignore" || f.rel.ends_with("/.gitignore"));
    if !env_files.is_empty() && gitignore.is_none_or(|g| !g.content.contains(".env")) {
        out.push(infra_finding(
            idx, "infra-gitignore-env", Severity::Medium, "CWE-538", ".gitignore",
            ".env is not listed in .gitignore",
            "Without a .gitignore rule, environment files get committed and pushed.",
            "Add .env patterns to .gitignore.", ".env\n.env.local\n.env.*.local",
        ));
    }

    // Dockerfile without USER
    for f in files.iter().filter(|f| f.lang == Lang::Docker) {
        let has_user = f.content.lines().any(|l| l.trim_start().to_uppercase().starts_with("USER ") && !l.contains("root"));
        if !has_user {
            out.push(infra_finding(
                idx, "infra-docker-root", Severity::Medium, "CWE-250", &f.rel,
                "Container runs as root",
                "No non-root USER is set, so a compromise of the app gives root inside the container (and makes container escapes easier).",
                "Create and switch to an unprivileged user.", "RUN addgroup -S app && adduser -S app -G app\nUSER app",
            ));
        }
    }

    // Express hardening
    let pkg_jsons: Vec<&SourceFile> = files.iter().filter(|f| name_of(f) == "package.json").collect();
    let all_pkg = pkg_jsons.iter().map(|f| f.content.as_str()).collect::<Vec<_>>().join("\n");
    if has_fw("Express") {
        if !all_pkg.contains("\"helmet\"") {
            out.push(infra_finding(
                idx, "infra-express-no-helmet", Severity::Medium, "CWE-693", "package.json",
                "Express app without security headers (helmet)",
                "Missing headers like Content-Security-Policy, X-Frame-Options and HSTS make XSS, clickjacking and downgrade attacks easier. Express also advertises itself via X-Powered-By.",
                "Install helmet and register it before your routes.", "import helmet from 'helmet';\napp.use(helmet());",
            ));
        }
        if !all_pkg.contains("rate-limit") && !all_pkg.contains("rate-limiter") {
            out.push(infra_finding(
                idx, "infra-no-rate-limit", Severity::Medium, "CWE-307", "package.json",
                "No rate limiting (brute force / credential stuffing)",
                "Without rate limits attackers can try thousands of passwords per minute, spam signup/OTP endpoints and run up your bills.",
                "Add express-rate-limit, especially on auth routes.", "app.use('/api/auth', rateLimit({ windowMs: 15*60*1000, max: 20 }));",
            ));
        }
    }

    // Next.js CSP
    if has_fw("Next.js") {
        let has_csp = files.iter().any(|f| f.content.contains("Content-Security-Policy"));
        if !has_csp {
            out.push(infra_finding(
                idx, "infra-next-no-csp", Severity::Low, "CWE-693", "next.config",
                "No Content-Security-Policy configured",
                "A CSP is the main defense-in-depth against XSS. None was found in next.config or middleware.",
                "Add security headers in next.config.js headers() or middleware.",
                "async headers() { return [{ source: '/(.*)', headers: [{ key: 'Content-Security-Policy', value: \"default-src 'self'\" }] }]; }",
            ));
        }
    }

    // Supabase / Postgres: every table must have RLS enabled. Reported at each CREATE TABLE line.
    let sql_files: Vec<&SourceFile> = files.iter().filter(|f| f.lang == Lang::Sql).collect();
    let sql_all: String = sql_files.iter().map(|f| f.content.to_lowercase()).collect::<Vec<_>>().join("\n");
    let _ = has_fw("Supabase");
    {
        let re_table = regex::Regex::new(r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?([a-z0-9_.\x22]+)").unwrap();
        for f in &sql_files {
            // Only schemas exposed through Supabase/PostgREST need RLS: a plain backend database does not.
            let lc = f.content.to_lowercase();
            let exposed = f.rel.to_lowercase().contains("supabase") || lc.contains("auth.uid()") || lc.contains("row level security") || lc.contains("auth.users") || lc.contains("to anon") || lc.contains("to authenticated");
            if !exposed {
                continue;
            }
            for (i, line) in f.content.lines().enumerate() {
                if line.trim_start().starts_with("--") {
                    continue;
                }
                let Some(c) = re_table.captures(line) else { continue };
                let t = c[1].replace('"', "").to_lowercase();
                let short = t.rsplit('.').next().unwrap_or(&t).to_string();
                let enabled = [format!("{t} enable row level security"), format!("{short} enable row level security"), format!("\"{short}\" enable row level security")]
                    .iter()
                    .any(|p| sql_all.contains(p.as_str()));
                if enabled {
                    continue;
                }
                *idx += 1;
                out.push(Finding {
                    id: format!("I{idx}"),
                    rule_id: "infra-supabase-no-rls".into(),
                    title: format!("Table `{short}` has no Row Level Security"),
                    category: Category::AccessControl.name().into(),
                    owasp: Category::AccessControl.owasp().into(),
                    severity: Severity::Critical,
                    cwe: "CWE-284".into(),
                    file: f.rel.clone(),
                    line: i + 1,
                    snippet: line.trim().to_string(),
                    context: vec![CtxLine { n: i + 1, text: line.to_string(), hit: true }],
                    description: "The Supabase anon key ships to every browser. A table without RLS can be read, modified or deleted by anyone who opens DevTools. This is the most common critical bug in AI-built apps (Lovable, Bolt, v0).".into(),
                    fix_hint: "Enable RLS on the table and add policies that check auth.uid().".into(),
                    secure_example: format!("alter table {t} enable row level security;
create policy \"own rows\" on {t} for all using (auth.uid() = user_id);"),
                    fixed_line: None,
                    auto_fixable: false,
                    original_line: line.to_string(),
                });
            }
        }
    }
    out
}

pub fn detect_frameworks(files: &[SourceFile]) -> Vec<String> {
    let mut fw = Vec::new();
    let all_manifest: String = files
        .iter()
        .filter(|f| {
            let n = f.rel.rsplit('/').next().unwrap_or("");
            n == "package.json" || n.starts_with("requirements") || n == "pyproject.toml" || n == "composer.json" || n == "go.mod" || n == "Gemfile" || n == "pom.xml"
        })
        .map(|f| f.content.to_lowercase())
        .collect::<Vec<_>>()
        .join("\n");
    let any_code = |needle: &str| files.iter().any(|f| f.content.contains(needle));
    let checks: &[(&str, &str)] = &[
        ("\"next\"", "Next.js"),
        ("\"react\"", "React"),
        ("\"vue\"", "Vue"),
        ("\"svelte\"", "Svelte"),
        ("\"nuxt\"", "Nuxt"),
        ("\"express\"", "Express"),
        ("\"fastify\"", "Fastify"),
        ("\"@nestjs/core\"", "NestJS"),
        ("@supabase/supabase-js", "Supabase"),
        ("\"firebase\"", "Firebase"),
        ("\"prisma\"", "Prisma"),
        ("\"@prisma/client\"", "Prisma"),
        ("\"mongoose\"", "MongoDB/Mongoose"),
        ("\"openai\"", "OpenAI SDK"),
        ("@anthropic-ai/sdk", "Anthropic SDK"),
        ("django", "Django"),
        ("flask", "Flask"),
        ("fastapi", "FastAPI"),
        ("laravel/framework", "Laravel"),
        ("gin-gonic", "Gin"),
        ("rails", "Rails"),
        ("spring-boot", "Spring Boot"),
    ];
    for (needle, name) in checks {
        if all_manifest.contains(needle) && !fw.contains(&name.to_string()) {
            fw.push(name.to_string());
        }
    }
    if !fw.contains(&"Supabase".to_string()) && (any_code("createClient(") && any_code("supabase")) {
        fw.push("Supabase".into());
    }
    fw
}

/// Per language: a RegexSet of every applicable signature, and the RULES index of each set entry.
static RULE_SETS: LazyLock<HashMap<Lang, Vec<(regex::RegexSet, Vec<usize>)>>> = LazyLock::new(|| {
    let langs = [
        Lang::Js, Lang::Py, Lang::Php, Lang::Java, Lang::Go, Lang::Ruby, Lang::CSharp, Lang::Template, Lang::Sql, Lang::Config, Lang::Docker,
        Lang::Shell, Lang::Rules, Lang::C, Lang::Rust, Lang::Swift, Lang::Dart, Lang::Solidity,
    ];
    langs
        .into_iter()
        .map(|l| {
            let ids: Vec<usize> = RULES.iter().enumerate().filter(|(_, r)| r.applies_to(l)).map(|(i, _)| i).collect();
            // Small sets keep each lazy DFA's cache from thrashing (one big set is far slower).
            let sets = ids
                .chunks(16)
                .map(|c| (regex::RegexSetBuilder::new(c.iter().map(|&i| RULES[i].re.as_str())).dfa_size_limit(32 << 20).build().expect("rule set"), c.to_vec()))
                .collect();
            (l, sets)
        })
        .collect()
});

pub fn index(root: &Path) -> Result<Vec<SourceFile>, String> {
    let mut out = Vec::new();
    let walker = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| {
        !(e.file_type().is_dir() && e.depth() > 0 && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
    });
    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(lang) = Lang::detect(path) else { continue };
        let Ok(meta) = entry.metadata() else { continue };
        if meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(path) else { continue };
        if bytes.iter().take(8000).any(|b| *b == 0) {
            continue; // binary
        }
        let rel = path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
        out.push(SourceFile { rel, lang, content: String::from_utf8_lossy(&bytes).into_owned() });
        if out.len() >= MAX_FILES {
            break;
        }
    }
    Ok(out)
}

/// If the project root holds just one folder (typical for zips/GitHub downloads), descend into it.
fn unwrap_single_dir(root: &Path) -> PathBuf {
    let mut cur = root.to_path_buf();
    for _ in 0..3 {
        let Ok(rd) = fs::read_dir(&cur) else { break };
        let entries: Vec<_> = rd.flatten().filter(|e| e.file_name() != "__MACOSX").collect();
        if entries.len() == 1 && entries[0].file_type().map(|t| t.is_dir()).unwrap_or(false) && entries[0].file_name() != ".git" {
            cur = entries[0].path();
        } else {
            break;
        }
    }
    cur
}

fn extract_zip(zip_path: &Path, dest: &Path) -> Result<(usize, u64), String> {
    let file = fs::File::open(zip_path).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("Invalid ZIP file: {e}"))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(format!("ZIP has too many entries ({} > {MAX_ZIP_ENTRIES})", archive.len()));
    }
    let mut total: u64 = 0;
    let mut count = 0usize;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        // enclosed_name() rejects absolute paths and `..` components (zip-slip).
        let Some(rel) = entry.enclosed_name() else { continue };
        if rel.components().any(|c| SKIP_DIRS.contains(&c.as_os_str().to_string_lossy().as_ref())) {
            continue;
        }
        let out_path = dest.join(rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(p) = out_path.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        let mut out = fs::File::create(&out_path).map_err(|e| e.to_string())?;
        let remaining = MAX_EXTRACT_BYTES.saturating_sub(total);
        let mut limited = (&mut entry).take(remaining + 1);
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = limited.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_EXTRACT_BYTES {
                return Err("Archive expands beyond the 500 MB limit (possible zip bomb)".into());
            }
            out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        count += 1;
    }
    Ok((count, total))
}

fn b64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for k in 0..4 {
            out.push(if k <= c.len() { T[(n >> (18 - 6 * k) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

fn clone_repo(url: &str, token: Option<&str>, dest: &Path) -> Result<(), String> {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.symlinks=false", "-c", "protocol.file.allow=never", "clone", "--depth", "1", "--single-branch", "--no-tags", "--", url])
        .arg(dest)
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Some(t) = token {
        // Passed through git's env-config so the token never appears in process args, the URL or .git/config.
        cmd.env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader")
            .env("GIT_CONFIG_VALUE_0", format!("AUTHORIZATION: basic {}", b64(format!("x-access-token:{t}").as_bytes())));
    }
    let mut child = cmd
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not start git: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => {
                if status.success() {
                    return Ok(());
                }
                let mut err = String::new();
                if let Some(mut s) = child.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                let msg = err.lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("unknown error").to_string();
                let hint = if token.is_some() { "check the repository URL and that the token can read it" } else { "is the repository public?" };
                return Err(format!("git clone failed: {msg} ({hint})"));
            }
            None if Instant::now() > deadline => {
                let _ = child.kill();
                return Err("git clone timed out after 180s".into());
            }
            None => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}
