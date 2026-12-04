//! Live vulnerability lookup against OSV.dev (the open-source vulnerability database that
//! aggregates GitHub Security Advisories, PyPA, Go, RustSec, npm and more).
//!
//! Only package names and versions are sent; never source code. Results are cached in memory,
//! and if the API is unreachable the scanner falls back to its built-in advisory list.
//! Set OSV=off to disable.

use crate::rules::{Category, CtxLine, Finding, Severity};
use crate::scanner::SourceFile;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const API: &str = "https://api.osv.dev/v1";
const MAX_DETAIL_FETCHES: usize = 400;

pub struct Pkg {
    pub eco: &'static str,
    pub name: String,
    pub version: String,
    pub file: String,
    pub line: usize,
    pub original: String,
    /// Text in `original` that holds the version (replaced by the auto-fix).
    pub spec: String,
}

type QueryKey = (&'static str, String, String);
static QUERY_CACHE: LazyLock<Mutex<HashMap<QueryKey, Vec<String>>>> = LazyLock::new(Default::default);
static VULN_CACHE: LazyLock<Mutex<HashMap<String, Value>>> = LazyLock::new(Default::default);

pub fn enabled() -> bool {
    std::env::var("OSV").map(|v| v != "off" && v != "0").unwrap_or(true)
}

fn short(eco: &str) -> &'static str {
    match eco {
        "npm" => "npm",
        "PyPI" => "pypi",
        "Packagist" => "packagist",
        "Go" => "go",
        _ => "crates",
    }
}

/// Concrete version from a declared spec: "^1.6.0" -> "1.6.0". None for ranges we can't pin (latest, *, git URLs).
fn clean_version(spec: &str) -> Option<String> {
    let s = spec.trim().trim_start_matches(['^', '~', '=', '>', '<', 'v', ' ']);
    let v = s.split([' ', ',', '|']).next()?.trim();
    (v.chars().next()?.is_ascii_digit() && v.contains('.')).then(|| v.to_string())
}

pub fn ver_key(v: &str) -> Vec<u64> {
    v.trim_start_matches('v').split(['.', '-', '+']).take(4).map(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0)).collect()
}

fn line_with(f: &SourceFile, needle: &str) -> (usize, String) {
    f.content.lines().enumerate().find(|(_, l)| l.contains(needle)).map(|(i, l)| (i + 1, l.to_string())).unwrap_or((1, String::new()))
}

/// Dependencies declared in manifests (package.json, requirements*.txt, composer.json, go.mod, Cargo.toml).
pub fn manifest_packages(files: &[SourceFile]) -> Vec<Pkg> {
    let mut out = Vec::new();
    for f in files {
        let name = f.rel.rsplit('/').next().unwrap_or("").to_lowercase();
        let json_deps = |sections: &[&str], eco: &'static str, out: &mut Vec<Pkg>| {
            let Ok(j) = serde_json::from_str::<Value>(&f.content) else { return };
            for sec in sections {
                let Some(deps) = j.get(*sec).and_then(|d| d.as_object()) else { continue };
                for (pkg, spec) in deps {
                    let Some(spec) = spec.as_str() else { continue };
                    if pkg == "php" || pkg.starts_with("ext-") {
                        continue;
                    }
                    let Some(version) = clean_version(spec) else { continue };
                    let (line, original) = line_with(f, &format!("\"{pkg}\""));
                    out.push(Pkg { eco, name: pkg.clone(), version, file: f.rel.clone(), line, original, spec: spec.to_string() });
                }
            }
        };
        if name == "package.json" {
            json_deps(&["dependencies", "devDependencies"], "npm", &mut out);
        } else if name == "composer.json" {
            json_deps(&["require", "require-dev"], "Packagist", &mut out);
        } else if name.starts_with("requirements") && name.ends_with(".txt") {
            for (i, raw) in f.content.lines().enumerate() {
                let l = raw.split('#').next().unwrap_or("").trim();
                let Some((pkg, ver)) = l.split_once("===").or_else(|| l.split_once("==")) else { continue };
                let pkg = pkg.trim().split('[').next().unwrap_or("").to_lowercase().replace('_', "-");
                let ver = ver.trim().split([';', ' ']).next().unwrap_or("").to_string();
                if pkg.is_empty() || clean_version(&ver).is_none() {
                    continue;
                }
                out.push(Pkg { eco: "PyPI", name: pkg, version: ver.clone(), file: f.rel.clone(), line: i + 1, original: raw.to_string(), spec: ver });
            }
        } else if name == "go.mod" {
            for (i, raw) in f.content.lines().enumerate() {
                let t = raw.trim().trim_start_matches("require").trim();
                let mut parts = t.split_whitespace();
                let (Some(module), Some(ver)) = (parts.next(), parts.next()) else { continue };
                if !module.contains('/') || !ver.starts_with('v') || module.starts_with("//") {
                    continue;
                }
                let v = ver.trim_start_matches('v').to_string();
                out.push(Pkg { eco: "Go", name: module.to_string(), version: v, file: f.rel.clone(), line: i + 1, original: raw.to_string(), spec: ver.to_string() });
            }
        } else if name == "cargo.toml" {
            let mut in_deps = false;
            for (i, raw) in f.content.lines().enumerate() {
                let t = raw.trim();
                if t.starts_with('[') {
                    in_deps = t.contains("dependencies");
                    continue;
                }
                if !in_deps {
                    continue;
                }
                let Some((pkg, rest)) = t.split_once('=') else { continue };
                let rest = rest.trim();
                let spec = if rest.starts_with('"') {
                    rest.trim_matches('"').to_string()
                } else if let Some(p) = rest.find("version") {
                    rest[p..].split('"').nth(1).unwrap_or("").to_string()
                } else {
                    continue;
                };
                let Some(version) = clean_version(&spec).map(|v| if v.matches('.').count() == 1 { format!("{v}.0") } else { v }) else { continue };
                out.push(Pkg { eco: "crates.io", name: pkg.trim().to_string(), version, file: f.rel.clone(), line: i + 1, original: raw.to_string(), spec });
            }
        }
    }
    out
}

fn client() -> Option<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder().user_agent("SlopToSecure-scanner").timeout(Duration::from_secs(15)).build().ok()
}

/// Vulnerability ids per package (cached).
fn query(c: &reqwest::blocking::Client, pkgs: &[Pkg]) -> Option<Vec<Vec<String>>> {
    let keys: Vec<QueryKey> = pkgs.iter().map(|p| (p.eco, p.name.clone(), p.version.clone())).collect();
    let missing: Vec<usize> = {
        let cache = QUERY_CACHE.lock().unwrap();
        (0..keys.len()).filter(|i| !cache.contains_key(&keys[*i])).collect()
    };
    for chunk in missing.chunks(500) {
        let queries: Vec<Value> = chunk.iter().map(|&i| json!({ "package": { "name": keys[i].1, "ecosystem": keys[i].0 }, "version": keys[i].2 })).collect();
        let resp: Value = c.post(format!("{API}/querybatch")).json(&json!({ "queries": queries })).send().ok()?.error_for_status().ok()?.json().ok()?;
        let results = resp.get("results")?.as_array()?;
        let mut cache = QUERY_CACHE.lock().unwrap();
        for (k, &i) in chunk.iter().enumerate() {
            let ids = results.get(k).and_then(|r| r.get("vulns")).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v["id"].as_str().map(String::from)).collect()).unwrap_or_default();
            cache.insert(keys[i].clone(), ids);
        }
    }
    let cache = QUERY_CACHE.lock().unwrap();
    Some(keys.iter().map(|k| cache.get(k).cloned().unwrap_or_default()).collect())
}

fn fetch_details(c: &reqwest::blocking::Client, ids: &[String]) {
    let todo: Vec<String> = {
        let cache = VULN_CACHE.lock().unwrap();
        ids.iter().filter(|id| !cache.contains_key(*id)).take(MAX_DETAIL_FETCHES).cloned().collect()
    };
    let deadline = Instant::now() + Duration::from_secs(25);
    let next = Mutex::new(todo.into_iter());
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| loop {
                let Some(id) = next.lock().unwrap().next() else { break };
                if Instant::now() > deadline {
                    break;
                }
                if let Some(v) = c.get(format!("{API}/vulns/{id}")).send().ok().and_then(|r| r.json::<Value>().ok()) {
                    VULN_CACHE.lock().unwrap().insert(id, v);
                }
            });
        }
    });
}

fn severity_of(v: &Value) -> Severity {
    let label = v["database_specific"]["severity"].as_str().unwrap_or("").to_uppercase();
    match label.as_str() {
        "CRITICAL" => return Severity::Critical,
        "HIGH" => return Severity::High,
        "MODERATE" | "MEDIUM" => return Severity::Medium,
        "LOW" => return Severity::Low,
        _ => {}
    }
    // CVSS v3 vector without a label: approximate from impact metrics.
    let vec = v["severity"].as_array().and_then(|a| a.iter().find_map(|s| s["score"].as_str())).unwrap_or("");
    if vec.contains("AV:N") && vec.contains("C:H") && vec.contains("I:H") {
        Severity::Critical
    } else if vec.contains(":H") {
        Severity::High
    } else {
        Severity::Medium
    }
}

fn display_id(v: &Value) -> String {
    v["aliases"].as_array().and_then(|a| a.iter().filter_map(|x| x.as_str()).find(|x| x.starts_with("CVE-"))).or(v["id"].as_str()).unwrap_or("").to_string()
}

/// Lowest version that fixes `v` for this package above `current`, if any.
fn fixed_for(v: &Value, p: &Pkg) -> Option<String> {
    let cur = ver_key(&p.version);
    let mut best: Option<String> = None;
    for a in v["affected"].as_array()? {
        let pname = a["package"]["name"].as_str().unwrap_or("");
        if !pname.eq_ignore_ascii_case(&p.name) && pname.replace('_', "-").to_lowercase() != p.name {
            continue;
        }
        for r in a["ranges"].as_array().into_iter().flatten() {
            for e in r["events"].as_array().into_iter().flatten() {
                if let Some(fx) = e["fixed"].as_str() {
                    if ver_key(fx) > cur && best.as_ref().is_none_or(|b| ver_key(fx) < ver_key(b)) {
                        best = Some(fx.trim_start_matches('v').to_string());
                    }
                }
            }
        }
    }
    best
}

pub struct OsvResult {
    pub findings: Vec<Finding>,
    pub packages: usize,
    pub advisories: usize,
}

/// None if OSV could not be reached (the caller falls back to the built-in list).
pub fn audit(files: &[SourceFile], idx: &mut usize) -> Option<OsvResult> {
    let pkgs = manifest_packages(files);
    if pkgs.is_empty() {
        return Some(OsvResult { findings: vec![], packages: 0, advisories: 0 });
    }
    let c = client()?;
    let ids = query(&c, &pkgs)?;
    let all: Vec<String> = ids.iter().flatten().cloned().collect::<HashSet<_>>().into_iter().collect();
    fetch_details(&c, &all);
    let cache = VULN_CACHE.lock().unwrap();
    let mut findings = Vec::new();
    let mut advisories = 0;
    for (p, ids) in pkgs.iter().zip(&ids) {
        let vulns: Vec<&Value> = ids.iter().filter_map(|id| cache.get(id)).collect();
        if vulns.is_empty() && ids.is_empty() {
            continue;
        }
        advisories += ids.len();
        let sev = vulns.iter().map(|v| severity_of(v)).min().unwrap_or(Severity::Medium);
        let fixes: Vec<Option<String>> = vulns.iter().map(|v| fixed_for(v, p)).collect();
        let target = fixes.iter().flatten().max_by_key(|f| ver_key(f)).cloned();
        let unfixed = fixes.iter().filter(|f| f.is_none()).count();
        // Auto-fix stays within the current major version (a major upgrade can break the app).
        let major = ver_key(&p.version).first().copied().unwrap_or(0);
        let same_major: Vec<&String> = fixes.iter().flatten().filter(|f| ver_key(f).first().copied().unwrap_or(0) == major).collect();
        let safe_target = same_major.iter().max_by_key(|f| ver_key(f)).map(|s| s.to_string());
        let needs_major = fixes.iter().flatten().filter(|f| ver_key(f).first().copied().unwrap_or(0) != major).count();
        let mut listed: Vec<(Severity, String, String)> = vulns.iter().map(|v| (severity_of(v), display_id(v), v["summary"].as_str().unwrap_or("").to_string())).collect();
        listed.sort_by(|a, b| a.0.cmp(&b.0));
        let n = ids.len();
        let title = if n == 1 {
            format!("{}@{}: {}", p.name, p.version, listed.first().map(|l| l.2.as_str()).filter(|s| !s.is_empty()).unwrap_or("known vulnerability"))
        } else {
            format!("{}@{}: {} known vulnerabilities ({})", p.name, p.version, n, listed.iter().take(2).map(|l| l.1.as_str()).collect::<Vec<_>>().join(", "))
        };
        let mut desc = format!("Version {} of {} ({}) is affected by {} published advisor{} in the OSV.dev database:\n", p.version, p.name, p.eco, n, if n == 1 { "y" } else { "ies" });
        for (s, id, sum) in listed.iter().take(6) {
            desc.push_str(&format!("• [{}] {} {}\n", s.label(), id, sum));
        }
        if n > 6 {
            desc.push_str(&format!("• … and {} more\n", n - 6));
        }
        let fixed_line = safe_target.as_ref().and_then(|t| {
            if p.original.is_empty() || !p.original.contains(&p.spec) {
                return None;
            }
            let new_spec = match p.eco {
                "npm" | "Packagist" => format!("^{t}"),
                "Go" => format!("v{t}"),
                _ => t.clone(),
            };
            Some(p.original.replacen(&p.spec, &new_spec, 1))
        });
        let all = if n == 1 { "it".to_string() } else { format!("all {n} advisories") };
        let mut fix_hint = match (&target, unfixed) {
            (Some(t), 0) => format!("Upgrade {} to {} or later (fixes {all}), reinstall dependencies and run your tests.", p.name, t),
            (Some(t), u) => format!("Upgrade {} to {} or later; {} advisor{} have no fixed release yet, so consider replacing the package.", p.name, t, u, if u == 1 { "y" } else { "ies" }),
            (None, _) => format!("No fixed release is available for these advisories. Replace {} with a maintained alternative or mitigate as described in the advisory.", p.name),
        };
        if needs_major > 0 {
            match &safe_target {
                Some(st) => fix_hint.push_str(&format!(" The auto-fix upgrades within your current major version to {st}; {needs_major} advisor{} only fixed in a newer major version, which may need code changes - follow the package's upgrade guide.", if needs_major == 1 { "y is" } else { "ies are" })),
                None => fix_hint.push_str(" This requires a new major version, which can include breaking changes, so it is not applied automatically - follow the package's upgrade guide."),
            }
        }
        // A caret/tilde range whose own span already contains the fix: the installed version depends
        // on the lockfile, so this is a "verify" item rather than a confirmed vulnerable install.
        let ranged = p.spec.trim_start().starts_with(['^', '~']);
        let range_has_fix = ranged
            && needs_major == 0
            && unfixed == 0
            && safe_target.as_ref().is_some_and(|t| {
                let (a, b) = (ver_key(&p.version), ver_key(t));
                if p.spec.trim_start().starts_with('~') { a.get(..2) == b.get(..2) } else { a.first() == b.first() }
            });
        let (sev, fix_hint) = if range_has_fix {
            let t = safe_target.clone().unwrap_or_default();
            (
                Severity::Low,
                format!("Your manifest allows {} {}, and versions >= {t} in that range are patched. Make sure your lockfile resolves to {t} or later (or raise the minimum version). {fix_hint}", p.name, p.spec),
            )
        } else {
            (sev, fix_hint)
        };
        *idx += 1;
        findings.push(Finding {
            id: format!("D{idx}"),
            rule_id: format!("sca-{}-{}", short(p.eco), p.name),
            title,
            category: Category::Dependencies.name().into(),
            owasp: Category::Dependencies.owasp().into(),
            severity: sev,
            cwe: listed.first().map(|l| l.1.clone()).unwrap_or_else(|| ids[0].clone()),
            file: p.file.clone(),
            line: p.line,
            snippet: p.original.trim().to_string(),
            context: vec![CtxLine { n: p.line, text: p.original.clone(), hit: true }],
            description: desc,
            fix_hint,
            secure_example: target.map(|t| format!("{} {}", p.name, t)).unwrap_or_default(),
            auto_fixable: fixed_line.is_some(),
            fixed_line,
            original_line: p.original.clone(),
        });
    }
    Some(OsvResult { packages: pkgs.len(), advisories, findings })
}
