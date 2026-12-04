//! Software Composition Analysis: checks package.json / requirements.txt against
//! a built-in list of known-vulnerable versions and proposes version bumps.

use crate::rules::{Category, CtxLine, Finding, Severity};
use crate::scanner::SourceFile;

struct Advisory {
    eco: &'static str, // "npm" | "pypi"
    pkg: &'static str,
    introduced: &'static str,
    fixed: Option<&'static str>,
    sev: Severity,
    id: &'static str,
    title: &'static str,
}

const fn adv(eco: &'static str, pkg: &'static str, introduced: &'static str, fixed: Option<&'static str>, sev: Severity, id: &'static str, title: &'static str) -> Advisory {
    Advisory { eco, pkg, introduced, fixed, sev, id, title }
}

use Severity::*;

const ADVISORIES: &[Advisory] = &[
    // npm
    adv("npm", "next", "11.1.4", Some("12.3.5"), Critical, "CVE-2025-29927", "Middleware authorization bypass via x-middleware-subrequest header"),
    adv("npm", "next", "13.0.0", Some("13.5.9"), Critical, "CVE-2025-29927", "Middleware authorization bypass via x-middleware-subrequest header"),
    adv("npm", "next", "14.0.0", Some("14.2.25"), Critical, "CVE-2025-29927", "Middleware authorization bypass via x-middleware-subrequest header"),
    adv("npm", "next", "15.0.0", Some("15.2.3"), Critical, "CVE-2025-29927", "Middleware authorization bypass via x-middleware-subrequest header"),
    adv("npm", "lodash", "0.0.0", Some("4.17.21"), High, "CVE-2021-23337", "Command injection via template(); prototype pollution"),
    adv("npm", "minimist", "0.0.0", Some("1.2.6"), Critical, "CVE-2021-44906", "Prototype pollution"),
    adv("npm", "axios", "0.0.0", Some("1.8.2"), High, "CVE-2025-27152", "SSRF and credential leakage via absolute URLs"),
    adv("npm", "jsonwebtoken", "0.0.0", Some("9.0.0"), High, "CVE-2022-23529", "Insecure key handling / signature validation bypass"),
    adv("npm", "express", "0.0.0", Some("4.20.0"), Medium, "CVE-2024-43796", "XSS via res.redirect()"),
    adv("npm", "node-serialize", "0.0.0", None, Critical, "CVE-2017-5941", "Remote code execution via unserialize()"),
    adv("npm", "moment", "0.0.0", Some("2.29.4"), High, "CVE-2022-31129", "ReDoS in RFC2822 date parsing"),
    adv("npm", "ws", "7.0.0", Some("7.5.10"), High, "CVE-2024-37890", "DoS via many HTTP headers"),
    adv("npm", "ws", "8.0.0", Some("8.17.1"), High, "CVE-2024-37890", "DoS via many HTTP headers"),
    adv("npm", "ejs", "0.0.0", Some("3.1.7"), Critical, "CVE-2022-29078", "Server-side template injection leading to RCE"),
    adv("npm", "handlebars", "0.0.0", Some("4.7.7"), Critical, "CVE-2021-23369", "Remote code execution when compiling untrusted templates"),
    adv("npm", "mongoose", "6.0.0", Some("6.13.6"), Critical, "CVE-2025-23061", "Search injection via nested $where in populate()"),
    adv("npm", "mongoose", "7.0.0", Some("7.8.4"), Critical, "CVE-2025-23061", "Search injection via nested $where in populate()"),
    adv("npm", "mongoose", "8.0.0", Some("8.9.5"), Critical, "CVE-2025-23061", "Search injection via nested $where in populate()"),
    adv("npm", "semver", "7.0.0", Some("7.5.2"), Medium, "CVE-2022-25883", "ReDoS in Range parsing"),
    adv("npm", "jquery", "0.0.0", Some("3.5.0"), Medium, "CVE-2020-11023", "XSS when passing HTML to DOM manipulation methods"),
    adv("npm", "xml2js", "0.0.0", Some("0.5.0"), Medium, "CVE-2023-0842", "Prototype pollution"),
    adv("npm", "body-parser", "0.0.0", Some("1.20.3"), High, "CVE-2024-45590", "Denial of service with URL encoding enabled"),
    adv("npm", "path-to-regexp", "0.0.0", Some("0.1.10"), High, "CVE-2024-45296", "ReDoS via backtracking regular expressions"),
    adv("npm", "cookie", "0.0.0", Some("0.7.0"), Low, "CVE-2024-47764", "Cookie name/path/domain injection"),
    adv("npm", "tar", "0.0.0", Some("6.2.1"), Medium, "CVE-2024-28863", "DoS via deeply nested folders"),
    adv("npm", "vite", "4.0.0", Some("4.5.10"), Medium, "CVE-2025-30208", "Arbitrary file read via server.fs.deny bypass"),
    adv("npm", "vite", "5.0.0", Some("5.4.15"), Medium, "CVE-2025-30208", "Arbitrary file read via server.fs.deny bypass"),
    // PyPI
    adv("pypi", "django", "0.0.0", Some("4.0.0"), High, "EOL", "Unsupported Django version (no security patches)"),
    adv("pypi", "django", "4.0.0", Some("4.2.15"), Critical, "CVE-2024-42005", "SQL injection in QuerySet.values()/values_list() with JSONField"),
    adv("pypi", "django", "5.0.0", Some("5.0.8"), Critical, "CVE-2024-42005", "SQL injection in QuerySet.values()/values_list() with JSONField"),
    adv("pypi", "flask", "0.0.0", Some("2.2.5"), High, "CVE-2023-30861", "Session cookie disclosure via caching proxies"),
    adv("pypi", "flask", "2.3.0", Some("2.3.2"), High, "CVE-2023-30861", "Session cookie disclosure via caching proxies"),
    adv("pypi", "requests", "0.0.0", Some("2.32.0"), Medium, "CVE-2024-35195", "Certificate verification stays disabled across Session requests"),
    adv("pypi", "pyyaml", "0.0.0", Some("5.4"), Critical, "CVE-2020-14343", "Arbitrary code execution via full_load / FullLoader"),
    adv("pypi", "jinja2", "0.0.0", Some("3.1.5"), Medium, "CVE-2024-56201", "Sandbox breakout via malicious filenames"),
    adv("pypi", "urllib3", "0.0.0", Some("1.26.19"), Medium, "CVE-2024-37891", "Proxy-Authorization header leaked on cross-origin redirect"),
    adv("pypi", "urllib3", "2.0.0", Some("2.2.2"), Medium, "CVE-2024-37891", "Proxy-Authorization header leaked on cross-origin redirect"),
    adv("pypi", "pillow", "0.0.0", Some("10.3.0"), High, "CVE-2024-28219", "Buffer overflow in _imagingcms"),
    adv("pypi", "werkzeug", "0.0.0", Some("3.0.3"), High, "CVE-2024-34069", "Debugger remote code execution"),
    adv("pypi", "cryptography", "0.0.0", Some("42.0.4"), Medium, "CVE-2024-26130", "NULL pointer dereference in PKCS#12 handling"),
];

pub fn advisory_count() -> usize {
    ADVISORIES.len()
}

fn parse_ver(s: &str) -> Option<[u64; 3]> {
    let s = s.trim().trim_start_matches(['^', '~', '=', '>', '<', 'v', ' ']);
    let core = s.split(['-', '+', ' ', ',']).next()?;
    let mut out = [0u64; 3];
    let mut any = false;
    for (i, part) in core.split('.').take(3).enumerate() {
        if part == "x" || part == "*" {
            break;
        }
        out[i] = part.parse().ok()?;
        any = true;
    }
    any.then_some(out)
}

fn lt(a: [u64; 3], b: [u64; 3]) -> bool {
    a < b
}

fn matches(adv: &Advisory, v: [u64; 3]) -> bool {
    let intro = parse_ver(adv.introduced).unwrap_or([0, 0, 0]);
    if lt(v, intro) {
        return false;
    }
    match adv.fixed.and_then(parse_ver) {
        Some(f) => lt(v, f),
        None => true,
    }
}

fn line_of(file: &SourceFile, needle: &str) -> Option<(usize, String)> {
    file.content
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains(needle))
        .map(|(i, l)| (i + 1, l.to_string()))
}

fn make(file: &SourceFile, a: &Advisory, version: &str, line: usize, original: String, fixed_line: Option<String>, idx: &mut usize) -> Finding {
    *idx += 1;
    let fix_hint = match a.fixed {
        Some(f) => format!("Upgrade {} to {} or later, then reinstall dependencies and re-run tests.", a.pkg, f),
        None => format!("No fixed version exists. Remove {} and replace it with a safe alternative.", a.pkg),
    };
    Finding {
        id: format!("D{}", *idx),
        rule_id: format!("sca-{}-{}", a.eco, a.pkg),
        title: format!("{}@{}: {}", a.pkg, version, a.title),
        category: Category::Dependencies.name().into(),
        owasp: Category::Dependencies.owasp().into(),
        severity: a.sev,
        cwe: a.id.into(),
        file: file.rel.clone(),
        line,
        snippet: original.trim().to_string(),
        context: vec![CtxLine { n: line, text: original.clone(), hit: true }],
        description: format!(
            "The project depends on {} version {}, which is affected by {} ({}). Attackers actively scan for apps running known-vulnerable package versions.",
            a.pkg, version, a.id, a.title
        ),
        fix_hint,
        secure_example: match a.fixed {
            Some(f) if a.eco == "npm" => format!("\"{}\": \"^{}\"", a.pkg, f),
            Some(f) => format!("{}>={}", a.pkg, f),
            None => String::new(),
        },
        auto_fixable: fixed_line.is_some(),
        fixed_line,
        original_line: original,
    }
}

pub fn audit(files: &[SourceFile], idx: &mut usize) -> (Vec<Finding>, usize) {
    let mut out = Vec::new();
    let mut packages_checked = 0usize;

    for f in files {
        let name = f.rel.rsplit('/').next().unwrap_or("");
        if name == "package.json" {
            let Ok(json) = serde_json::from_str::<serde_json::Value>(&f.content) else { continue };
            for section in ["dependencies", "devDependencies"] {
                let Some(deps) = json.get(section).and_then(|d| d.as_object()) else { continue };
                for (pkg, ver) in deps {
                    packages_checked += 1;
                    let Some(ver_str) = ver.as_str() else { continue };
                    let Some(v) = parse_ver(ver_str) else { continue };
                    for a in ADVISORIES.iter().filter(|a| a.eco == "npm" && a.pkg == pkg) {
                        if !matches(a, v) {
                            continue;
                        }
                        let (line, original) = line_of(f, &format!("\"{pkg}\"")).unwrap_or((1, String::new()));
                        let fixed_line = a.fixed.and_then(|fx| {
                            (!original.is_empty() && original.contains(ver_str))
                                .then(|| original.replacen(ver_str, &format!("^{fx}"), 1))
                        });
                        let mut finding = make(f, a, ver_str, line, original, fixed_line, idx);
                        // ^/~ ranges that already include the fixed version: depends on the lockfile.
                        let ranged = ver_str.trim_start().starts_with(['^', '~']);
                        if let (true, Some(fx)) = (ranged, a.fixed.and_then(parse_ver)) {
                            if fx[0] == v[0] && (!ver_str.trim_start().starts_with('~') || fx[1] == v[1]) {
                                finding.severity = Severity::Low;
                                finding.fix_hint = format!(
                                    "Your package.json allows {} {}, and {} in that range is patched. Make sure your lockfile resolves to it or later (or raise the minimum version).",
                                    a.pkg, ver_str, a.fixed.unwrap_or("")
                                );
                            }
                        }
                        out.push(finding);
                    }
                }
            }
        } else if name.starts_with("requirements") && name.ends_with(".txt") {
            for (i, raw) in f.content.lines().enumerate() {
                let l = raw.split('#').next().unwrap_or("").trim();
                let Some((pkg, ver)) = l.split_once("==").or_else(|| l.split_once("<=")).or_else(|| l.split_once("~=")) else {
                    if !l.is_empty() {
                        packages_checked += 1;
                    }
                    continue;
                };
                packages_checked += 1;
                let pkg = pkg.trim().to_lowercase();
                let pkg = pkg.split('[').next().unwrap_or("").to_string();
                let Some(v) = parse_ver(ver) else { continue };
                for a in ADVISORIES.iter().filter(|a| a.eco == "pypi" && a.pkg == pkg) {
                    if !matches(a, v) {
                        continue;
                    }
                    let fixed_line = a.fixed.map(|fx| {
                        let sep = if raw.contains("==") { "==" } else if raw.contains("<=") { "<=" } else { "~=" };
                        let (left, _) = raw.split_once(sep).unwrap();
                        format!("{left}>={fx}")
                    });
                    out.push(make(f, a, ver.trim(), i + 1, raw.to_string(), fixed_line, idx));
                }
            }
        }
    }
    (out, packages_checked)
}
