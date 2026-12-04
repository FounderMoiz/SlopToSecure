//! Applies rule-based fixes, proves them with a full re-scan of the patched project, and packages
//! the result as a ZIP.

use crate::rules::Finding;
use crate::scanner::{self, SKIP_DIRS};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;

#[derive(Serialize, Default, Clone)]
pub struct Verification {
    /// Applied fixes whose vulnerability is gone in the re-scan.
    pub verified: usize,
    /// Applied fixes whose vulnerability is still detected (needs manual work).
    pub still_present: usize,
    /// Findings in the re-scan that were not in the original scan.
    pub new_issues: usize,
    pub score_before: u32,
    pub score_after: u32,
    pub grade_after: &'static str,
    pub remaining_total: usize,
}

pub struct FixResult {
    pub zip: Vec<u8>,
    pub applied: usize,
    pub skipped: usize,
    pub verification: Verification,
}

type Key = (String, String, usize);
fn key(f: &Finding) -> Key {
    (f.rule_id.clone(), f.file.clone(), f.line)
}

fn split_line(raw: &str) -> (&str, &str) {
    match raw.strip_suffix("\r\n") {
        Some(b) => (b, "\r\n"),
        None => match raw.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (raw, ""),
        },
    }
}

/// Applies `f`'s edit (original_line → fixed_line) to `current`, which may already contain other
/// fixes. The edit is the differing middle part; it must occur exactly once in `current`.
fn rebase(f: &Finding, current: &str) -> Option<String> {
    let fixed = f.fixed_line.as_deref()?;
    let orig = f.original_line.as_str();
    if current == orig {
        return Some(fixed.to_string());
    }
    let (ob, fb) = (orig.as_bytes(), fixed.as_bytes());
    let mut p = ob.iter().zip(fb).take_while(|(a, b)| a == b).count();
    let mut q = ob.iter().rev().zip(fb.iter().rev()).take_while(|(a, b)| a == b).count().min(ob.len() - p).min(fb.len() - p);
    while !orig.is_char_boundary(p) || !fixed.is_char_boundary(p) {
        p -= 1;
    }
    while !orig.is_char_boundary(ob.len() - q) || !fixed.is_char_boundary(fb.len() - q) {
        q -= 1;
    }
    // Grow the edit with unchanged context on both sides until it is unambiguous in `current`.
    loop {
        let (old_mid, new_mid) = (&orig[p..ob.len() - q], &fixed[p..fb.len() - q]);
        if !old_mid.is_empty() {
            match current.matches(old_mid).count() {
                1 => return Some(current.replacen(old_mid, new_mid, 1)),
                0 => return None,
                _ => {}
            }
        }
        if p == 0 && q == 0 {
            return None;
        }
        if p > 0 {
            p -= 1;
            while !orig.is_char_boundary(p) {
                p -= 1;
            }
        }
        if q > 0 {
            q -= 1;
            while !orig.is_char_boundary(ob.len() - q) || !fixed.is_char_boundary(fb.len() - q) {
                q -= 1;
            }
        }
    }
}

pub fn build_fixed_zip(project: &Path, findings: &[Finding], only: Option<&HashSet<String>>, online: bool) -> Result<FixResult, String> {
    // file -> line -> findings with a fix on that line
    let mut plan: HashMap<&str, HashMap<usize, Vec<&Finding>>> = HashMap::new();
    for f in findings {
        if f.fixed_line.is_none() || f.line == 0 || only.is_some_and(|ids| !ids.contains(&f.id)) {
            continue;
        }
        plan.entry(f.file.as_str()).or_default().entry(f.line).or_default().push(f);
    }

    // ── 1. Patch the affected files in memory ──
    let mut applied_list: Vec<&Finding> = Vec::new();
    let mut skipped_list: Vec<&Finding> = Vec::new();
    let mut patched: HashMap<String, String> = HashMap::new();
    for (file, lines_plan) in &plan {
        let path = project.join(file);
        let Ok(bytes) = fs::read(&path) else {
            lines_plan.values().flatten().for_each(|f| skipped_list.push(f));
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut out = String::with_capacity(text.len() + 256);
        for (i, raw) in text.split_inclusive('\n').enumerate() {
            let (body, ending) = split_line(raw);
            let mut written = false;
            if let Some(fixes) = lines_plan.get(&(i + 1)) {
                // Only patch if the line is exactly what we scanned. Several fixes on one line are
                // chained: each one's change is re-applied to the already-patched line.
                let mut current = body.to_string();
                for f in fixes {
                    match (body == f.original_line).then(|| rebase(f, &current)).flatten() {
                        Some(next) => {
                            current = next;
                            applied_list.push(f);
                        }
                        None => skipped_list.push(f),
                    }
                }
                if current != body {
                    out.push_str(&current);
                    out.push_str(ending);
                    written = true;
                }
            }
            if !written {
                out.push_str(raw);
            }
        }
        patched.insert(file.to_string(), out);
    }

    // ── 2. Verify: re-scan the whole patched project with the same engine ──
    let mut files = scanner::index(project)?;
    for f in files.iter_mut() {
        if let Some(new) = patched.get(&f.rel) {
            f.content = new.clone();
        }
    }
    let frameworks = scanner::detect_frameworks(&files);
    let after = scanner::analyze_with(&files, &frameworks, &|_, _| {}, false, online).findings;
    let after_keys: HashSet<Key> = after.iter().map(key).collect();
    let before_keys: HashSet<Key> = findings.iter().map(key).collect();
    let mut verified: HashSet<&str> = HashSet::new();
    let mut still: Vec<&Finding> = Vec::new();
    for f in &applied_list {
        if after_keys.contains(&key(f)) {
            still.push(f);
        } else {
            verified.insert(f.id.as_str());
        }
    }
    let new_issues: Vec<&Finding> = after.iter().filter(|f| !before_keys.contains(&key(f))).collect();
    let (score_before, _) = crate::report::score(findings);
    let (score_after, grade_after) = crate::report::score(&after);
    let verification = Verification {
        verified: verified.len(),
        still_present: still.len(),
        new_issues: new_issues.len(),
        score_before,
        score_after,
        grade_after,
        remaining_total: after.len(),
    };

    // ── 3. Package ──
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let walker = WalkDir::new(project).follow_links(false).into_iter().filter_entry(|e| {
            !(e.file_type().is_dir() && e.depth() > 0 && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
        });
        for entry in walker.flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry.path().strip_prefix(project).unwrap_or(entry.path()).to_string_lossy().replace('\\', "/");
            let out = match patched.get(&rel) {
                Some(text) => text.clone().into_bytes(),
                None => fs::read(entry.path()).map_err(|e| e.to_string())?,
            };
            zw.start_file(rel, opts).map_err(|e| e.to_string())?;
            zw.write_all(&out).map_err(|e| e.to_string())?;
        }

        let tick = |s: &str| s.trim().replace('`', "'");
        let mut md = String::from("# SlopToSecure – Security Fixes\n\n");
        md.push_str(&format!(
            "Fixes applied: **{}** · Verified by full re-scan: **{}** · Still detected: **{}** · New issues: **{}**  \nScore: **{} → {}** (grade {})\n\n",
            applied_list.len(),
            verification.verified,
            verification.still_present,
            verification.new_issues,
            score_before,
            score_after,
            grade_after
        ));
        md.push_str("\"Verified\" means the patched project was scanned again with all attack modules and that vulnerability is no longer detected. ");
        md.push_str("Automated checks cannot prove code is bug-free: review every change, run your tests, and rotate any secret that was ever committed.\n\n## Applied fixes\n\n");
        for f in &applied_list {
            let badge = if verified.contains(f.id.as_str()) { "✅ verified" } else { "⚠️ still detected" };
            md.push_str(&format!(
                "- {badge} **[{}] {}** — `{}:{}`\n  - before: `{}`\n  - after: `{}`\n",
                f.severity.label(),
                f.title,
                f.file,
                f.line,
                tick(&f.snippet),
                tick(f.fixed_line.as_deref().unwrap_or(""))
            ));
        }
        if !new_issues.is_empty() {
            md.push_str("\n## New issues found after patching\n\n");
            for f in &new_issues {
                md.push_str(&format!("- [{}] {} — `{}:{}`\n", f.severity.label(), f.title, f.file, f.line));
            }
        }
        if !skipped_list.is_empty() {
            md.push_str("\n## Skipped (same line already changed — scan the fixed project again)\n\n");
            for f in &skipped_list {
                md.push_str(&format!("- [{}] {} — `{}:{}`\n", f.severity.label(), f.title, f.file, f.line));
            }
        }
        let manual: Vec<&Finding> = findings.iter().filter(|f| f.fixed_line.is_none()).collect();
        if !manual.is_empty() {
            md.push_str("\n## Needs manual fix\n\n");
            for f in manual {
                let loc = if f.line > 0 { format!("{}:{}", f.file, f.line) } else { f.file.clone() };
                md.push_str(&format!("- **[{}] {}** — `{}`\n  - {}\n", f.severity.label(), f.title, loc, f.fix_hint));
            }
        }
        zw.start_file("SECURITY_FIXES.md", opts).map_err(|e| e.to_string())?;
        zw.write_all(md.as_bytes()).map_err(|e| e.to_string())?;
        zw.finish().map_err(|e| e.to_string())?;
    }
    Ok(FixResult { zip: buf.into_inner(), applied: applied_list.len(), skipped: skipped_list.len(), verification })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sample() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../samples/vulnerable-app")
    }

    /// Every auto-fix on the demo project must disappear in a full re-scan and introduce nothing new.
    #[test]
    fn all_fixes_verified_by_rescan() {
        let files = scanner::index(&sample()).expect("index sample");
        let fw = scanner::detect_frameworks(&files);
        let findings = scanner::analyze(&files, &fw, &|_, _| {}, false).findings;
        let fixable = findings.iter().filter(|f| f.auto_fixable).count();
        assert!(fixable >= 20, "expected the demo to have many fixable issues, got {fixable}");
        let r = build_fixed_zip(&sample(), &findings, None, false).expect("fix");
        assert_eq!(r.skipped, 0, "no fix should be skipped");
        assert_eq!(r.applied, fixable, "every fixable finding should be applied");
        assert_eq!(r.verification.verified, r.applied, "every applied fix must be verified by the re-scan");
        assert_eq!(r.verification.still_present, 0);
        assert_eq!(r.verification.new_issues, 0, "fixes must not introduce new findings");
        assert!(r.verification.score_after >= r.verification.score_before);
    }

    fn finding(orig: &str, fixed: &str) -> Finding {
        Finding {
            id: "F1".into(),
            rule_id: "t".into(),
            title: String::new(),
            category: String::new(),
            owasp: String::new(),
            severity: crate::rules::Severity::Low,
            cwe: String::new(),
            file: String::new(),
            line: 1,
            snippet: String::new(),
            context: vec![],
            description: String::new(),
            fix_hint: String::new(),
            secure_example: String::new(),
            fixed_line: Some(fixed.into()),
            auto_fixable: true,
            original_line: orig.into(),
        }
    }

    /// Two fixes on one line are chained, even when the changed text appears more than once.
    #[test]
    fn chained_fixes_on_one_line() {
        let orig = r#"<a debuggable="true" cleartext="true" backup="true" />"#;
        let a = finding(orig, r#"<a debuggable="false" cleartext="true" backup="true" />"#);
        let b = finding(orig, r#"<a debuggable="true" cleartext="false" backup="true" />"#);
        let step = rebase(&a, orig).unwrap();
        let both = rebase(&b, &step).unwrap();
        assert_eq!(both, r#"<a debuggable="false" cleartext="false" backup="true" />"#);
    }
}
