//! Applies rule-based fixes to a copy of the project and packages it as a ZIP.

use crate::rules::Finding;
use crate::scanner::SKIP_DIRS;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;

pub struct FixResult {
    pub zip: Vec<u8>,
    pub applied: usize,
    pub skipped: usize,
}

pub fn build_fixed_zip(project: &Path, findings: &[Finding], only: Option<&HashSet<String>>) -> Result<FixResult, String> {
    // file -> line -> (original, fixed, finding)
    let mut plan: HashMap<&str, HashMap<usize, Vec<&Finding>>> = HashMap::new();
    for f in findings {
        if f.fixed_line.is_none() || f.line == 0 {
            continue;
        }
        if only.is_some_and(|ids| !ids.contains(&f.id)) {
            continue;
        }
        plan.entry(f.file.as_str()).or_default().entry(f.line).or_default().push(f);
    }

    let mut applied_list: Vec<&Finding> = Vec::new();
    let mut skipped_list: Vec<&Finding> = Vec::new();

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
            let bytes = fs::read(entry.path()).map_err(|e| e.to_string())?;
            let out = match plan.get(rel.as_str()) {
                Some(lines_plan) => {
                    let text = String::from_utf8_lossy(&bytes);
                    let mut result = String::with_capacity(text.len() + 256);
                    for (i, raw) in text.split_inclusive('\n').enumerate() {
                        let n = i + 1;
                        let (body, ending) = match raw.strip_suffix("\r\n") {
                            Some(b) => (b, "\r\n"),
                            None => match raw.strip_suffix('\n') {
                                Some(b) => (b, "\n"),
                                None => (raw, ""),
                            },
                        };
                        let mut written = false;
                        if let Some(fixes) = lines_plan.get(&n) {
                            for (k, f) in fixes.iter().enumerate() {
                                if k == 0 && body == f.original_line {
                                    result.push_str(f.fixed_line.as_deref().unwrap());
                                    result.push_str(ending);
                                    written = true;
                                    applied_list.push(f);
                                } else {
                                    skipped_list.push(f);
                                }
                            }
                        }
                        if !written {
                            result.push_str(raw);
                        }
                    }
                    result.into_bytes()
                }
                None => bytes,
            };
            zw.start_file(rel, opts).map_err(|e| e.to_string())?;
            zw.write_all(&out).map_err(|e| e.to_string())?;
        }

        // Changelog of what was fixed and what still needs manual work.
        let mut md = String::from("# SecureForge – Security Fixes\n\n");
        md.push_str(&format!("Automatically fixed: **{}**  \n", applied_list.len()));
        md.push_str("Review every change below before deploying. Rotate any secret that was ever committed, even after moving it to an env var.\n\n## Applied fixes\n\n");
        for f in &applied_list {
            md.push_str(&format!(
                "- **[{}] {}** — `{}:{}`\n  - before: `{}`\n  - after: `{}`\n",
                f.severity.label(),
                f.title,
                f.file,
                f.line,
                f.snippet.trim().replace('`', "'"),
                f.fixed_line.as_deref().unwrap_or("").trim().replace('`', "'")
            ));
        }
        if !skipped_list.is_empty() {
            md.push_str("\n## Skipped (same line already changed — re-scan the fixed project)\n\n");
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
    Ok(FixResult { zip: buf.into_inner(), applied: applied_list.len(), skipped: skipped_list.len() })
}
