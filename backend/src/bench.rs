//! Benchmark: scans samples/benchmark-ai-app (an AI-style app with planted bugs) and measures
//! detection rate and false positives against EXPECTED.json.
//! Run: `cargo test --release benchmark -- --nocapture` (set OSV_TEST=1 to include live CVE lookups).

use crate::rules::Finding;
use crate::scanner;
use std::path::PathBuf;

pub struct Score {
    pub total: usize,
    pub found: usize,
    pub missed: Vec<String>,
    pub false_positives: Vec<String>,
}

fn s(v: &serde_json::Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

pub fn run(dir: &str, osv: bool) -> Score {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../samples").join(dir);
    let spec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(root.join("EXPECTED.json")).unwrap()).unwrap();
    let mut files = scanner::index(&root).unwrap();
    // Fake keys that look real are assembled here so the repository never contains strings that
    // trip GitHub push protection; the sample files hold placeholders instead.
    let fakes = [
        ("__FAKE_LIVE_SECRET_KEY__", ["sk_", "live_", "Zq8Xk2Lp9Wm4Rt7Yv3Nb6Hc1Jd5Fg0Ae2Si"].concat()),
        ("__FAKE_SENDGRID_KEY__", ["SG", ".aB3dE5fG7hJ9kL1mN3pQ5r", ".sT7uV9wX1yZ3aB5cD7eF9gH1jK3lM5nP7qR9sT1uV3w"].concat()),
    ];
    for f in files.iter_mut() {
        for (ph, val) in &fakes {
            if f.content.contains(ph) {
                f.content = f.content.replace(ph, val);
            }
        }
    }
    let fw = scanner::detect_frameworks(&files);
    let findings = scanner::analyze_with(&files, &fw, &|_, _| {}, false, osv).findings;
    let line_text = |f: &Finding| -> String {
        if f.line == 0 {
            return String::new();
        }
        files.iter().find(|x| x.rel == f.file).and_then(|x| x.content.lines().nth(f.line - 1)).unwrap_or("").to_string()
    };

    let mut score = Score { total: 0, found: 0, missed: vec![], false_positives: vec![] };
    for e in spec["expected"].as_array().unwrap() {
        if e["needs"] == "osv" && !osv {
            continue;
        }
        score.total += 1;
        let file = e["file"].as_str().unwrap();
        let (contains, cats) = (s(&e["contains"]), s(&e["category"]));
        let hit = findings.iter().any(|f| {
            f.file == file && cats.iter().any(|c| f.category.contains(c.as_str())) && {
                let t = line_text(f);
                contains.iter().any(|c| t.contains(c.as_str()))
            }
        });
        if hit {
            score.found += 1;
        } else {
            score.missed.push(format!("{}  ({file})", e["id"].as_str().unwrap()));
        }
    }
    for safe in s(&spec["safe"]["files"]) {
        for f in findings.iter().filter(|f| f.file == safe) {
            score.false_positives.push(format!("{}:{} {}", f.file, f.line, f.title));
        }
    }
    for l in spec["safe"]["lines"].as_array().unwrap() {
        let (file, contains, cat) = (l["file"].as_str().unwrap(), l["contains"].as_str().unwrap(), l["not_category"].as_str().unwrap());
        for f in findings.iter().filter(|f| f.file == file && f.category.contains(cat) && line_text(f).contains(contains)) {
            score.false_positives.push(format!("{}:{} {}", f.file, f.line, f.title));
        }
    }
    score
}

#[cfg(test)]
mod tests {
    fn report(name: &str, s: &super::Score) {
        println!("
=== {name}: {}/{} planted bugs found ({:.0}%) · {} false positives ===", s.found, s.total, 100.0 * s.found as f64 / s.total as f64, s.false_positives.len());
        for m in &s.missed {
            println!("  MISSED  {m}");
        }
        for f in &s.false_positives {
            println!("  FALSE+  {f}");
        }
    }

    /// Main benchmark: must stay at 100% with no false positives.
    #[test]
    fn benchmark() {
        let osv = std::env::var("OSV_TEST").is_ok_and(|v| v == "1");
        let s = super::run("benchmark-ai-app", osv);
        report("Benchmark", &s);
        let c = super::run("corpus", false);
        report("Corpus (synthetic)", &c);
        assert!(s.missed.is_empty(), "benchmark regressions: {:?}", s.missed);
        assert!(s.false_positives.is_empty(), "false positives: {:?}", s.false_positives);
    }

    /// Holdouts: written separately to measure generalization; reported, no threshold.
    #[test]
    fn benchmark_holdout() {
        report("Holdout", &super::run("holdout-ai-app", false));
        report("Holdout 2", &super::run("holdout2-ai-app", false));
        report("Holdout 3", &super::run("holdout3-ai-app", false));
        report("Holdout 4", &super::run("holdout4-ai-app", false));
    }
}

/// Ad-hoc: `SCAN_DIR=path cargo test --release scan_dir -- --ignored --nocapture` lists findings for any folder.
#[cfg(test)]
mod adhoc {
    #[test]
    #[ignore]
    fn scan_dir() {
        let dir = std::env::var("SCAN_DIR").expect("set SCAN_DIR");
        let files = crate::scanner::index(std::path::Path::new(&dir)).unwrap();
        let fw = crate::scanner::detect_frameworks(&files);
        let a = crate::scanner::analyze_with(&files, &fw, &|_, _| {}, false, std::env::var("OSV_TEST").is_ok_and(|v| v == "1"));
        println!("files {} findings {}", files.len(), a.findings.len());
        for f in &a.findings {
            if std::env::var("ONLY").map(|c| f.category.contains(&c)).unwrap_or(true) {
                println!("  [{:?}] {} :: {}:{} :: {}", f.severity, f.title, f.file, f.line, f.snippet.chars().take(90).collect::<String>());
                if std::env::var("FULL").is_ok() {
                    println!("      fix: {}
      fixed_line: {:?}", f.fix_hint, f.fixed_line);
                }
            }
        }
    }
}

/// Ad-hoc: `SCAN_ROOT=dir cargo test --release scan_many -- --ignored --nocapture` scans every
/// sub-folder and writes .cache/t/realscan.json for review.
#[cfg(test)]
mod many {
    #[test]
    #[ignore]
    fn scan_many() {
        let root = std::env::var("SCAN_ROOT").expect("set SCAN_ROOT");
        let mut out = Vec::new();
        let mut dirs: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().filter(|e| e.path().is_dir()).collect();
        dirs.sort_by_key(|e| e.file_name());
        for d in dirs {
            let t = std::time::Instant::now();
            let files = crate::scanner::index(&d.path()).unwrap_or_default();
            let fw = crate::scanner::detect_frameworks(&files);
            let a = crate::scanner::analyze(&files, &fw, &|_, _| {}, false);
            let lines: usize = files.iter().map(|f| f.content.lines().count()).sum();
            println!("{:<55} files {:>4} lines {:>6} findings {:>3} {:>5}ms", d.file_name().to_string_lossy(), files.len(), lines, a.findings.len(), t.elapsed().as_millis());
            let f: Vec<_> = a.findings.iter().map(|f| serde_json::json!({"repo": d.file_name().to_string_lossy(), "rule": f.rule_id, "sev": f.severity, "cat": f.category, "title": f.title, "file": f.file, "line": f.line, "snippet": f.snippet.chars().take(160).collect::<String>()})).collect();
            out.extend(f);
        }
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/../.cache/t/realscan.json"), serde_json::to_string_pretty(&out).unwrap()).unwrap();
    }
}
