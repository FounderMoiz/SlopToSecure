use crate::rules::{Finding, Severity, ALL_CATEGORIES};
use crate::state::{Scan, Snapshot, Stats, Status};
use serde::Serialize;

#[derive(Serialize, Default, Clone)]
pub struct Counts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub total: usize,
    pub auto_fixable: usize,
}

impl Counts {
    pub fn from(f: &[Finding]) -> Self {
        let mut c = Counts::default();
        for x in f {
            match x.severity {
                Severity::Critical => c.critical += 1,
                Severity::High => c.high += 1,
                Severity::Medium => c.medium += 1,
                Severity::Low => c.low += 1,
                Severity::Info => c.info += 1,
            }
            if x.auto_fixable {
                c.auto_fixable += 1;
            }
        }
        c.total = f.len();
        c
    }
}

pub fn score(f: &[Finding]) -> (u32, &'static str) {
    let penalty: f64 = f.iter().map(|x| x.severity.weight()).sum();
    let mut s = (100.0 * (-penalty / 120.0).exp()).round() as u32;
    if f.iter().any(|x| x.severity == Severity::Critical) {
        s = s.min(49);
    } else if f.iter().any(|x| x.severity == Severity::High) {
        s = s.min(79);
    }
    let grade = match s {
        90..=100 => "A",
        80..=89 => "B",
        65..=79 => "C",
        50..=64 => "D",
        _ => "F",
    };
    (s, grade)
}

#[derive(Serialize)]
pub struct CategorySummary {
    pub name: &'static str,
    pub owasp: &'static str,
    pub count: usize,
    pub worst: Option<Severity>,
}

#[derive(Serialize)]
pub struct ScanView {
    pub id: String,
    pub status: Status,
    pub source: String,
    pub created_at: String,
    pub error: Option<String>,
    pub stats: Stats,
    pub counts: Counts,
    pub score: u32,
    pub grade: &'static str,
    pub categories: Vec<CategorySummary>,
    pub findings: Vec<Finding>,
}

pub fn view(scan: &Scan, snap: Snapshot) -> ScanView {
    let counts = Counts::from(&snap.findings);
    let (score, grade) = score(&snap.findings);
    let categories = ALL_CATEGORIES
        .iter()
        .map(|c| {
            let items: Vec<&Finding> = snap.findings.iter().filter(|f| f.category == c.name()).collect();
            CategorySummary { name: c.name(), owasp: c.owasp(), count: items.len(), worst: items.iter().map(|f| f.severity).min() }
        })
        .collect();
    ScanView {
        id: scan.id.to_string(),
        status: snap.status,
        source: scan.source.clone(),
        created_at: scan.created_at.clone(),
        error: snap.error,
        stats: snap.stats,
        counts,
        score,
        grade,
        categories,
        findings: snap.findings,
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn sev_color(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "#b42318",
        Severity::High => "#c4320a",
        Severity::Medium => "#b54708",
        Severity::Low => "#175cd3",
        Severity::Info => "#475467",
    }
}

pub fn html(v: &ScanView) -> String {
    let mut rows = String::new();
    for c in v.categories.iter() {
        rows.push_str(&format!(
            "<tr><td>{}</td><td class=muted>{}</td><td class=num>{}</td></tr>",
            esc(c.name),
            esc(c.owasp),
            if c.count == 0 { "<span class=pass>PASS</span>".to_string() } else { format!("<b>{}</b>", c.count) }
        ));
    }
    let mut items = String::new();
    for f in &v.findings {
        let loc = if f.line > 0 { format!("{}:{}", f.file, f.line) } else { f.file.clone() };
        let fix = match &f.fixed_line {
            Some(fl) => format!(
                "<!--fix--><div class=lbl>Auto-fix</div><pre class=diff><span class=del>- {}</span>\n<span class=add>+ {}</span></pre><!--/fix-->",
                esc(f.snippet.trim()),
                esc(fl.trim())
            ),
            None => String::new(),
        };
        let snippet = if f.snippet.is_empty() { String::new() } else { format!("<pre>{}</pre>", esc(&f.snippet)) };
        let example = if f.secure_example.is_empty() { String::new() } else { format!("<div class=lbl>Secure example</div><pre>{}</pre>", esc(&f.secure_example)) };
        items.push_str(&format!(
            r#"<div class=finding><div class=head><span class=sev style="background:{c}">{sev}</span><b>{title}</b></div>
<div class=meta>{loc} · {cat} · {cwe} · {owasp}</div>{snippet}<p>{desc}</p><div class=lbl>How to fix</div><p>{hint}</p>{fix}{example}</div>"#,
            c = sev_color(f.severity),
            sev = f.severity.label(),
            title = esc(&f.title),
            loc = esc(&loc),
            cat = esc(&f.category),
            cwe = esc(&f.cwe),
            owasp = esc(&f.owasp),
            desc = esc(&f.description),
            hint = esc(&f.fix_hint),
        ));
    }
    if v.findings.is_empty() {
        items.push_str("<p class=pass>No vulnerabilities detected by the automated checks.</p>");
    }
    format!(
        r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Security Report – {src}</title>
<style>
body{{font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;color:#101828;max-width:980px;margin:40px auto;padding:0 24px}}
h1{{font-size:26px;margin:0}} h2{{font-size:18px;margin-top:36px;border-bottom:1px solid #eaecf0;padding-bottom:6px}}
.muted{{color:#667085}} .grid{{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:20px 0}}
.box{{border:1px solid #eaecf0;border-radius:10px;padding:12px}} .box b{{font-size:22px;display:block}}
table{{width:100%;border-collapse:collapse}} td{{padding:6px 8px;border-bottom:1px solid #f2f4f7}} .num{{text-align:right}}
.pass{{color:#067647;font-weight:600}} .finding{{border:1px solid #eaecf0;border-radius:10px;padding:14px 16px;margin:12px 0;page-break-inside:avoid}}
.head{{display:flex;gap:10px;align-items:center}} .sev{{color:#fff;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px}}
.meta{{color:#667085;font-size:12px;margin:4px 0 8px}} pre{{background:#f9fafb;border:1px solid #eaecf0;border-radius:8px;padding:10px;overflow:auto;font-size:12px;white-space:pre-wrap}}
.lbl{{font-size:11px;font-weight:700;text-transform:uppercase;color:#475467;margin-top:8px}} .del{{color:#b42318}} .add{{color:#067647}}
</style></head><body>
<div class=muted>SlopToSecure · Automated Security Assessment</div>
<h1>Security Report</h1>
<p class=muted>Source: {src}<br>Scan ID: {id} · {date}</p>
<div class=grid>
<div class=box><span class=muted>Score</span><b>{score}/100</b>Grade {grade}</div>
<div class=box><span class=muted>Critical</span><b style="color:#b42318">{cr}</b></div>
<div class=box><span class=muted>High</span><b style="color:#c4320a">{hi}</b></div>
<div class=box><span class=muted>Medium</span><b style="color:#b54708">{me}</b></div>
<div class=box><span class=muted>Low</span><b style="color:#175cd3">{lo}</b></div>
<div class=box><span class=muted>Auto-fixable</span><b>{af}</b></div>
</div>
<p class=muted>{files} files · {lines} lines · {modules} attack modules · {sigs} signatures · {checks} checks performed · {pk} packages audited</p>
<h2>Attack modules</h2><table>{rows}</table>
<h2>Findings ({total})</h2>{items}
<p class=muted style="margin-top:40px">This report was produced by automated static analysis. It finds common vulnerability patterns but does not replace a manual penetration test.</p>
</body></html>"#,
        src = esc(&v.source),
        id = v.id,
        date = esc(&v.created_at),
        score = v.score,
        grade = v.grade,
        cr = v.counts.critical,
        hi = v.counts.high,
        me = v.counts.medium,
        lo = v.counts.low,
        af = v.counts.auto_fixable,
        files = v.stats.files_scanned,
        lines = v.stats.lines_scanned,
        modules = v.stats.modules_run,
        sigs = v.stats.signatures,
        checks = v.stats.checks_performed,
        pk = v.stats.packages_checked,
        total = v.counts.total,
    )
}

/// Removes auto-fix diffs from a stored HTML report (plans without auto-fix).
pub fn strip_fixes(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(a) = rest.find("<!--fix-->") {
        out.push_str(&rest[..a]);
        match rest[a..].find("<!--/fix-->") {
            Some(b) => rest = &rest[a + b + "<!--/fix-->".len()..],
            None => {
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Removes fixed code from a scan view (plans without auto-fix). Findings stay marked auto_fixable
/// so the UI can show that a fix exists.
pub fn redact_fixes(v: &mut serde_json::Value) {
    if let Some(list) = v.get_mut("findings").and_then(|f| f.as_array_mut()) {
        for f in list {
            if let Some(o) = f.as_object_mut() {
                o.insert("fixed_line".into(), serde_json::Value::Null);
            }
        }
    }
}
