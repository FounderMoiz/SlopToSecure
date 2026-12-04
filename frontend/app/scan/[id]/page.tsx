"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import Terminal from "@/components/Terminal";
import FindingCard from "@/components/FindingCard";
import {
  ApiError,
  compareScan,
  downloadFixed,
  downloadReport,
  getScan,
  SEV_ORDER,
  SEV_STYLE,
  type Compare,
  type ScanView,
  type Severity,
  type Verification,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useRouter } from "next/navigation";

function ScoreRing({ score, grade }: { score: number; grade: string }) {
  const r = 42;
  const c = 2 * Math.PI * r;
  const color = score >= 80 ? "#34d399" : score >= 65 ? "#fbbf24" : score >= 50 ? "#fb923c" : "#f87171";
  return (
    <div className="relative h-28 w-28 shrink-0">
      <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
        <circle cx="50" cy="50" r={r} stroke="#1e293b" strokeWidth="9" fill="none" />
        <circle
          cx="50"
          cy="50"
          r={r}
          stroke={color}
          strokeWidth="9"
          fill="none"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={c * (1 - score / 100)}
          style={{ transition: "stroke-dashoffset 1s ease" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-bold text-white">{score}</span>
        <span className="text-xs text-slate-400">grade {grade}</span>
      </div>
    </div>
  );
}

export default function ScanPage() {
  const { id } = useParams<{ id: string }>();
  const { me, loading: authLoading, refresh } = useAuth();
  const router = useRouter();
  const canFix = !!me?.plan.autofix;
  const canJson = !!me?.plan.json_export;
  const canCompare = !!me?.plan.scan_compare;
  const [verif, setVerif] = useState<Verification | null>(null);
  const [cmp, setCmp] = useState<Compare | null>(null);
  const [scan, setScan] = useState<ScanView | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [sevFilter, setSevFilter] = useState<Set<Severity>>(new Set());
  const [catFilter, setCatFilter] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [fixOnly, setFixOnly] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const s = await getScan(id);
      setScan(s);
      if (s.status === "completed") setSelected(new Set(s.findings.filter((f) => f.auto_fixable).map((f) => f.id)));
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) return router.replace(`/login?next=/scan/${id}`);
      setLoadError(e instanceof Error ? e.message : "Failed to load scan");
    }
  }, [id, router]);

  useEffect(() => {
    if (authLoading) return;
    if (!me) router.replace(`/login?next=/scan/${id}`);
    else load();
  }, [load, me, authLoading, id, router]);

  const onDone = useCallback(() => {
    load();
    refresh();
  }, [load, refresh]);

  // Fallback: if the live stream is blocked (proxy buffering, network drop), poll so the
  // page never stays stuck on "Attacking your code…".
  const running = scan?.status === "running" || scan?.status === "queued";
  useEffect(() => {
    if (!running) return;
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [running, load]);
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !running && scan) refresh();
    wasRunning.current = running;
  }, [running, scan, refresh]);

  const findings = useMemo(() => {
    if (!scan) return [];
    const q = query.trim().toLowerCase();
    return scan.findings.filter(
      (f) =>
        (sevFilter.size === 0 || sevFilter.has(f.severity)) &&
        (!catFilter || f.category === catFilter) &&
        (!fixOnly || f.auto_fixable) &&
        (!q || `${f.title} ${f.file} ${f.cwe} ${f.category}`.toLowerCase().includes(q)),
    );
  }, [scan, sevFilter, catFilter, query, fixOnly]);

  async function act(kind: "fix" | "html" | "json") {
    setBusy(kind);
    setNotice(null);
    try {
      if (kind === "fix") {
        const r = await downloadFixed(id, [...selected]);
        setVerif(r.verification);
        setNotice(`Fixed project downloaded: ${r.applied} fix(es) applied${r.skipped ? `, ${r.skipped} skipped (scan the fixed project again to apply them)` : ""}. See SECURITY_FIXES.md inside the ZIP.`);
      } else {
        await downloadReport(id, kind);
      }
    } catch (e) {
      setNotice(e instanceof Error ? e.message : "Download failed");
    } finally {
      setBusy(null);
    }
  }

  const done = scan?.status === "completed";
  const failed = scan?.status === "failed";

  useEffect(() => {
    if (done && canCompare) compareScan(id).then(setCmp).catch(() => setCmp(null));
  }, [done, canCompare, id]);

  return (
    <main className="mx-auto max-w-7xl px-5 pb-[340px] pt-8">
      {loadError && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-6 text-red-200">
          {loadError}{" "}
          <Link href="/" className="underline">
            Start a new scan
          </Link>
        </div>
      )}

      {scan && (
        <>
          {/* Header */}
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="text-xs uppercase tracking-wider text-slate-500">Security scan</div>
              <h1 className="mt-1 truncate text-xl font-semibold text-white">{scan.source}</h1>
              <div className="mt-1 font-mono text-xs text-slate-500">{scan.id}</div>
            </div>
            {done && (
              <div className="flex flex-wrap gap-2">
                {canFix ? (
                  scan.counts.auto_fixable > 0 && <button onClick={() => act("fix")} disabled={!!busy || selected.size === 0} className="btn btn-primary !py-2 text-sm">
                    {busy === "fix" ? "Fixing & re-scanning…" : `Apply ${selected.size} fix${selected.size === 1 ? "" : "es"} & verify`}
                  </button>
                ) : (
                  scan.counts.auto_fixable > 0 && (
                    <Link href="/pricing" title="Verified auto-fix is a Pro feature" className="btn btn-ghost !py-2 text-sm">
                      🔒 Auto-fix {scan.counts.auto_fixable} bugs
                    </Link>
                  )
                )}
                <button
                  onClick={() => act("html")}
                  disabled={!!busy}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                >
                  Report (HTML)
                </button>
                <button
                  onClick={() => act("json")}
                  disabled={!!busy || !canJson}
                  title={canJson ? "" : "JSON export is a Pro feature"}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                >
                  JSON
                </button>
              </div>
            )}
          </div>
          {notice && <div className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-200">{notice}</div>}
          {verif && (
            <div className="panel mt-4 grid gap-4 p-5 sm:grid-cols-[auto_1fr] sm:items-center">
              <div className="flex items-center gap-4">
                <div className="text-center">
                  <div className="text-3xl font-bold text-rose-400">{verif.score_before}</div>
                  <div className="text-[11px] text-slate-500">before</div>
                </div>
                <span className="text-slate-500">→</span>
                <div className="text-center">
                  <div className="text-3xl font-bold text-emerald-400">{verif.score_after}</div>
                  <div className="text-[11px] text-slate-500">after · {verif.grade_after}</div>
                </div>
              </div>
              <div>
                <div className="font-semibold text-white">Fix verification · full re-scan of the patched project</div>
                <div className="mt-1 flex flex-wrap gap-x-5 gap-y-1 text-sm">
                  <span className="text-emerald-300">✓ {verif.verified} verified fixed</span>
                  <span className={verif.still_present ? "text-amber-300" : "text-slate-400"}>{verif.still_present} still detected</span>
                  <span className={verif.new_issues ? "text-rose-300" : "text-slate-400"}>{verif.new_issues} new issue(s)</span>
                  <span className="text-slate-400">{verif.remaining_total} remaining need manual work</span>
                </div>
              </div>
            </div>
          )}
          {cmp?.previous && (
            <div className="panel mt-4 p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-white">
                  Regression Radar <span className="ml-1 text-xs font-normal text-slate-500">vs. scan of {new Date(cmp.previous.created_at).toLocaleString()}</span>
                </div>
                <div className="font-mono text-sm text-slate-300">
                  score {cmp.score_before} → <b className={(cmp.score_after ?? 0) >= (cmp.score_before ?? 0) ? "text-emerald-300" : "text-rose-300"}>{cmp.score_after}</b>
                </div>
              </div>
              <div className="mt-3 grid gap-4 md:grid-cols-2">
                {(
                  [
                    ["New since last scan", cmp.new_issues ?? [], "text-rose-300"],
                    ["Fixed since last scan", cmp.fixed ?? [], "text-emerald-300"],
                  ] as const
                ).map(([title, list, c]) => (
                  <div key={title}>
                    <div className={`text-sm font-medium ${c}`}>
                      {title} ({list.length})
                    </div>
                    <ul className="mt-1.5 max-h-40 space-y-1 overflow-y-auto text-xs text-slate-400 scrollbar-thin">
                      {list.length === 0 && <li className="text-slate-600">None</li>}
                      {list.map((b, i) => (
                        <li key={i} className="truncate">
                          <span className={SEV_STYLE[b.severity].text}>{b.severity}</span> · {b.title} · <span className="font-mono">{b.file}{b.line ? `:${b.line}` : ""}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </div>
          )}
          {done && !canFix && scan.counts.auto_fixable > 0 && (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-emerald-400/25 bg-gradient-to-r from-emerald-400/[0.08] to-cyan-400/[0.04] p-5">
              <div>
                <div className="font-semibold text-white">{scan.counts.auto_fixable} of these bugs can be fixed automatically</div>
                <div className="mt-0.5 text-sm text-slate-400">Pro applies them in one click, then re-attacks your code to prove every fix worked. From $6/week.</div>
              </div>
              <Link href="/pricing" className="btn btn-primary">
                Unlock Verified Auto-Fix
              </Link>
            </div>
          )}

          {/* Running / failed state */}
          {!done && !failed && (
            <div className="mt-8 flex items-center gap-4 card p-8">
              <span className="h-10 w-10 animate-spin rounded-full border-4 border-slate-700 border-t-emerald-400" />
              <div>
                <div className="font-semibold text-white">Attacking your code…</div>
                <div className="text-sm text-slate-400">Watch every test run live in the terminal below.</div>
              </div>
            </div>
          )}
          {failed && (
            <div className="mt-8 rounded-2xl border border-red-500/30 bg-red-500/10 p-6 text-red-200">
              <div className="font-semibold">Scan failed</div>
              <div className="mt-1 text-sm">{scan.error}</div>
              <Link href="/" className="mt-3 inline-block text-sm underline">
                Try again
              </Link>
            </div>
          )}

          {done && (
            <>
              {/* Summary */}
              <div className="mt-6 grid gap-4 lg:grid-cols-[auto_1fr_1fr]">
                <div className="flex items-center gap-5 card p-5">
                  <ScoreRing score={scan.score} grade={scan.grade} />
                  <div>
                    <div className="text-sm text-slate-400">Security score</div>
                    <div className="mt-1 max-w-[180px] text-sm text-slate-300">
                      {scan.counts.critical > 0
                        ? "Critical issues found. Fix before going live."
                        : scan.counts.high > 0
                          ? "High-risk issues need attention."
                          : scan.counts.total > 0
                            ? "Mostly solid, with a few hardening items."
                            : "No issues detected by automated checks."}
                    </div>
                  </div>
                </div>
                <div className="grid grid-cols-4 gap-3 card p-5">
                  {(["critical", "high", "medium", "low"] as const).map((s) => (
                    <button
                      key={s}
                      onClick={() =>
                        setSevFilter((prev) => {
                          const n = new Set(prev);
                          if (n.has(s)) n.delete(s);
                          else n.add(s);
                          return n;
                        })
                      }
                      className={`rounded-lg p-2 text-left transition ${sevFilter.has(s) ? "bg-slate-800 ring-1 ring-slate-600" : "hover:bg-slate-800/50"}`}
                    >
                      <div className={`text-3xl font-bold ${SEV_STYLE[s].text}`}>{scan.counts[s]}</div>
                      <div className="text-xs capitalize text-slate-400">{s}</div>
                    </button>
                  ))}
                </div>
                <div className="grid grid-cols-2 gap-x-6 gap-y-2 card p-5 text-sm">
                  {[
                    ["Files scanned", scan.stats.files_scanned.toLocaleString()],
                    ["Lines of code", scan.stats.lines_scanned.toLocaleString()],
                    ["Checks performed", scan.stats.checks_performed.toLocaleString()],
                    ["Attack modules", `${scan.stats.modules_run}`],
                    ["Auto-fixable", `${scan.counts.auto_fixable} / ${scan.counts.total}`],
                    ["Duration", `${(scan.stats.duration_ms / 1000).toFixed(1)}s`],
                  ].map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-2">
                      <span className="text-slate-500">{k}</span>
                      <span className="font-mono text-slate-200">{v}</span>
                    </div>
                  ))}
                </div>
              </div>
              {scan.stats.frameworks.length > 0 && (
                <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-slate-500">Detected stack:</span>
                  {scan.stats.frameworks.map((f) => (
                    <span key={f} className="rounded-full border border-slate-700 px-2.5 py-0.5 text-slate-300">
                      {f}
                    </span>
                  ))}
                </div>
              )}

              {/* Body */}
              <div className="mt-8 grid gap-6 lg:grid-cols-[300px_1fr]">
                <aside>
                  <div className="mb-3 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-300">Attack modules</h2>
                    {catFilter && (
                      <button onClick={() => setCatFilter(null)} className="text-xs text-emerald-400 hover:underline">
                        clear
                      </button>
                    )}
                  </div>
                  <div className="space-y-1">
                    {scan.categories.map((c) => (
                      <button
                        key={c.name}
                        disabled={c.count === 0}
                        onClick={() => setCatFilter(catFilter === c.name ? null : c.name)}
                        className={`flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-sm transition ${
                          catFilter === c.name ? "bg-slate-800 ring-1 ring-slate-600" : c.count ? "hover:bg-slate-900" : ""
                        }`}
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <span className={`h-2 w-2 shrink-0 rounded-full ${c.worst ? SEV_STYLE[c.worst].dot : "bg-emerald-500"}`} />
                          <span className={`truncate ${c.count ? "text-slate-200" : "text-slate-500"}`}>{c.name}</span>
                        </span>
                        {c.count ? (
                          <span className="rounded bg-slate-800 px-1.5 font-mono text-xs text-slate-300">{c.count}</span>
                        ) : (
                          <span className="text-xs font-medium text-emerald-500">PASS</span>
                        )}
                      </button>
                    ))}
                  </div>
                </aside>

                <section>
                  <div className="mb-4 flex flex-wrap items-center gap-3">
                    <h2 className="mr-auto text-sm font-semibold text-slate-300">
                      Findings <span className="text-slate-500">({findings.length})</span>
                    </h2>
                    <input
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="Search file, CWE, title…"
                      className="w-56 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-sm outline-none placeholder:text-slate-600 focus:border-slate-600"
                    />
                    <label className="flex items-center gap-2 text-sm text-slate-400">
                      <input type="checkbox" checked={fixOnly} onChange={(e) => setFixOnly(e.target.checked)} className="accent-emerald-500" />
                      Auto-fixable only
                    </label>
                    {canFix && <button
                      onClick={() => {
                        const fixable = findings.filter((f) => f.auto_fixable).map((f) => f.id);
                        const allSel = fixable.every((x) => selected.has(x));
                        setSelected((prev) => {
                          const n = new Set(prev);
                          fixable.forEach((x) => (allSel ? n.delete(x) : n.add(x)));
                          return n;
                        });
                      }}
                      className="text-xs text-slate-400 hover:text-slate-200"
                    >
                      toggle fixes
                    </button>}
                  </div>
                  <div className="space-y-3">
                    {SEV_ORDER.flatMap((sev) => findings.filter((f) => f.severity === sev)).map((f) => (
                      <FindingCard
                        key={f.id}
                        f={f}
                        canFix={canFix}
                        selected={selected.has(f.id)}
                        onToggleSelect={() =>
                          setSelected((prev) => {
                            const n = new Set(prev);
                            if (n.has(f.id)) n.delete(f.id);
                            else n.add(f.id);
                            return n;
                          })
                        }
                      />
                    ))}
                    {findings.length === 0 && (
                      <div className="rounded-xl border border-slate-800 p-8 text-center text-slate-500">
                        {scan.counts.total === 0 ? "No vulnerabilities found. 🎉" : "No findings match the current filters."}
                      </div>
                    )}
                  </div>
                </section>
              </div>
            </>
          )}
        </>
      )}

      {me && <Terminal scanId={id} onDone={onDone} />}
    </main>
  );
}
