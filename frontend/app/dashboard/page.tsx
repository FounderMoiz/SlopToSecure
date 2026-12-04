"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import ScanLauncher from "@/components/ScanLauncher";
import { deleteScan, listScans, type ScanRow } from "@/lib/api";
import { useAuth } from "@/lib/auth";

function gradeColor(g: string | null) {
  return g === "A" || g === "B" ? "text-emerald-400" : g === "C" ? "text-amber-300" : g === "D" ? "text-orange-400" : "text-red-400";
}

export default function Dashboard() {
  const { me, loading, refresh } = useAuth();
  const router = useRouter();
  const [scans, setScans] = useState<ScanRow[] | null>(null);

  const load = useCallback(() => {
    listScans().then(setScans).catch(() => setScans([]));
  }, []);

  useEffect(() => {
    if (!loading && !me) router.replace("/login?next=/dashboard");
    if (me) load();
  }, [me, loading, router, load]);

  if (!me) return <div className="grid min-h-[60vh] place-items-center text-slate-500">Loading…</div>;

  const used = me.scans_used;
  const limit = me.plan.scans_per_month;
  const pct = Math.min(100, Math.round((used / limit) * 100));
  const done = (scans ?? []).filter((s) => s.status === "completed");
  const latest = done[0];

  return (
    <main className="mx-auto max-w-7xl px-5 py-10">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Hi {me.user.name.split(" ")[0]} 👋</h1>
          <p className="text-slate-400">Scan a project, then fix what we find.</p>
        </div>
        {me.plan.id === "free" && (
          <Link href="/pricing" className="rounded-xl border border-emerald-400/40 bg-emerald-400/10 px-4 py-2 text-sm font-medium text-emerald-200 hover:bg-emerald-400/20">
            Upgrade for one-click fixes →
          </Link>
        )}
      </div>

      <div className="mt-8 grid gap-6 lg:grid-cols-[1.2fr_1fr]">
        <ScanLauncher onStarted={refresh} />
        <div className="grid gap-4">
          <div className="rounded-2xl border border-white/10 bg-white/[0.02] p-5">
            <div className="flex items-center justify-between text-sm">
              <span className="text-slate-400">Scans this month</span>
              <span className="rounded bg-white/10 px-2 py-0.5 text-xs font-bold uppercase text-emerald-300">{me.plan.name} plan</span>
            </div>
            <div className="mt-2 text-3xl font-bold text-white">
              {used}
              <span className="text-lg text-slate-500"> / {limit}</span>
            </div>
            <div className="mt-3 h-2 overflow-hidden rounded-full bg-white/10">
              <div className={`h-full rounded-full ${pct >= 100 ? "bg-red-400" : "bg-gradient-to-r from-emerald-400 to-cyan-400"}`} style={{ width: `${pct}%` }} />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div className="rounded-2xl border border-white/10 bg-white/[0.02] p-5">
              <div className="text-sm text-slate-400">Latest score</div>
              <div className={`mt-1 text-3xl font-bold ${latest ? gradeColor(latest.grade) : "text-slate-600"}`}>
                {latest ? `${latest.score}` : "—"}
                {latest && <span className="ml-2 text-base">grade {latest.grade}</span>}
              </div>
            </div>
            <div className="rounded-2xl border border-white/10 bg-white/[0.02] p-5">
              <div className="text-sm text-slate-400">Open critical</div>
              <div className="mt-1 text-3xl font-bold text-red-400">{latest ? latest.critical : "—"}</div>
            </div>
          </div>
          <Link href="/attacks" className="rounded-2xl border border-white/10 bg-gradient-to-br from-cyan-500/10 to-transparent p-5 hover:border-cyan-400/40">
            <div className="font-semibold text-white">Attack Library →</div>
            <p className="mt-1 text-sm text-slate-400">Learn how each attack works and how to prevent it.</p>
          </Link>
        </div>
      </div>

      <h2 className="mt-12 text-lg font-semibold text-white">Scan history</h2>
      <div className="mt-4 overflow-hidden rounded-2xl border border-white/10">
        {scans === null ? (
          <div className="p-8 text-center text-slate-500">Loading…</div>
        ) : scans.length === 0 ? (
          <div className="p-10 text-center text-slate-500">No scans yet. Upload a project above to run your first scan.</div>
        ) : (
          <table className="w-full text-sm">
            <thead className="bg-white/[0.03] text-left text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-4 py-3 font-medium">Project</th>
                <th className="px-4 py-3 font-medium">Score</th>
                <th className="hidden px-4 py-3 font-medium md:table-cell">Findings</th>
                <th className="hidden px-4 py-3 font-medium sm:table-cell">Date</th>
                <th className="px-4 py-3" />
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {scans.map((s) => (
                <tr
                  key={s.id}
                  onClick={(e) => {
                    if (!(e.target as HTMLElement).closest("a,button")) router.push(`/scan/${s.id}`);
                  }}
                  className="cursor-pointer hover:bg-white/[0.04]"
                >
                  <td className="max-w-[280px] px-4 py-3">
                    <Link href={`/scan/${s.id}`} className="block truncate font-medium text-slate-200 hover:text-emerald-300">
                      {s.source}
                    </Link>
                    <span className="text-xs text-emerald-400/70">Open report →</span>
                  </td>
                  <td className="px-4 py-3">
                    {s.status === "completed" ? (
                      <span className={`font-bold ${gradeColor(s.grade)}`}>
                        {s.score} · {s.grade}
                      </span>
                    ) : (
                      <span className={s.status === "failed" ? "text-red-400" : "text-amber-300"}>{s.status}</span>
                    )}
                  </td>
                  <td className="hidden px-4 py-3 md:table-cell">
                    {s.status === "completed" && (
                      <span className="flex gap-2 font-mono text-xs">
                        <span className="text-red-400">{s.critical}C</span>
                        <span className="text-orange-400">{s.high}H</span>
                        <span className="text-amber-300">{s.medium}M</span>
                        <span className="text-sky-400">{s.low}L</span>
                      </span>
                    )}
                  </td>
                  <td className="hidden px-4 py-3 text-slate-500 sm:table-cell">{new Date(s.created_at).toLocaleString()}</td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={async () => {
                        if (!confirm("Delete this scan and its report?")) return;
                        await deleteScan(s.id).catch(() => {});
                        load();
                      }}
                      className="text-xs text-slate-500 hover:text-red-300"
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </main>
  );
}
