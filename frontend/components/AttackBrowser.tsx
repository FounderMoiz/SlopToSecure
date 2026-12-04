"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { ATTACKS, DET_LABEL, GROUPS, SEV_CLS } from "@/lib/attacks";

export default function AttackBrowser() {
  const [q, setQ] = useState("");
  const [group, setGroup] = useState<string | null>(null);
  const list = useMemo(() => {
    const s = q.trim().toLowerCase();
    return ATTACKS.filter(
      (a) => (!group || a.group === group) && (!s || `${a.name} ${a.summary} ${a.standards.join(" ")} ${a.languages.join(" ")}`.toLowerCase().includes(s)),
    );
  }, [q, group]);

  return (
    <div className="mt-10">
      <div className="flex flex-wrap items-center gap-2">
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search: SQL, CWE-79, Python, prompt…"
          className="mr-2 w-full rounded-xl border border-white/10 bg-black/40 px-4 py-2.5 text-sm text-white outline-none placeholder:text-slate-600 focus:border-emerald-500/60 sm:w-80"
        />
        <button
          onClick={() => setGroup(null)}
          className={`rounded-full px-3 py-1.5 text-xs font-medium ${!group ? "bg-white text-slate-950" : "border border-white/10 text-slate-400 hover:text-white"}`}
        >
          All ({ATTACKS.length})
        </button>
        {GROUPS.map((g) => {
          const n = ATTACKS.filter((a) => a.group === g).length;
          return (
            <button
              key={g}
              onClick={() => setGroup(group === g ? null : g)}
              className={`rounded-full px-3 py-1.5 text-xs font-medium ${group === g ? "bg-white text-slate-950" : "border border-white/10 text-slate-400 hover:text-white"}`}
            >
              {g} ({n})
            </button>
          );
        })}
      </div>

      <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {list.map((a) => {
          const [dl, dc] = DET_LABEL[a.detection];
          return (
            <Link key={a.slug} href={`/attacks/${a.slug}`} className="group flex flex-col rounded-2xl border border-white/10 bg-[#070a10]/80 p-5 transition hover:border-emerald-400/40">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs text-slate-500">{a.group}</span>
                <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ring-1 ${SEV_CLS[a.severity]}`}>{a.severity}</span>
              </div>
              <div className="mt-2 font-semibold text-white group-hover:text-emerald-300">{a.name}</div>
              <p className="mt-2 flex-1 text-sm text-slate-400">{a.summary}</p>
              <div className="mt-4 flex items-center justify-between text-xs">
                <span className="font-mono text-slate-500">{a.standards.slice(0, 2).join(" · ")}</span>
                <span className={dc}>{dl}</span>
              </div>
            </Link>
          );
        })}
        {list.length === 0 && <div className="col-span-full py-10 text-center text-slate-500">No attacks match your search.</div>}
      </div>
    </div>
  );
}
