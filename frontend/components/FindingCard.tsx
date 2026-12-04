"use client";

import Link from "next/link";
import { useState } from "react";
import { SEV_STYLE, type Finding } from "@/lib/api";

export default function FindingCard({
  f,
  selected,
  onToggleSelect,
  canFix,
}: {
  f: Finding;
  selected: boolean;
  onToggleSelect: () => void;
  /** Plan includes auto-fix. Without it, fixable findings show a locked teaser and no fixed code. */
  canFix: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const s = SEV_STYLE[f.severity];
  const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;

  return (
    <div className={`rounded-xl border bg-white/[0.02] transition ${open ? "border-white/15" : "border-white/[0.07] hover:border-white/15"}`}>
      <div className="flex items-start gap-3 p-4">
        {f.auto_fixable && canFix ? (
          <input
            type="checkbox"
            checked={selected}
            onChange={onToggleSelect}
            title="Include in auto-fix"
            className="mt-1 h-4 w-4 shrink-0 accent-emerald-500"
          />
        ) : (
          <span className="mt-1 h-4 w-4 shrink-0" />
        )}
        <button onClick={() => setOpen((o) => !o)} className="min-w-0 flex-1 text-left">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-full px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide ring-1 ${s.badge}`}>{f.severity}</span>
            <span className="font-medium text-slate-100">{f.title}</span>
            {f.auto_fixable &&
              (canFix ? (
                <span className="rounded bg-emerald-500/10 px-1.5 py-0.5 text-[11px] font-medium text-emerald-300 ring-1 ring-emerald-500/30">auto-fix</span>
              ) : (
                <span className="rounded bg-white/5 px-1.5 py-0.5 text-[11px] font-medium text-slate-400 ring-1 ring-white/10">🔒 auto-fix</span>
              ))}
          </div>
          <div className="mt-1 flex flex-wrap gap-x-3 text-xs text-slate-500">
            <span className="font-mono text-slate-400">{loc}</span>
            <span>{f.category}</span>
            <span>{f.cwe}</span>
          </div>
        </button>
        <button onClick={() => setOpen((o) => !o)} className="text-slate-500 hover:text-slate-300" aria-label="Toggle details">
          <svg viewBox="0 0 20 20" className={`h-5 w-5 transition ${open ? "rotate-180" : ""}`} fill="currentColor">
            <path d="M5.3 7.3a1 1 0 011.4 0L10 10.6l3.3-3.3a1 1 0 111.4 1.4l-4 4a1 1 0 01-1.4 0l-4-4a1 1 0 010-1.4z" />
          </svg>
        </button>
      </div>

      {open && (
        <div className="space-y-4 border-t border-slate-800 px-4 pb-5 pt-4 text-sm">
          {f.context.length > 0 && (
            <div className="scrollbar-thin overflow-x-auto rounded-lg border border-slate-800 bg-[#05070b] py-2 font-mono text-[12.5px]">
              {f.context.map((c) => (
                <div key={c.n} className={`flex whitespace-pre px-3 ${c.hit ? "bg-red-500/10" : ""}`}>
                  <span className="mr-4 w-8 shrink-0 select-none text-right text-slate-600">{c.n}</span>
                  <span className={c.hit ? "text-red-200" : "text-slate-400"}>{c.text}</span>
                </div>
              ))}
            </div>
          )}

          <div>
            <div className="mb-1 text-[11px] font-bold uppercase tracking-wider text-slate-500">What's wrong</div>
            <p className="text-slate-300">{f.description}</p>
            <p className="mt-1 text-xs text-slate-500">{f.owasp}</p>
          </div>

          <div>
            <div className="mb-1 text-[11px] font-bold uppercase tracking-wider text-slate-500">How to fix</div>
            <p className="text-slate-300">{f.fix_hint}</p>
          </div>

          {f.fixed_line && (
            <div>
              <div className="mb-1 flex items-center justify-between">
                <span className="text-[11px] font-bold uppercase tracking-wider text-emerald-400">Auto-fix (rule-based)</span>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(f.fixed_line!.trim());
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1500);
                  }}
                  className="rounded px-2 py-0.5 text-xs text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                >
                  {copied ? "Copied ✓" : "Copy fixed line"}
                </button>
              </div>
              <div className="scrollbar-thin overflow-x-auto rounded-lg border border-slate-800 bg-[#05070b] py-2 font-mono text-[12.5px]">
                <div className="whitespace-pre bg-red-500/10 px-3 text-red-300">- {f.snippet}</div>
                <div className="whitespace-pre bg-emerald-500/10 px-3 text-emerald-300">+ {f.fixed_line.trim()}</div>
              </div>
            </div>
          )}

          {f.auto_fixable && !canFix && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-400/20 bg-emerald-400/[0.05] px-4 py-3">
              <div>
                <div className="text-sm font-medium text-emerald-200">A verified auto-fix is ready for this bug</div>
                <div className="text-xs text-slate-400">Pro applies it in one click and re-scans to prove it worked. Or fix it by hand using the steps above.</div>
              </div>
              <Link href="/pricing" className="btn btn-primary !px-3 !py-1.5 text-xs">
                Unlock with Pro
              </Link>
            </div>
          )}

          {f.secure_example && (
            <div>
              <div className="mb-1 text-[11px] font-bold uppercase tracking-wider text-slate-500">Secure example</div>
              <pre className="scrollbar-thin overflow-x-auto rounded-lg border border-slate-800 bg-[#05070b] p-3 font-mono text-[12.5px] text-sky-200">
                {f.secure_example}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
