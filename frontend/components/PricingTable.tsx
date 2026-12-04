"use client";

import Link from "next/link";
import { useState } from "react";
import { authApi, type Billing } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { PLAN_COPY } from "@/lib/plans";

export default function PricingTable() {
  const { me } = useAuth();
  const [billing, setBilling] = useState<Billing>("month");
  const [msg, setMsg] = useState<Record<string, string>>({});

  async function upgrade(plan: string) {
    try {
      const r = await authApi.upgrade(plan, billing);
      setMsg((m) => ({ ...m, [plan]: r.message }));
    } catch (e) {
      setMsg((m) => ({ ...m, [plan]: e instanceof Error ? e.message : "Failed" }));
    }
  }

  return (
    <div>
      <div className="mx-auto mb-10 flex w-fit items-center rounded-full border border-white/10 bg-white/[0.03] p-1 text-sm">
        {(["week", "month"] as const).map((b) => (
          <button
            key={b}
            onClick={() => setBilling(b)}
            className={`rounded-full px-5 py-2 font-medium transition ${billing === b ? "bg-white text-slate-950 shadow" : "text-slate-400 hover:text-white"}`}
          >
            {b === "week" ? "Weekly" : "Monthly"}
            {b === "month" && <span className={`ml-2 text-xs ${billing === b ? "text-emerald-600" : "text-emerald-400"}`}>save ~25%</span>}
          </button>
        ))}
      </div>

      <div className="grid items-stretch gap-5 md:grid-cols-3">
        {PLAN_COPY.map((p) => {
          const current = me?.plan.id === p.id && (p.id === "free" || me?.billing === billing);
          const price = p.price[billing];
          return (
            <div
              key={p.id}
              className={`relative flex flex-col rounded-3xl p-7 ${
                p.highlight
                  ? "border border-emerald-400/40 bg-gradient-to-b from-emerald-400/[0.09] via-emerald-400/[0.02] to-transparent shadow-[0_30px_80px_-30px_rgba(52,211,153,0.45)]"
                  : "card"
              }`}
            >
              {p.highlight && (
                <span className="absolute -top-3 left-7 rounded-full bg-gradient-to-r from-emerald-300 to-cyan-300 px-3 py-1 text-xs font-bold text-slate-950">
                  Most popular
                </span>
              )}
              <div className="flex items-center justify-between">
                <div className="text-lg font-semibold text-white">{p.name}</div>
                {p.id === "team" && <span className="rounded-full border border-cyan-400/30 px-2 py-0.5 text-[11px] font-medium text-cyan-300">Agencies</span>}
              </div>
              <div className="mt-1 text-sm text-slate-400">{p.tagline}</div>
              <div className="mt-6 flex items-baseline gap-1.5">
                <span className="text-5xl font-bold tracking-tight text-white">${price}</span>
                <span className="text-slate-500">{price === 0 ? "forever" : `/ ${billing}`}</span>
              </div>
              <div className="mt-1 text-sm text-slate-500">
                {p.scans[billing]} scans / {p.id === "free" ? "month" : billing}
              </div>

              {p.star ? (
                <div className={`mt-6 rounded-2xl border p-4 ${p.id === "team" ? "border-cyan-400/25 bg-cyan-400/[0.06]" : "border-emerald-400/25 bg-emerald-400/[0.07]"}`}>
                  <div className={`flex items-center gap-2 text-sm font-semibold ${p.id === "team" ? "text-cyan-200" : "text-emerald-200"}`}>
                    <span aria-hidden>★</span> {p.star.title}
                  </div>
                  <p className="mt-1.5 text-[13px] leading-relaxed text-slate-300">{p.star.body}</p>
                </div>
              ) : (
                <div className="mt-6 rounded-2xl border border-white/10 bg-white/[0.02] p-4">
                  <div className="text-sm font-semibold text-slate-200">Full security scan, free</div>
                  <p className="mt-1.5 text-[13px] leading-relaxed text-slate-400">Every attack module and every explanation. You apply the fixes yourself.</p>
                </div>
              )}

              <ul className="mt-6 flex-1 space-y-2.5 text-sm">
                {p.features.map((f) => (
                  <li key={f} className="flex gap-2.5 text-slate-300">
                    <span className="mt-0.5 text-emerald-400">✓</span>
                    {f}
                  </li>
                ))}
                {p.missing?.map((f) => (
                  <li key={f} className="flex gap-2.5 text-slate-600">
                    <span className="mt-0.5">✕</span>
                    {f}
                  </li>
                ))}
              </ul>

              <div className="mt-7">
                {current ? (
                  <div className="rounded-xl border border-white/10 py-2.5 text-center text-sm text-slate-400">Your current plan</div>
                ) : p.id === "free" ? (
                  <Link href={me ? "/dashboard" : "/signup"} className="btn btn-ghost w-full">
                    {me ? "Go to dashboard" : "Start free"}
                  </Link>
                ) : me ? (
                  <button onClick={() => upgrade(p.id)} className={`btn w-full ${p.highlight ? "btn-primary" : "btn-ghost"}`}>
                    Get {p.name} {billing === "week" ? "weekly" : "monthly"}
                  </button>
                ) : (
                  <Link href="/signup" className={`btn w-full ${p.highlight ? "btn-primary" : "btn-ghost"}`}>
                    Start with {p.name}
                  </Link>
                )}
                {msg[p.id] && <p className="mt-2 text-center text-xs text-emerald-300">{msg[p.id]}</p>}
              </div>
            </div>
          );
        })}
      </div>
      <p className="mt-8 text-center text-xs text-slate-500">Cancel anytime. Paid plans are in early access: you&apos;ll lock in these launch prices.</p>
    </div>
  );
}
