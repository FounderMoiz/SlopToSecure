"use client";

import Link from "next/link";
import { useState } from "react";
import { authApi } from "@/lib/api";
import { useAuth } from "@/lib/auth";

const PLANS = [
  {
    id: "free",
    name: "Free",
    price: 0,
    tagline: "Try it on your side project",
    features: ["5 scans / month", "All 25 attack modules", "Every finding explained", "Copy-paste fixes", "HTML report", "7-day history"],
  },
  {
    id: "pro",
    name: "Pro",
    price: 19,
    tagline: "For founders shipping weekly",
    features: ["200 scans / month", "One-click fixed project ZIP", "JSON export for CI", "1-year history", "Priority scan queue", "Email support"],
    highlight: true,
  },
  {
    id: "team",
    name: "Team / Agency",
    price: 79,
    tagline: "For agencies & teams building client apps",
    features: ["1,000 scans / month", "Everything in Pro", "Client-ready reports", "Multiple projects", "Early access: live URL scan", "Slack support"],
  },
];

export default function PricingTable() {
  const { me } = useAuth();
  const [msg, setMsg] = useState<Record<string, string>>({});

  async function upgrade(plan: string) {
    try {
      const r = await authApi.upgrade(plan);
      setMsg((m) => ({ ...m, [plan]: r.message }));
    } catch (e) {
      setMsg((m) => ({ ...m, [plan]: e instanceof Error ? e.message : "Failed" }));
    }
  }

  return (
    <div className="grid gap-5 md:grid-cols-3">
      {PLANS.map((p) => {
        const current = me?.plan.id === p.id;
        return (
          <div
            key={p.id}
            className={`relative flex flex-col rounded-2xl border p-6 ${
              p.highlight ? "border-emerald-400/50 bg-gradient-to-b from-emerald-500/10 to-transparent shadow-2xl shadow-emerald-500/10" : "border-white/10 bg-white/[0.02]"
            }`}
          >
            {p.highlight && (
              <span className="absolute -top-3 left-6 rounded-full bg-emerald-400 px-3 py-0.5 text-xs font-bold text-slate-950">Most popular</span>
            )}
            <div className="text-lg font-semibold text-white">{p.name}</div>
            <div className="mt-1 text-sm text-slate-400">{p.tagline}</div>
            <div className="mt-5 flex items-baseline gap-1">
              <span className="text-4xl font-bold text-white">${p.price}</span>
              <span className="text-slate-500">/month</span>
            </div>
            <ul className="mt-6 flex-1 space-y-2.5 text-sm">
              {p.features.map((f) => (
                <li key={f} className="flex gap-2 text-slate-300">
                  <span className="text-emerald-400">✓</span>
                  {f}
                </li>
              ))}
            </ul>
            <div className="mt-6">
              {current ? (
                <div className="rounded-xl border border-white/10 py-2.5 text-center text-sm text-slate-400">Your current plan</div>
              ) : p.id === "free" ? (
                <Link href={me ? "/dashboard" : "/signup"} className="block rounded-xl border border-white/15 py-2.5 text-center text-sm font-medium text-white hover:bg-white/5">
                  {me ? "Go to dashboard" : "Start free"}
                </Link>
              ) : me ? (
                <button
                  onClick={() => upgrade(p.id)}
                  className={`w-full rounded-xl py-2.5 text-sm font-semibold ${p.highlight ? "bg-emerald-400 text-slate-950 hover:bg-emerald-300" : "bg-white text-slate-950 hover:bg-slate-200"}`}
                >
                  Join {p.name} early access
                </button>
              ) : (
                <Link
                  href="/signup"
                  className={`block rounded-xl py-2.5 text-center text-sm font-semibold ${p.highlight ? "bg-emerald-400 text-slate-950 hover:bg-emerald-300" : "bg-white text-slate-950 hover:bg-slate-200"}`}
                >
                  Get started
                </Link>
              )}
              {msg[p.id] && <p className="mt-2 text-center text-xs text-emerald-300">{msg[p.id]}</p>}
            </div>
          </div>
        );
      })}
    </div>
  );
}
