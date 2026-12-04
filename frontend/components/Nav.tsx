"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import Logo from "./Logo";
import { useAuth } from "@/lib/auth";

const PLAN_BADGE: Record<string, string> = {
  free: "bg-white/10 text-slate-300",
  pro: "bg-emerald-400/15 text-emerald-300 ring-1 ring-emerald-400/30",
  team: "bg-cyan-400/15 text-cyan-300 ring-1 ring-cyan-400/30",
};

export default function Nav() {
  const { me, loading, logout } = useAuth();
  const path = usePathname();
  const [menu, setMenu] = useState(false);
  const [mobile, setMobile] = useState(false);
  const links: [string, string][] = [...(me ? ([["/dashboard", "Dashboard"]] as [string, string][]) : []), ["/attacks", "Attack Library"], ["/pricing", "Pricing"]];

  return (
    <header className="sticky top-0 z-30 border-b border-white/[0.06] bg-[#07090e]/75 backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-5">
        <div className="flex items-center gap-8">
          <Link href={me ? "/dashboard" : "/"} aria-label="SlopToSecure home">
            <Logo />
          </Link>
          <nav className="hidden items-center gap-1 text-sm md:flex">
            {links.map(([href, label]) => (
              <Link
                key={href}
                href={href}
                className={`rounded-lg px-3 py-1.5 transition ${path.startsWith(href) ? "bg-white/[0.07] text-white" : "text-slate-400 hover:text-white"}`}
              >
                {label}
              </Link>
            ))}
          </nav>
        </div>
        <div className="flex items-center gap-2 text-sm">
          {loading ? null : me ? (
            <div className="relative">
              <button
                onClick={() => setMenu((m) => !m)}
                className="flex items-center gap-2 rounded-full border border-white/10 bg-white/[0.02] py-1 pl-1 pr-3 transition hover:bg-white/[0.06]"
              >
                {me.user.avatar_url ? (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img src={me.user.avatar_url} alt="" className="h-7 w-7 rounded-full" />
                ) : (
                  <span className="grid h-7 w-7 place-items-center rounded-full bg-gradient-to-br from-emerald-400/30 to-cyan-400/30 text-xs font-bold uppercase text-emerald-200">
                    {me.user.name[0]}
                  </span>
                )}
                <span className="hidden max-w-[140px] truncate text-slate-200 sm:inline">{me.user.name}</span>
                <span className={`rounded-md px-1.5 py-px text-[10px] font-bold uppercase ${PLAN_BADGE[me.plan.id]}`}>{me.plan.name}</span>
              </button>
              {menu && (
                <div onMouseLeave={() => setMenu(false)} className="panel absolute right-0 mt-2 w-64 overflow-hidden shadow-2xl shadow-black/60">
                  <div className="border-b border-white/5 px-4 py-3">
                    <div className="truncate text-slate-200">{me.user.email}</div>
                    <div className="mt-2 flex justify-between text-xs text-slate-500">
                      <span>Scans this {me.billing}</span>
                      <span className="font-mono text-slate-300">
                        {me.scans_used}/{me.scan_limit}
                      </span>
                    </div>
                    <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-white/10">
                      <div className="h-full rounded-full bg-emerald-400" style={{ width: `${Math.min(100, (me.scans_used / me.scan_limit) * 100)}%` }} />
                    </div>
                  </div>
                  <Link href="/dashboard" className="block px-4 py-2.5 text-slate-300 hover:bg-white/5" onClick={() => setMenu(false)}>
                    Dashboard
                  </Link>
                  <Link href="/pricing" className="block px-4 py-2.5 text-slate-300 hover:bg-white/5" onClick={() => setMenu(false)}>
                    {me.plan.id === "free" ? "Upgrade plan" : "Plans & billing"}
                  </Link>
                  <button onClick={logout} className="block w-full border-t border-white/5 px-4 py-2.5 text-left text-rose-300 hover:bg-white/5">
                    Log out
                  </button>
                </div>
              )}
            </div>
          ) : (
            <>
              <Link href="/login" className="hidden px-3 py-2 text-slate-300 hover:text-white sm:block">
                Log in
              </Link>
              <Link href="/signup" className="btn btn-primary !px-4 !py-2">
                Start free
              </Link>
            </>
          )}
          <button onClick={() => setMobile((m) => !m)} className="ml-1 rounded-lg p-2 text-slate-400 hover:bg-white/5 md:hidden" aria-label="Menu">
            <svg viewBox="0 0 20 20" className="h-5 w-5" fill="currentColor">
              <path d="M3 5h14v2H3zM3 9h14v2H3zM3 13h14v2H3z" />
            </svg>
          </button>
        </div>
      </div>
      {mobile && (
        <nav className="border-t border-white/5 px-5 py-3 md:hidden">
          {[...links, ...(me ? [] : ([["/login", "Log in"]] as [string, string][]))].map(([href, label]) => (
            <Link key={href} href={href} onClick={() => setMobile(false)} className="block py-2 text-slate-300">
              {label}
            </Link>
          ))}
        </nav>
      )}
    </header>
  );
}
