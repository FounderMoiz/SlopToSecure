"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import Logo from "./Logo";
import { useAuth } from "@/lib/auth";

export default function Nav() {
  const { me, loading, logout } = useAuth();
  const path = usePathname();
  const [menu, setMenu] = useState(false);
  const link = (href: string, label: string) => (
    <Link href={href} className={`transition hover:text-white ${path.startsWith(href) ? "text-white" : "text-slate-400"}`}>
      {label}
    </Link>
  );

  return (
    <header className="sticky top-0 z-30 border-b border-white/5 bg-[#06080d]/80 backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-5">
        <div className="flex items-center gap-8">
          <Link href={me ? "/dashboard" : "/"}>
            <Logo />
          </Link>
          <nav className="hidden items-center gap-6 text-sm md:flex">
            {me && link("/dashboard", "Dashboard")}
            {link("/attacks", "Attack Library")}
            {link("/pricing", "Pricing")}
          </nav>
        </div>
        <div className="flex items-center gap-3 text-sm">
          {loading ? null : me ? (
            <div className="relative">
              <button onClick={() => setMenu((m) => !m)} className="flex items-center gap-2 rounded-full border border-white/10 py-1 pl-1 pr-3 hover:bg-white/5">
                {me.user.avatar_url ? (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img src={me.user.avatar_url} alt="" className="h-7 w-7 rounded-full" />
                ) : (
                  <span className="grid h-7 w-7 place-items-center rounded-full bg-emerald-500/20 text-xs font-bold uppercase text-emerald-300">{me.user.name[0]}</span>
                )}
                <span className="hidden text-slate-200 sm:inline">{me.user.name}</span>
                <span className="rounded bg-white/10 px-1.5 text-[10px] font-bold uppercase text-emerald-300">{me.plan.id}</span>
              </button>
              {menu && (
                <div onMouseLeave={() => setMenu(false)} className="absolute right-0 mt-2 w-56 overflow-hidden rounded-xl border border-white/10 bg-slate-950 shadow-2xl">
                  <div className="border-b border-white/5 px-4 py-3">
                    <div className="truncate text-slate-200">{me.user.email}</div>
                    <div className="text-xs text-slate-500">
                      {me.scans_used}/{me.plan.scans_per_month} scans this month
                    </div>
                  </div>
                  <Link href="/dashboard" className="block px-4 py-2 text-slate-300 hover:bg-white/5" onClick={() => setMenu(false)}>
                    Dashboard
                  </Link>
                  <Link href="/pricing" className="block px-4 py-2 text-slate-300 hover:bg-white/5" onClick={() => setMenu(false)}>
                    Upgrade plan
                  </Link>
                  <button onClick={logout} className="block w-full px-4 py-2 text-left text-red-300 hover:bg-white/5">
                    Log out
                  </button>
                </div>
              )}
            </div>
          ) : (
            <>
              <Link href="/login" className="text-slate-300 hover:text-white">
                Log in
              </Link>
              <Link href="/signup" className="rounded-lg bg-white px-3.5 py-2 font-medium text-slate-950 transition hover:bg-emerald-300">
                Start free
              </Link>
            </>
          )}
        </div>
      </div>
    </header>
  );
}
