import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "SecureForge — Security testing for AI-built apps",
  description: "Upload your code. We run 20+ attack modules, explain every vulnerability, auto-fix it and give you a report.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen font-sans antialiased">
        <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#070a0f]/85 backdrop-blur">
          <div className="mx-auto flex h-14 max-w-7xl items-center justify-between px-5">
            <Link href="/" className="flex items-center gap-2 font-semibold tracking-tight">
              <span className="grid h-7 w-7 place-items-center rounded-md bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/40">
                <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="2.2">
                  <path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z" />
                  <path d="M9 12l2 2 4-4" />
                </svg>
              </span>
              SecureForge
            </Link>
            <nav className="flex items-center gap-5 text-sm text-slate-400">
              <Link href="/#modules" className="hover:text-slate-200">Attack modules</Link>
              <Link href="/#how" className="hover:text-slate-200">How it works</Link>
              <Link href="/#scan" className="rounded-md bg-emerald-500 px-3 py-1.5 font-medium text-slate-950 hover:bg-emerald-400">
                Start scan
              </Link>
            </nav>
          </div>
        </header>
        {children}
      </body>
    </html>
  );
}
