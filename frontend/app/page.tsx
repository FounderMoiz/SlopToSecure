import Link from "next/link";
import PricingTable from "@/components/PricingTable";
import { ATTACKS, GROUPS } from "@/lib/attacks";

const DEMO = [
  ["attack", "[01/25] Attack module: Secrets & Credential Leaks"],
  ["vuln", "  ✗ [CRITICAL] OpenAI API key exposed → src/lib/ai.ts:4"],
  ["attack", "[02/25] Attack module: AI / LLM Security"],
  ["vuln", "  ✗ [CRITICAL] LLM SDK used in the browser → app/chat.tsx:12"],
  ["vuln", "  ✗ [HIGH] LLM output rendered as raw HTML → app/chat.tsx:31"],
  ["attack", "[03/25] Attack module: SQL Injection"],
  ["ok", "  ✓ No issues found"],
  ["attack", "[15/25] Attack module: Broken Access Control"],
  ["vuln", "  ✗ [HIGH] Supabase tables without RLS: profiles, orders"],
  ["attack", "[24/25] Attack module: Vulnerable Dependencies"],
  ["vuln", "  ✗ [CRITICAL] next@14.1.0: middleware auth bypass"],
  ["ok", "Security score: 31/100 (grade F) · 14 auto-fixable"],
] as const;

const COLORS = { attack: "text-cyan-300", vuln: "text-red-400", ok: "text-emerald-400" };

const PAINS = [
  {
    title: "Leaked AI & payment keys",
    body: "OpenAI, Anthropic, Stripe and Supabase service keys shipped in your frontend bundle get scraped and abused within minutes.",
  },
  {
    title: "Wide-open databases",
    body: "Supabase tables without Row Level Security and Firebase rules set to `if true`. Anyone with DevTools can dump or wipe them.",
  },
  {
    title: "AI-specific attacks",
    body: "Prompt injection, model output rendered as HTML or executed as code, agents with shell access, and unbounded token spend.",
  },
];

const FEATURES = [
  ["25 attack modules", "OWASP Top 10, CWE Top 25, OWASP API & LLM Top 10, mobile, memory safety and smart contracts."],
  ["Live attack terminal", "Watch every module fire in real time and see exactly how many checks ran against your code."],
  ["Explained like a senior engineer", "Each finding shows the vulnerable line, why it's dangerous, and a secure example."],
  ["One-click fixes", "Rule-based auto-fixes are applied to a copy of your project, with a changelog of every change."],
  ["Shareable reports", "Score, grade, OWASP mapping and remediation steps in a clean HTML report for clients or investors."],
  ["Private by design", "Your code is never executed. Project files are deleted after 24 hours; findings stay in your history."],
];

const FAQ = [
  ["Do you run my code?", "No. SecureForge reads your source files and configuration (static analysis). Nothing you upload is executed."],
  ["Which languages are supported?", "JavaScript/TypeScript, Python, PHP, Java/Kotlin, Go, Ruby, C#, C/C++, Rust, Swift, Dart/Flutter, Solidity, plus SQL, Docker, Kubernetes, GitHub Actions, Firebase rules and env/config files."],
  ["Does it replace a penetration test?", "It catches the most common, highest-impact mistakes fast and cheaply. For regulated or high-value apps, still get a manual pentest; our report gives the tester a head start."],
  ["Are the auto-fixes safe?", "Fixes are small, rule-based line changes (for example moving a key to an env var or enabling TLS verification). You download a copy, review the diff and SECURITY_FIXES.md, then commit."],
  ["I built my app with Lovable / Bolt / v0 / Cursor. Is this for me?", "Yes. That's exactly who it's built for: we check the issues those tools commonly introduce, like exposed keys, missing RLS and client-side auth."],
];

export default function Home() {
  return (
    <main>
      {/* Hero */}
      <section className="relative overflow-hidden">
        <div className="glow pointer-events-none absolute inset-0" />
        <div className="grid-bg pointer-events-none absolute inset-0" />
        <div className="relative mx-auto grid max-w-7xl items-center gap-14 px-5 pb-20 pt-16 lg:grid-cols-[1.05fr_1fr] lg:pt-24">
          <div>
            <span className="inline-flex items-center gap-2 rounded-full border border-emerald-400/30 bg-emerald-400/10 px-3 py-1 text-xs font-medium text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" /> For founders shipping with Lovable · Bolt · v0 · Cursor
            </span>
            <h1 className="mt-6 text-4xl font-bold leading-[1.08] tracking-tight text-white sm:text-6xl">
              Your AI wrote the code.
              <br />
              <span className="text-gradient">We attack it first.</span>
            </h1>
            <p className="mt-6 max-w-xl text-lg leading-relaxed text-slate-400">
              Upload a ZIP or connect a GitHub repo. SecureForge fires 25 attack modules at your code, explains every vulnerability in plain English,
              fixes what it can automatically and hands you a report.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link
                href="/signup"
                className="rounded-xl bg-gradient-to-r from-emerald-400 to-cyan-400 px-6 py-3 font-semibold text-slate-950 shadow-lg shadow-emerald-500/25 transition hover:brightness-110"
              >
                Scan my app free →
              </Link>
              <Link href="/attacks" className="rounded-xl border border-white/15 px-6 py-3 font-medium text-white transition hover:bg-white/5">
                Explore {ATTACKS.length} attacks
              </Link>
            </div>
            <p className="mt-4 text-sm text-slate-500">No credit card · 5 free scans every month</p>
          </div>

          {/* Demo terminal */}
          <div className="rounded-2xl border border-white/10 bg-[#04060a]/90 shadow-2xl shadow-emerald-900/20">
            <div className="flex items-center gap-2 border-b border-white/5 px-4 py-3">
              <span className="h-3 w-3 rounded-full bg-red-500/80" />
              <span className="h-3 w-3 rounded-full bg-amber-400/80" />
              <span className="h-3 w-3 rounded-full bg-emerald-500/80" />
              <span className="ml-3 font-mono text-xs text-slate-500">secureforge@scanner:~$ attack --all ./my-saas</span>
            </div>
            <div className="h-[330px] space-y-1 overflow-hidden p-5 font-mono text-[12.5px] leading-relaxed">
              {DEMO.map(([lvl, msg], i) => (
                <div key={i} className={`demo-line ${COLORS[lvl]}`} style={{ animationDelay: `${0.25 + i * 0.32}s` }}>
                  {msg}
                </div>
              ))}
              <span className="cursor-blink text-emerald-400">█</span>
            </div>
          </div>
        </div>
      </section>

      {/* Stats */}
      <section className="border-y border-white/5 bg-white/[0.015]">
        <div className="mx-auto grid max-w-7xl grid-cols-2 gap-6 px-5 py-8 md:grid-cols-4">
          {[
            ["250+", "attack signatures"],
            ["25", "attack modules"],
            ["15+", "languages & formats"],
            [String(ATTACKS.length), "attacks in the library"],
          ].map(([v, l]) => (
            <div key={l}>
              <div className="text-3xl font-bold text-white">{v}</div>
              <div className="text-sm text-slate-500">{l}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Pain */}
      <section className="mx-auto max-w-7xl px-5 py-24">
        <div className="max-w-2xl">
          <div className="text-sm font-semibold uppercase tracking-wider text-emerald-400">Why it matters</div>
          <h2 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-4xl">AI ships features fast. It also ships the same security bugs, over and over.</h2>
        </div>
        <div className="mt-12 grid gap-5 md:grid-cols-3">
          {PAINS.map((p) => (
            <div key={p.title} className="rounded-2xl border border-red-500/15 bg-gradient-to-b from-red-500/[0.06] to-transparent p-6">
              <div className="text-lg font-semibold text-white">{p.title}</div>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">{p.body}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Features */}
      <section className="border-t border-white/5 bg-white/[0.015]">
        <div className="mx-auto max-w-7xl px-5 py-24">
          <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">Find it. Understand it. Fix it.</h2>
          <div className="mt-12 grid gap-px overflow-hidden rounded-2xl border border-white/10 bg-white/10 md:grid-cols-3">
            {FEATURES.map(([t, d]) => (
              <div key={t} className="bg-[#070a10] p-7">
                <div className="font-semibold text-white">{t}</div>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">{d}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* How */}
      <section className="mx-auto max-w-7xl px-5 py-24">
        <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">How it works</h2>
        <div className="mt-12 grid gap-5 md:grid-cols-4">
          {[
            ["01", "Upload", "ZIP or public GitHub URL. We index source, configs, manifests and infra files."],
            ["02", "Attack", "25 modules run hundreds of signatures while you watch the live terminal."],
            ["03", "Fix", "Review each bug with context, then download your project with safe fixes applied."],
            ["04", "Report", "Share a scored report mapped to OWASP and CWE with clients, investors or your team."],
          ].map(([n, t, d]) => (
            <div key={n} className="rounded-2xl border border-white/10 p-6">
              <div className="font-mono text-sm text-emerald-400">{n}</div>
              <div className="mt-3 text-lg font-semibold text-white">{t}</div>
              <p className="mt-2 text-sm text-slate-400">{d}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Library teaser */}
      <section className="border-t border-white/5 bg-white/[0.015]">
        <div className="mx-auto max-w-7xl px-5 py-24">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <div className="text-sm font-semibold uppercase tracking-wider text-emerald-400">Attack Library</div>
              <h2 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-4xl">Learn how every attack works</h2>
              <p className="mt-3 max-w-xl text-slate-400">
                {ATTACKS.length} attacks across {GROUPS.length} categories, each with vulnerable code, the secure version and how to prevent it.
              </p>
            </div>
            <Link href="/attacks" className="rounded-xl border border-white/15 px-5 py-2.5 text-sm font-medium text-white hover:bg-white/5">
              Browse the library →
            </Link>
          </div>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {["sql-injection", "prompt-injection", "supabase-rls", "hardcoded-secrets", "ssrf", "xss-stored"].map((s) => {
              const a = ATTACKS.find((x) => x.slug === s)!;
              return (
                <Link key={s} href={`/attacks/${s}`} className="group rounded-2xl border border-white/10 bg-[#070a10] p-5 transition hover:border-emerald-400/40">
                  <div className="text-xs text-slate-500">{a.group}</div>
                  <div className="mt-1 font-semibold text-white group-hover:text-emerald-300">{a.name}</div>
                  <p className="mt-2 text-sm text-slate-400">{a.summary}</p>
                </Link>
              );
            })}
          </div>
        </div>
      </section>

      {/* Pricing */}
      <section id="pricing" className="mx-auto max-w-6xl px-5 py-24">
        <div className="text-center">
          <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">Simple pricing</h2>
          <p className="mt-3 text-slate-400">Start free. Upgrade when you ship more often.</p>
        </div>
        <div className="mt-12">
          <PricingTable />
        </div>
      </section>

      {/* FAQ */}
      <section className="border-t border-white/5">
        <div className="mx-auto max-w-3xl px-5 py-24">
          <h2 className="text-3xl font-bold tracking-tight text-white">Questions</h2>
          <div className="mt-8 divide-y divide-white/10 border-y border-white/10">
            {FAQ.map(([q, a]) => (
              <details key={q} className="group py-5">
                <summary className="flex cursor-pointer list-none items-center justify-between font-medium text-white">
                  {q}
                  <span className="text-slate-500 transition group-open:rotate-45">+</span>
                </summary>
                <p className="mt-3 text-sm leading-relaxed text-slate-400">{a}</p>
              </details>
            ))}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="mx-auto max-w-7xl px-5 pb-24">
        <div className="relative overflow-hidden rounded-3xl border border-emerald-400/20 bg-gradient-to-br from-emerald-500/15 via-cyan-500/5 to-transparent p-10 text-center sm:p-16">
          <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">Find your bugs before someone else does.</h2>
          <p className="mx-auto mt-4 max-w-xl text-slate-300">Your first scan takes under a minute.</p>
          <Link href="/signup" className="mt-8 inline-block rounded-xl bg-white px-7 py-3 font-semibold text-slate-950 hover:bg-emerald-200">
            Start free scan
          </Link>
        </div>
      </section>
    </main>
  );
}
