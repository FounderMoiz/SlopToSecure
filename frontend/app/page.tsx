import Link from "next/link";
import { ATTACKS, GROUPS } from "@/lib/attacks";

const DEMO = [
  ["attack", "[01/25] Secrets & Credential Leaks"],
  ["vuln", "  ✗ CRITICAL  OpenAI key in client bundle  src/lib/ai.ts:4"],
  ["attack", "[02/25] AI / LLM Security"],
  ["vuln", "  ✗ HIGH      LLM output rendered as HTML  app/chat.tsx:31"],
  ["attack", "[03/25] SQL Injection"],
  ["ok", "  ✓ passed"],
  ["attack", "[15/25] Broken Access Control"],
  ["vuln", "  ✗ HIGH      Supabase tables without RLS"],
  ["ok", "Auto-fix: 14 applied · re-scan: 14 verified, 0 new"],
] as const;
const COLORS = { attack: "text-cyan-300", vuln: "text-rose-400", ok: "text-emerald-400" };

const BUILDERS = ["Lovable", "Bolt", "v0", "Cursor", "Replit", "Claude Code", "Windsurf", "Copilot"];

const PAINS = [
  {
    title: "Leaked AI & payment keys",
    body: "OpenAI, Stripe and Supabase service keys shipped to the browser get scraped and abused within minutes.",
    code: 'const openai = new OpenAI({ apiKey: "sk-proj-9f…" })',
  },
  {
    title: "Wide-open databases",
    body: "Tables without Row Level Security and Firebase rules set to true. Anyone with DevTools can dump them.",
    code: "allow read, write: if true;",
  },
  {
    title: "AI-specific attacks",
    body: "Prompt injection, model output run as code or HTML, agents with shell access and unbounded token spend.",
    code: "el.innerHTML = completion.choices[0].message.content",
  },
];

const FEATURES = [
  { t: "Data-flow tracing", d: "We follow user input from the request, form or URL through your variables into SQL, shell, file, fetch, redirect, HTML and LLM prompts, the multi-line bugs pattern scanners miss.", big: true },
  { t: "Live CVE database", d: "Every npm, PyPI, Composer, Go and Cargo package is checked against OSV.dev, the same data behind GitHub's alerts." },
  { t: "Live website attack", d: "Point us at your deployed app: exposed .env/.git, keys in your JS bundle, open Supabase and Firebase data." },
  { t: "Verified fixes", d: "Every fix is re-attacked with all 25 modules before you download it, with a before → after score.", big: true },
  { t: "Missing-auth detection", d: "Next.js Server Actions, API routes, edge functions and webhooks that anyone can call." },
  { t: "Explained like a senior engineer", d: "The vulnerable line, why it's dangerous, and a secure example." },
  { t: "Infra & cloud config", d: "Terraform, Kubernetes, Docker, GitHub Actions, Firebase and Supabase rules." },
  { t: "Live attack terminal", d: "Watch every module fire in real time and see how many checks ran." },
  { t: "Private by design", d: "Your code is never executed. Project files are deleted after 24 hours. Only package names go to the CVE database.", big: true },
];

const FAQ = [
  ["Do you run my code?", "No. SlopToSecure reads your source files and configuration (static analysis). Nothing you upload is executed."],
  [
    "Can you guarantee my app has no bugs?",
    "Nobody honestly can, and you should be wary of anyone who claims it. What we do guarantee: every fix we apply is re-tested by scanning the patched project again with all 25 modules, and the report shows exactly which issues are verified fixed, which remain, and whether anything new appeared. For high-value apps, pair us with a manual pentest.",
  ],
  [
    "What does the live website scan do?",
    "After you prove you own the site (a meta tag or a small file), we request it like an attacker would, read-only: exposed .env and .git files, API keys in your JavaScript, Supabase tables or Firebase data anyone can read, CORS, cookies and security headers. We never change data, and we only report table and column names, never the values.",
  ],
  [
    "How accurate is it?",
    "We test the engine against public benchmark apps written the way AI tools write code (they're in our GitHub repo with the full list of planted bugs). On apps we hadn't tuned for, the first run found 64-82% of planted bugs; on 25 real public apps about 1 in 10 high-severity findings was a false alarm. We publish these numbers because no scanner finds everything: treat it as a strong first line of defense, not a guarantee.",
  ],
  ["Which languages are supported?", "JavaScript/TypeScript, Python, PHP, Java/Kotlin, Go, Ruby, C#, C/C++, Rust, Swift, Dart/Flutter, Solidity, plus SQL, Docker, Kubernetes, GitHub Actions, Firebase rules and env/config files."],
  ["Is it really free?", "Yes. Every feature is free for everyone: verified auto-fix, live website scans, private repos and scan comparison. The only limit is a daily scan quota so the public service stays fast for everyone. There is no paid plan."],
  ["Can I run it myself?", "Yes. SlopToSecure is open source. Clone the GitHub repo and run it on your laptop or server with a few commands, with no limits and no data leaving your machine (except optional CVE lookups)."],
  ["I built my app with Lovable / Bolt / v0 / Cursor. Is this for me?", "Yes. That's exactly who it's built for: we check the mistakes those tools commonly introduce, like exposed keys, missing RLS and client-side auth."],
];

function FixCard() {
  return (
    <div className="relative min-w-0">
      <div className="absolute -inset-6 rounded-[2rem] bg-gradient-to-br from-rose-500/20 via-emerald-500/10 to-cyan-500/20 blur-3xl" />
      <div className="relative overflow-hidden rounded-2xl border border-white/10 bg-[#0a0d14]/95 shadow-2xl">
        <div className="flex items-center justify-between border-b border-white/[0.06] px-4 py-3">
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full bg-rose-400/80" />
            <span className="h-2.5 w-2.5 rounded-full bg-amber-300/80" />
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/80" />
            <span className="ml-2 font-mono text-xs text-slate-500">src/lib/ai.ts</span>
          </div>
          <div className="relative h-6 w-44 shrink-0 whitespace-nowrap text-right font-mono text-[11px] sm:text-xs">
            <span className="fix-before absolute right-0 rounded-md bg-rose-500/15 px-2 py-1 text-rose-300">31 · F</span>
            <span className="fix-after absolute right-0 rounded-md bg-emerald-500/15 px-2 py-1 text-emerald-300">94 · A ✓ verified</span>
          </div>
        </div>
        <div className="relative overflow-hidden px-4 py-4 font-mono text-[12.5px] leading-6 [&_div]:truncate">
          <div className="text-slate-500">3 import OpenAI from &quot;openai&quot;;</div>
          <div className="relative h-6">
            <div className="fix-before absolute inset-x-0 -mx-4 bg-rose-500/10 px-4 text-rose-300">
              4 const ai = new OpenAI({"{"} apiKey: <span className="rounded bg-rose-500/25 px-1">&quot;sk-proj-9fX2…&quot;</span> {"}"});
            </div>
            <div className="fix-after absolute inset-x-0 -mx-4 bg-emerald-500/10 px-4 text-emerald-300">
              4 const ai = new OpenAI({"{"} apiKey: <span className="rounded bg-emerald-500/20 px-1">process.env.OPENAI_API_KEY</span> {"}"});
            </div>
          </div>
          <div className="text-slate-500">5</div>
          <div className="relative h-6">
            <div className="fix-before absolute inset-x-0 -mx-4 bg-rose-500/10 px-4 text-rose-300">
              6 const q = `SELECT * FROM users WHERE id = <span className="rounded bg-rose-500/25 px-1">${"${req.query.id}"}</span>`;
            </div>
            <div className="fix-after absolute inset-x-0 -mx-4 bg-emerald-500/10 px-4 text-emerald-300">
              6 const q = <span className="rounded bg-emerald-500/20 px-1">sql`SELECT * FROM users WHERE id = ${"${id}"}`</span>;
            </div>
          </div>
        </div>
        <div className="overflow-hidden border-t border-white/[0.06] bg-black/30 px-4 py-3 font-mono text-[12px] leading-relaxed">
          {DEMO.map(([lvl, msg], i) => (
            <div key={i} className={`demo-line whitespace-pre ${COLORS[lvl]}`} style={{ animationDelay: `${0.3 + i * 0.28}s` }}>
              {msg}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default function Home() {
  return (
    <main className="overflow-x-clip">
      {/* Hero */}
      <section className="relative">
        <div className="glow pointer-events-none absolute inset-0" />
        <div className="grid-bg pointer-events-none absolute inset-0" />
        <div className="relative mx-auto grid max-w-7xl items-center gap-14 px-5 pb-20 pt-16 lg:grid-cols-[1fr_1.05fr] lg:pt-24">
          <div className="rise min-w-0">
            <span className="inline-flex items-center gap-2 rounded-full border border-white/10 bg-white/[0.03] px-3 py-1 text-xs font-medium text-slate-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 shadow-[0_0_8px] shadow-emerald-400" /> Security testing for AI-built apps
            </span>
            <h1 className="mt-6 text-[2.75rem] font-bold leading-[1.04] tracking-[-0.035em] text-white sm:text-[4.25rem]">
              Turn AI <span className="text-slop">slop</span>
              <br />
              into <span className="text-gradient">secure code.</span>
            </h1>
            <p className="mt-6 max-w-xl text-lg leading-relaxed text-slate-400">
              Upload a ZIP, connect a GitHub repo or point us at your live site. We trace user input through your code, check every package against the
              live CVE database, explain each bug in plain English, fix it in one click, and{" "}
              <span className="text-slate-200">re-attack the fix to prove it worked.</span>
            </p>
            <div className="mt-9 flex flex-wrap gap-3">
              <Link href="/signup" className="btn btn-primary !px-6 !py-3.5 text-base">
                Scan my app free →
              </Link>
              <Link href="/attacks" className="btn btn-ghost !px-6 !py-3.5 text-base">
                Explore {ATTACKS.length} attacks
              </Link>
            </div>
            <div className="mt-6 flex flex-wrap gap-x-5 gap-y-2 text-sm text-slate-500">
              <span>✓ 100% free, no paid plans</span>
              <span>✓ Open source</span>
              <span>✓ Code never executed</span>
            </div>
          </div>
          <FixCard />
        </div>
      </section>

      {/* Builders */}
      <section className="border-y border-white/[0.06] bg-white/[0.012]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-center gap-x-10 gap-y-3 px-5 py-6 text-sm">
          <span className="text-slate-500">Made for apps built with</span>
          {BUILDERS.map((b) => (
            <span key={b} className="font-semibold tracking-tight text-slate-400">
              {b}
            </span>
          ))}
        </div>
      </section>

      {/* Stats */}
      <section className="mx-auto grid max-w-7xl grid-cols-2 gap-px px-5 pt-16 md:grid-cols-4">
        {[
          ["300+", "attack signatures"],
          ["25", "attack modules"],
          ["15+", "languages & formats"],
          [String(ATTACKS.length), "attacks explained"],
        ].map(([v, l]) => (
          <div key={l} className="px-2 py-4 text-center">
            <div className="text-gradient text-4xl font-bold tracking-tight">{v}</div>
            <div className="mt-1 text-sm text-slate-500">{l}</div>
          </div>
        ))}
      </section>

      {/* Pain */}
      <section className="mx-auto max-w-7xl px-5 py-24">
        <div className="max-w-2xl">
          <div className="eyebrow !text-rose-400">The slop</div>
          <h2 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-[2.6rem] sm:leading-[1.1]">
            AI ships features fast. It also ships the same security bugs, over and over.
          </h2>
        </div>
        <div className="mt-12 grid gap-5 md:grid-cols-3">
          {PAINS.map((p) => (
            <div key={p.title} className="card flex flex-col p-6">
              <div className="text-lg font-semibold text-white">{p.title}</div>
              <p className="mt-2 flex-1 text-sm leading-relaxed text-slate-400">{p.body}</p>
              <code className="mt-5 block truncate rounded-lg border border-rose-500/20 bg-rose-500/[0.07] px-3 py-2 font-mono text-[12px] text-rose-300">{p.code}</code>
            </div>
          ))}
        </div>
      </section>

      {/* How */}
      <section className="border-t border-white/[0.06] bg-gradient-to-b from-white/[0.015] to-transparent">
        <div className="mx-auto max-w-7xl px-5 py-24">
          <div className="eyebrow">How it works</div>
          <h2 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-[2.6rem]">From slop to secure in four steps</h2>
          <div className="mt-12 grid gap-4 md:grid-cols-4">
            {[
              ["Upload", "ZIP or GitHub URL. We index source, configs, manifests and infra files.", "rose"],
              ["Attack", "25 modules run hundreds of signatures while you watch the live terminal.", "amber"],
              ["Fix", "Review each bug with context, then apply safe fixes in one click.", "emerald"],
              ["Verify", "We re-attack the patched code and show the before → after score.", "cyan"],
            ].map(([t, d, c], i) => (
              <div key={t} className="card relative p-6">
                <div
                  className={`grid h-9 w-9 place-items-center rounded-xl font-mono text-sm font-bold ${
                    { rose: "bg-rose-500/15 text-rose-300", amber: "bg-amber-400/15 text-amber-200", emerald: "bg-emerald-400/15 text-emerald-300", cyan: "bg-cyan-400/15 text-cyan-300" }[c]
                  }`}
                >
                  {i + 1}
                </div>
                <div className="mt-4 text-lg font-semibold text-white">{t}</div>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">{d}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Verified fix spotlight */}
      <section className="mx-auto max-w-7xl px-5 py-24">
        <div className="grid items-center gap-12 lg:grid-cols-2">
          <div>
            <div className="eyebrow">Verified Auto-Fix</div>
            <h2 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-[2.6rem] sm:leading-[1.1]">Don&apos;t trust a fix. Verify it.</h2>
            <p className="mt-5 text-lg leading-relaxed text-slate-400">
              Most tools hand you a patch and hope. We apply every fix to a copy of your project, then attack it again with all 25 modules. You see
              which issues are proven gone, which still need you, and whether any fix introduced something new.
            </p>
            <Link href="/signup" className="btn btn-ghost mt-8">
              Try it on your app →
            </Link>
          </div>
          <div className="panel p-6">
            <div className="flex items-center justify-between">
              <div className="font-semibold text-white">Fix verification</div>
              <span className="rounded-full bg-emerald-400/15 px-2.5 py-0.5 text-xs font-medium text-emerald-300">full re-scan</span>
            </div>
            <div className="mt-6 flex items-center gap-6">
              <div className="text-center">
                <div className="text-4xl font-bold text-rose-400">31</div>
                <div className="text-xs text-slate-500">before · F</div>
              </div>
              <div className="h-px flex-1 bg-gradient-to-r from-rose-400/60 via-amber-300/60 to-emerald-400/60" />
              <div className="text-center">
                <div className="text-4xl font-bold text-emerald-400">94</div>
                <div className="text-xs text-slate-500">after · A</div>
              </div>
            </div>
            <div className="mt-6 grid grid-cols-3 gap-3 text-center">
              {[
                ["14", "fixes verified", "text-emerald-300"],
                ["0", "still detected", "text-slate-200"],
                ["0", "new issues", "text-slate-200"],
              ].map(([n, l, c]) => (
                <div key={l} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
                  <div className={`text-2xl font-bold ${c}`}>{n}</div>
                  <div className="text-xs text-slate-500">{l}</div>
                </div>
              ))}
            </div>
            <div className="mt-5 space-y-1.5 font-mono text-[12px]">
              <div className="text-emerald-300">✓ verified  Hardcoded OpenAI key → env var</div>
              <div className="text-emerald-300">✓ verified  TLS verification re-enabled</div>
              <div className="text-emerald-300">✓ verified  CORS wildcard with credentials removed</div>
            </div>
          </div>
        </div>
      </section>

      {/* Features */}
      <section className="border-t border-white/[0.06]">
        <div className="mx-auto max-w-7xl px-5 py-24">
          <div className="eyebrow">Everything included</div>
          <h2 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-[2.6rem]">Find it. Understand it. Fix it.</h2>
          <div className="mt-12 grid gap-4 md:grid-cols-3">
            {FEATURES.map((f) => (
              <div key={f.t} className={`card card-hover p-7 ${f.big ? "md:col-span-2 bg-gradient-to-br from-emerald-400/[0.06] to-transparent" : ""}`}>
                <div className="text-lg font-semibold text-white">{f.t}</div>
                <p className="mt-2 max-w-md text-sm leading-relaxed text-slate-400">{f.d}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Library teaser */}
      <section className="border-t border-white/[0.06] bg-white/[0.012]">
        <div className="mx-auto max-w-7xl px-5 py-24">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <div className="eyebrow">Attack Library</div>
              <h2 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-[2.6rem]">Learn how every attack works</h2>
              <p className="mt-3 max-w-xl text-slate-400">
                {ATTACKS.length} attacks across {GROUPS.length} categories, each with vulnerable code, the secure version and how to prevent it. Free for
                everyone.
              </p>
            </div>
            <Link href="/attacks" className="btn btn-ghost">
              Browse the library →
            </Link>
          </div>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {["sql-injection", "prompt-injection", "supabase-rls", "hardcoded-secrets", "ssrf", "xss-stored"].map((s) => {
              const a = ATTACKS.find((x) => x.slug === s)!;
              return (
                <Link key={s} href={`/attacks/${s}`} className="card card-hover group p-6">
                  <div className="text-xs font-medium text-slate-500">{a.group}</div>
                  <div className="mt-1.5 font-semibold text-white group-hover:text-emerald-300">{a.name}</div>
                  <p className="mt-2 text-sm leading-relaxed text-slate-400">{a.summary}</p>
                </Link>
              );
            })}
          </div>
        </div>
      </section>

      {/* Free & open source */}
      <section id="open-source" className="mx-auto max-w-6xl px-5 py-24">
        <div className="text-center">
          <div className="eyebrow">Free &amp; open source</div>
          <h2 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-[2.6rem]">Every feature. Free. For everyone.</h2>
          <p className="mx-auto mt-3 max-w-xl text-slate-400">
            Security shouldn&apos;t depend on your budget. No paid plans, no credit card, no locked features. The code is public, so you can check exactly what
            we do with yours.
          </p>
        </div>
        <div className="mt-12 grid gap-5 md:grid-cols-3">
          {[
            ["Use it here", "Sign in with Google, GitHub or email and scan right away. Everything is included; a daily quota keeps the service fast for everyone."],
            ["Run it yourself", "Clone the repo and start it with a few commands on your laptop or server. No limits, and your code never leaves your machine."],
            ["Read every line", "The scanner, the rules and the benchmarks are public. Audit it, improve a rule, or add a check for your framework."],
          ].map(([t, d]) => (
            <div key={t} className="card p-7">
              <div className="text-lg font-semibold text-white">{t}</div>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">{d}</p>
            </div>
          ))}
        </div>
        <div className="mt-10 flex flex-wrap justify-center gap-3">
          <Link href="/signup" className="btn btn-primary !px-6 !py-3">
            Start scanning free →
          </Link>
          <a href="https://github.com/FounderMoiz/SlopToSecure" target="_blank" rel="noreferrer" className="btn btn-ghost !px-6 !py-3">
            View source on GitHub
          </a>
        </div>
      </section>

      {/* FAQ */}
      <section className="border-t border-white/[0.06]">
        <div className="mx-auto max-w-3xl px-5 py-24">
          <h2 className="text-3xl font-bold tracking-tight text-white">Questions</h2>
          <div className="mt-8 divide-y divide-white/10 border-y border-white/10">
            {FAQ.map(([q, a]) => (
              <details key={q} className="group py-5">
                <summary className="flex cursor-pointer list-none items-center justify-between gap-4 font-medium text-white">
                  {q}
                  <span className="text-xl text-slate-500 transition group-open:rotate-45">+</span>
                </summary>
                <p className="mt-3 text-sm leading-relaxed text-slate-400">{a}</p>
              </details>
            ))}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="mx-auto max-w-7xl px-5 pb-24">
        <div className="relative overflow-hidden rounded-[2rem] border border-white/10 p-10 text-center sm:p-16">
          <div className="glow pointer-events-none absolute inset-0" />
          <div className="grid-bg pointer-events-none absolute inset-0" />
          <div className="relative">
            <h2 className="text-3xl font-bold tracking-tight text-white sm:text-5xl">
              Ship <span className="text-gradient">secure</span>, not sorry.
            </h2>
            <p className="mx-auto mt-4 max-w-xl text-slate-300">Your first scan takes under a minute. No credit card.</p>
            <Link href="/signup" className="btn btn-primary mt-8 !px-7 !py-3.5 text-base">
              Start free scan →
            </Link>
          </div>
        </div>
      </section>
    </main>
  );
}
