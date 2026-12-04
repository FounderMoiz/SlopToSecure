import Link from "next/link";
import { notFound } from "next/navigation";
import { ATTACKS, ATTACK_BY_SLUG, DET_LABEL, SEV_CLS } from "@/lib/attacks";

export function generateStaticParams() {
  return ATTACKS.map((a) => ({ slug: a.slug }));
}

export async function generateMetadata({ params }: { params: Promise<{ slug: string }> }) {
  const a = ATTACK_BY_SLUG[(await params).slug];
  return a ? { title: a.name, description: a.summary } : {};
}

export default async function AttackPage({ params }: { params: Promise<{ slug: string }> }) {
  const a = ATTACK_BY_SLUG[(await params).slug];
  if (!a) notFound();
  const [dl, dc] = DET_LABEL[a.detection];
  const related = ATTACKS.filter((x) => x.group === a.group && x.slug !== a.slug).slice(0, 3);

  return (
    <main className="relative">
      <div className="glow pointer-events-none absolute inset-0" />
      <article className="relative mx-auto max-w-4xl px-5 py-12">
        <Link href="/attacks" className="text-sm text-slate-400 hover:text-white">
          ← Attack Library
        </Link>
        <div className="mt-6 flex flex-wrap items-center gap-2">
          <span className="text-sm text-slate-500">{a.group}</span>
          <span className={`rounded-full px-2.5 py-0.5 text-xs font-bold uppercase ring-1 ${SEV_CLS[a.severity]}`}>{a.severity}</span>
          <span className={`text-xs font-medium ${dc}`}>● {dl} by SlopToSecure</span>
        </div>
        <h1 className="mt-3 text-4xl font-bold tracking-tight text-white">{a.name}</h1>
        <p className="mt-3 text-xl text-slate-300">{a.summary}</p>
        <div className="mt-5 flex flex-wrap gap-2">
          {a.standards.map((s) => (
            <span key={s} className="rounded-md border border-white/10 px-2 py-1 font-mono text-xs text-slate-400">
              {s}
            </span>
          ))}
        </div>

        <div className="mt-10 grid gap-5 md:grid-cols-2">
          <section className="rounded-2xl border border-white/10 bg-white/[0.02] p-6">
            <h2 className="text-sm font-bold uppercase tracking-wider text-slate-500">How it works</h2>
            <p className="mt-3 leading-relaxed text-slate-300">{a.how}</p>
          </section>
          <section className="rounded-2xl border border-red-500/20 bg-red-500/[0.04] p-6">
            <h2 className="text-sm font-bold uppercase tracking-wider text-red-300/80">Impact</h2>
            <p className="mt-3 leading-relaxed text-slate-300">{a.impact}</p>
          </section>
        </div>

        <section className="mt-8 grid gap-5 md:grid-cols-2">
          <div>
            <h2 className="mb-2 text-sm font-bold uppercase tracking-wider text-red-300/80">✗ Vulnerable</h2>
            <pre className="scrollbar-thin overflow-x-auto rounded-xl border border-red-500/20 bg-[#0b0608] p-4 font-mono text-[13px] leading-relaxed text-red-200">{a.vulnerable}</pre>
          </div>
          <div>
            <h2 className="mb-2 text-sm font-bold uppercase tracking-wider text-emerald-300/80">✓ Secure</h2>
            <pre className="scrollbar-thin overflow-x-auto rounded-xl border border-emerald-500/20 bg-[#060b08] p-4 font-mono text-[13px] leading-relaxed text-emerald-200">{a.secure}</pre>
          </div>
        </section>

        <section className="mt-8 rounded-2xl border border-white/10 bg-white/[0.02] p-6">
          <h2 className="text-sm font-bold uppercase tracking-wider text-slate-500">How to prevent it</h2>
          <ul className="mt-3 space-y-2">
            {a.prevention.map((p) => (
              <li key={p} className="flex gap-3 text-slate-300">
                <span className="text-emerald-400">✓</span>
                {p}
              </li>
            ))}
          </ul>
          <div className="mt-5 text-sm text-slate-500">Affects: {a.languages.join(", ")}</div>
        </section>

        <div className="mt-10 flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-emerald-400/20 bg-gradient-to-r from-emerald-500/10 to-transparent p-6">
          <div>
            <div className="font-semibold text-white">Is your app vulnerable to {a.name.split(" (")[0]}?</div>
            <div className="text-sm text-slate-400">Run a free scan and find out in under a minute.</div>
          </div>
          <Link href="/signup" className="rounded-xl bg-white px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-200">
            Scan my code
          </Link>
        </div>

        {related.length > 0 && (
          <section className="mt-12">
            <h2 className="text-lg font-semibold text-white">Related attacks</h2>
            <div className="mt-4 grid gap-4 sm:grid-cols-3">
              {related.map((r) => (
                <Link key={r.slug} href={`/attacks/${r.slug}`} className="rounded-xl border border-white/10 p-4 hover:border-emerald-400/40">
                  <div className="font-medium text-white">{r.name}</div>
                  <div className="mt-1 text-sm text-slate-400">{r.summary}</div>
                </Link>
              ))}
            </div>
          </section>
        )}
      </article>
    </main>
  );
}
