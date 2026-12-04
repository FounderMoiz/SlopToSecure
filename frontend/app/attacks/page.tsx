import AttackBrowser from "@/components/AttackBrowser";
import { ATTACKS, GROUPS } from "@/lib/attacks";

export const metadata = {
  title: "Attack Library",
  description: "How web, API, AI/LLM, mobile and smart contract attacks work, with vulnerable code, secure code and prevention.",
};

export default function AttacksPage() {
  return (
    <main className="relative">
      <div className="glow pointer-events-none absolute inset-0" />
      <div className="relative mx-auto max-w-7xl px-5 py-14">
        <div className="max-w-3xl">
          <div className="text-sm font-semibold uppercase tracking-wider text-emerald-400">Attack Library</div>
          <h1 className="mt-3 text-4xl font-bold tracking-tight text-white sm:text-5xl">Learn how apps get hacked</h1>
          <p className="mt-4 text-lg text-slate-400">
            {ATTACKS.length} attacks across {GROUPS.length} categories, mapped to OWASP Top 10, CWE Top 25, OWASP API & LLM Top 10 and the SWC registry. Each
            one shows how it works, the damage it does, vulnerable vs. secure code, and whether SlopToSecure detects it automatically.
          </p>
        </div>
        <AttackBrowser />
      </div>
    </main>
  );
}
