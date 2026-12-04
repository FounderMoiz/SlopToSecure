import Link from "next/link";
import Logo from "./Logo";

export default function Footer() {
  return (
    <footer className="border-t border-white/[0.06] bg-[#05070b]">
      <div className="mx-auto grid max-w-7xl gap-10 px-5 py-14 md:grid-cols-[2fr_1fr_1fr_1fr]">
        <div>
          <Logo />
          <p className="mt-4 max-w-sm text-sm leading-relaxed text-slate-500">
            Your AI writes the code. We attack it, fix it, and prove the fix worked before you ship.
          </p>
        </div>
        <div className="text-sm">
          <div className="mb-3 font-medium text-slate-300">Product</div>
          <div className="space-y-2 text-slate-500">
            <Link href="/signup" className="block hover:text-slate-300">Start scanning</Link>
            <a href="https://github.com/FounderMoiz/SlopToSecure" className="block hover:text-slate-300">Self-host it</a>
            <Link href="/attacks" className="block hover:text-slate-300">Attack Library</Link>
          </div>
        </div>
        <div className="text-sm">
          <div className="mb-3 font-medium text-slate-300">Learn</div>
          <div className="space-y-2 text-slate-500">
            <Link href="/attacks/prompt-injection" className="block hover:text-slate-300">Prompt injection</Link>
            <Link href="/attacks/supabase-rls" className="block hover:text-slate-300">Supabase RLS</Link>
            <Link href="/attacks/hardcoded-secrets" className="block hover:text-slate-300">Leaked API keys</Link>
          </div>
        </div>
        <div className="text-sm">
          <div className="mb-3 font-medium text-slate-300">Trust</div>
          <div className="space-y-2 text-slate-500">
            <p>Your code is never executed.</p>
            <p>Project files deleted after 24h.</p>
            <a href="https://github.com/FounderMoiz/SlopToSecure" className="block hover:text-slate-300">
              Open source on GitHub
            </a>
          </div>
        </div>
      </div>
      <div className="border-t border-white/5 py-5 text-center text-xs text-slate-600">© {new Date().getFullYear()} SlopToSecure · Open source under{" "}
        <a href="https://github.com/FounderMoiz/SlopToSecure/blob/main/LICENSE" className="underline hover:text-slate-400">AGPL-3.0</a>
      </div>
    </footer>
  );
}
