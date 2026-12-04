import Link from "next/link";
import Logo from "./Logo";

export default function Footer() {
  return (
    <footer className="border-t border-white/5 bg-[#05070b]">
      <div className="mx-auto grid max-w-7xl gap-8 px-5 py-12 md:grid-cols-4">
        <div className="md:col-span-2">
          <Logo />
          <p className="mt-3 max-w-sm text-sm text-slate-500">
            Security testing for apps built with AI. Find leaked keys, injection bugs and open databases before attackers do.
          </p>
        </div>
        <div className="text-sm">
          <div className="mb-3 font-medium text-slate-300">Product</div>
          <div className="space-y-2 text-slate-500">
            <Link href="/signup" className="block hover:text-slate-300">Start scanning</Link>
            <Link href="/pricing" className="block hover:text-slate-300">Pricing</Link>
            <Link href="/attacks" className="block hover:text-slate-300">Attack Library</Link>
          </div>
        </div>
        <div className="text-sm">
          <div className="mb-3 font-medium text-slate-300">Trust</div>
          <div className="space-y-2 text-slate-500">
            <p>Your code is never executed.</p>
            <p>Project files are deleted after 24 hours.</p>
            <a href="https://github.com/FounderMoiz/SlopToSecure" className="block hover:text-slate-300">GitHub</a>
          </div>
        </div>
      </div>
      <div className="border-t border-white/5 py-5 text-center text-xs text-slate-600">© {new Date().getFullYear()} SecureForge</div>
    </footer>
  );
}
