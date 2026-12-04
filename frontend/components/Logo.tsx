export default function Logo({ className = "" }: { className?: string }) {
  return (
    <span className={`flex items-center gap-2.5 font-semibold tracking-tight ${className}`}>
      <span className="relative grid h-8 w-8 place-items-center rounded-[10px] bg-gradient-to-br from-rose-400 via-emerald-400 to-cyan-400 p-[1.5px] shadow-lg shadow-emerald-500/20">
        <span className="grid h-full w-full place-items-center rounded-[9px] bg-[#07090e]">
          <svg viewBox="0 0 24 24" className="h-[18px] w-[18px]" fill="none" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <defs>
              <linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
                <stop offset="0" stopColor="#fb7185" />
                <stop offset=".55" stopColor="#34d399" />
                <stop offset="1" stopColor="#22d3ee" />
              </linearGradient>
            </defs>
            <path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z" stroke="url(#lg)" />
            <path d="M8.8 12.2l2.2 2.2 4.2-4.4" stroke="#34d399" />
          </svg>
        </span>
      </span>
      <span className="text-[17px] text-white">
        <span className="text-slate-400">Slop</span>
        <span className="text-slate-500">To</span>
        <span className="text-white">Secure</span>
      </span>
    </span>
  );
}
