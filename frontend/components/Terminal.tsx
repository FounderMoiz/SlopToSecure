"use client";

import { useEffect, useRef, useState } from "react";
import { API_URL, type LogLine } from "@/lib/api";

const LEVEL_STYLE: Record<LogLine["level"], string> = {
  info: "text-slate-400",
  ok: "text-emerald-400",
  warn: "text-amber-300",
  vuln: "text-red-400",
  attack: "text-cyan-300 font-semibold",
  error: "text-red-500 font-semibold",
  done: "text-emerald-300",
};

const LEVEL_TAG: Record<LogLine["level"], string> = {
  info: "INFO ",
  ok: " OK  ",
  warn: "WARN ",
  vuln: "VULN ",
  attack: "ATTCK",
  error: "ERROR",
  done: "DONE ",
};

export default function Terminal({ scanId, onDone }: { scanId: string; onDone: () => void }) {
  const [lines, setLines] = useState<LogLine[]>([]);
  const [open, setOpen] = useState(true);
  const [tall, setTall] = useState(false);
  const [live, setLive] = useState(true);
  const boxRef = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  const doneRef = useRef(onDone);
  doneRef.current = onDone;

  useEffect(() => {
    setLines([]);
    const seen = new Set<number>();
    const es = new EventSource(`${API_URL}/api/scans/${scanId}/events`);
    es.onmessage = (ev) => {
      const line = JSON.parse(ev.data) as LogLine;
      if (seen.has(line.seq)) return;
      seen.add(line.seq);
      if (line.level === "done") {
        es.close();
        setLive(false);
        doneRef.current();
      }
      setLines((prev) => [...prev, line]);
    };
    es.onerror = () => {
      // The browser retries automatically; seq de-duplication prevents repeats.
    };
    return () => es.close();
  }, [scanId]);

  useEffect(() => {
    const el = boxRef.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [lines, open, tall]);

  const modules = lines.filter((l) => l.level === "attack").length;
  const totalMatch = [...lines].reverse().find((l) => l.level === "attack")?.msg.match(/\[\d+\/(\d+)\]/);
  const totalModules = totalMatch ? totalMatch[1] : "25";
  const vulns = lines.filter((l) => l.level === "vuln" && l.msg.includes("✗")).length;

  return (
    <div className="fixed inset-x-0 bottom-0 z-40 border-t border-slate-700/80 bg-[#05070b] shadow-[0_-10px_40px_rgba(0,0,0,0.6)]">
      <div className="flex h-10 items-center justify-between border-b border-slate-800 px-4 text-xs">
        <div className="flex items-center gap-3">
          <div className="flex gap-1.5">
            <span className="h-3 w-3 rounded-full bg-red-500/80" />
            <span className="h-3 w-3 rounded-full bg-amber-400/80" />
            <span className="h-3 w-3 rounded-full bg-emerald-500/80" />
          </div>
          <span className="font-mono text-slate-300">sloptosecure@scanner:~$ attack --all</span>
          {live ? (
            <span className="flex items-center gap-1.5 rounded bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" /> LIVE
            </span>
          ) : (
            <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-400">FINISHED</span>
          )}
        </div>
        <div className="flex items-center gap-4 font-mono text-slate-400">
          <span>
            modules <b className="text-cyan-300">{modules}</b>/{totalModules}
          </span>
          <span>
            vulns <b className="text-red-400">{vulns}</b>
          </span>
          <span className="hidden sm:inline">
            lines <b className="text-slate-200">{lines.length}</b>
          </span>
          <button onClick={() => setTall((t) => !t)} className="rounded px-2 py-0.5 hover:bg-slate-800" title="Resize">
            {tall ? "▾ smaller" : "▴ bigger"}
          </button>
          <button onClick={() => setOpen((o) => !o)} className="rounded px-2 py-0.5 hover:bg-slate-800">
            {open ? "hide" : "show"}
          </button>
        </div>
      </div>
      {open && (
        <div
          ref={boxRef}
          onScroll={(e) => {
            const el = e.currentTarget;
            stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
          }}
          className={`scrollbar-thin overflow-y-auto px-4 py-3 font-mono text-[12.5px] leading-[1.6] ${tall ? "h-[60vh]" : "h-64"}`}
        >
          {lines.map((l) => (
            <div key={l.seq} className="flex gap-3 whitespace-pre-wrap break-all">
              <span className="shrink-0 select-none text-slate-600">{l.ts}</span>
              <span className={`shrink-0 select-none ${LEVEL_STYLE[l.level]} opacity-70`}>{LEVEL_TAG[l.level]}</span>
              <span className={LEVEL_STYLE[l.level]}>{l.level === "done" ? `Scan ${l.msg}.` : l.msg}</span>
            </div>
          ))}
          {live && (
            <div className="text-emerald-400">
              <span className="cursor-blink">█</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
