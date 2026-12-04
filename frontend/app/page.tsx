"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { getModules, scanGithub, uploadZip } from "@/lib/api";

type Mod = { name: string; owasp: string; signatures: number };

export default function Home() {
  const router = useRouter();
  const [tab, setTab] = useState<"zip" | "github">("zip");
  const [file, setFile] = useState<File | null>(null);
  const [url, setUrl] = useState("");
  const [drag, setDrag] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [mods, setMods] = useState<Mod[]>([]);
  const [sigs, setSigs] = useState<number | null>(null);
  const [apiDown, setApiDown] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    getModules()
      .then((m) => {
        setMods(m.modules);
        setSigs(m.signatures);
      })
      .catch(() => setApiDown(true));
  }, []);

  async function start() {
    setError(null);
    setBusy(true);
    try {
      const { id } = tab === "zip" ? await uploadZip(file!) : await scanGithub(url.trim());
      router.push(`/scan/${id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong");
      setBusy(false);
    }
  }

  function pick(f: File | undefined | null) {
    if (!f) return;
    if (!f.name.toLowerCase().endsWith(".zip")) {
      setError("Please choose a .zip file of your project");
      return;
    }
    if (f.size > 100 * 1024 * 1024) {
      setError("ZIP must be under 100 MB. Remove node_modules / build folders and try again.");
      return;
    }
    setError(null);
    setFile(f);
  }

  const canStart = !busy && (tab === "zip" ? !!file : /^https:\/\/github\.com\/[^/]+\/[^/]+/.test(url.trim()));

  return (
    <main>
      {/* Hero */}
      <section className="grid-bg border-b border-slate-800/80">
        <div className="mx-auto grid max-w-7xl gap-12 px-5 py-16 lg:grid-cols-[1.1fr_1fr] lg:py-24">
          <div className="flex flex-col justify-center">
            <span className="mb-5 w-fit rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
              Built for founders shipping with AI · Lovable · Bolt · v0 · Cursor
            </span>
            <h1 className="text-4xl font-semibold leading-tight tracking-tight text-white sm:text-5xl">
              Your AI wrote the code.
              <br />
              <span className="text-emerald-400">We attack it before hackers do.</span>
            </h1>
            <p className="mt-5 max-w-xl text-lg text-slate-400">
              Upload your project and SecureForge runs {mods.length || 21} attack modules: SQL injection, XSS, leaked API keys,
              open Supabase tables and vulnerable packages. You get each bug explained, auto-fixes applied and a report you can share.
            </p>
            <div className="mt-8 grid max-w-lg grid-cols-3 gap-4">
              {[
                [sigs ? String(sigs) : "200+", "attack signatures"],
                ["OWASP", "Top 10 coverage"],
                ["< 10s", "typical scan"],
              ].map(([v, l]) => (
                <div key={l} className="rounded-lg border border-slate-800 bg-slate-900/40 p-3">
                  <div className="text-xl font-semibold text-white">{v}</div>
                  <div className="text-xs text-slate-500">{l}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Scan box */}
          <div id="scan" className="scroll-mt-24 rounded-2xl border border-slate-800 bg-slate-950/80 p-6 shadow-2xl shadow-emerald-950/30">
            <div className="mb-5 flex rounded-lg border border-slate-800 bg-slate-900/60 p-1 text-sm">
              {(["zip", "github"] as const).map((t) => (
                <button
                  key={t}
                  onClick={() => {
                    setTab(t);
                    setError(null);
                  }}
                  className={`flex-1 rounded-md px-3 py-2 font-medium transition ${tab === t ? "bg-slate-800 text-white" : "text-slate-400 hover:text-slate-200"}`}
                >
                  {t === "zip" ? "Upload ZIP" : "GitHub repository"}
                </button>
              ))}
            </div>

            {tab === "zip" ? (
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDrag(true);
                }}
                onDragLeave={() => setDrag(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDrag(false);
                  pick(e.dataTransfer.files?.[0]);
                }}
                onClick={() => inputRef.current?.click()}
                className={`flex h-52 cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed text-center transition ${
                  drag ? "border-emerald-400 bg-emerald-500/5" : "border-slate-700 hover:border-slate-500"
                }`}
              >
                <input ref={inputRef} type="file" accept=".zip" hidden onChange={(e) => pick(e.target.files?.[0])} />
                <svg viewBox="0 0 24 24" className="mb-3 h-9 w-9 text-slate-500" fill="none" stroke="currentColor" strokeWidth="1.6">
                  <path d="M12 16V4m0 0l-4 4m4-4l4 4M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2" />
                </svg>
                {file ? (
                  <>
                    <div className="font-medium text-white">{file.name}</div>
                    <div className="text-sm text-slate-500">{(file.size / 1024 / 1024).toFixed(2)} MB · click to change</div>
                  </>
                ) : (
                  <>
                    <div className="font-medium text-slate-200">Drop your project .zip here</div>
                    <div className="mt-1 text-sm text-slate-500">or click to browse · max 100 MB · node_modules is skipped</div>
                  </>
                )}
              </div>
            ) : (
              <div className="flex h-52 flex-col justify-center">
                <label className="mb-2 text-sm text-slate-400">Public repository URL</label>
                <input
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && canStart && start()}
                  placeholder="https://github.com/owner/repo"
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 font-mono text-sm text-white outline-none placeholder:text-slate-600 focus:border-emerald-500"
                />
                <p className="mt-3 text-xs text-slate-500">We make a shallow clone of the default branch. Private repos are not supported yet.</p>
              </div>
            )}

            {error && <div className="mt-4 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">{error}</div>}
            {apiDown && (
              <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-200">
                Scan engine is offline. Start the Rust backend on port 8080.
              </div>
            )}

            <button
              disabled={!canStart}
              onClick={start}
              className="mt-5 flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 py-3 font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {busy ? "Starting scan…" : "Run security scan"}
            </button>
            <p className="mt-3 text-center text-xs text-slate-600">Code is processed in an isolated workspace and deleted after 2 hours.</p>
          </div>
        </div>
      </section>

      {/* How it works */}
      <section id="how" className="mx-auto max-w-7xl scroll-mt-16 px-5 py-20">
        <h2 className="text-2xl font-semibold text-white">How it works</h2>
        <div className="mt-8 grid gap-4 md:grid-cols-4">
          {[
            ["01", "Upload", "Drop a ZIP or paste a GitHub link. We index every source file, config and manifest."],
            ["02", "Attack", "21 attack modules fire hundreds of signatures. You watch every test live in the terminal."],
            ["03", "Fix", "Each bug is explained with the exact line. One click downloads your project with safe fixes applied."],
            ["04", "Report", "Download a shareable HTML/JSON report with your score, OWASP mapping and remediation steps."],
          ].map(([n, t, d]) => (
            <div key={n} className="rounded-xl border border-slate-800 bg-slate-900/30 p-5">
              <div className="font-mono text-sm text-emerald-400">{n}</div>
              <div className="mt-2 font-semibold text-white">{t}</div>
              <p className="mt-2 text-sm text-slate-400">{d}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Modules */}
      <section id="modules" className="border-t border-slate-800/80 bg-slate-950/50">
        <div className="mx-auto max-w-7xl scroll-mt-16 px-5 py-20">
          <h2 className="text-2xl font-semibold text-white">Attack modules</h2>
          <p className="mt-2 text-slate-400">Every scan runs all of them.</p>
          <div className="mt-8 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {mods.map((m) => (
              <div key={m.name} className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                <div>
                  <div className="font-medium text-slate-100">{m.name}</div>
                  <div className="mt-1 text-xs text-slate-500">{m.owasp}</div>
                </div>
                {m.signatures > 0 && <span className="shrink-0 rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-400">{m.signatures} sig</span>}
              </div>
            ))}
            {mods.length === 0 && <div className="text-sm text-slate-500">Start the backend to load the module list.</div>}
          </div>
        </div>
      </section>
    </main>
  );
}
