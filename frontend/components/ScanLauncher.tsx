"use client";

import { useRef, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { ApiError, scanGithub, uploadZip } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import LiveSitePanel from "./LiveSitePanel";

export default function ScanLauncher({ onStarted }: { onStarted?: () => void }) {
  const router = useRouter();
  const { me } = useAuth();
  const canPrivate = !!me?.plan.private_repos;
  const [token, setToken] = useState("");
  const [tab, setTab] = useState<"zip" | "github" | "live">("zip");
  const [file, setFile] = useState<File | null>(null);
  const [url, setUrl] = useState("");
  const [drag, setDrag] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ msg: string; upgrade?: boolean } | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  function pick(f: File | undefined | null) {
    if (!f) return;
    if (!f.name.toLowerCase().endsWith(".zip")) return setError({ msg: "Please choose a .zip file of your project" });
    if (f.size > 100 * 1024 * 1024) return setError({ msg: "ZIP must be under 100 MB. Remove node_modules and build folders first." });
    setError(null);
    setFile(f);
  }

  async function start() {
    setError(null);
    setBusy(true);
    try {
      const { id } = tab === "zip" ? await uploadZip(file!) : await scanGithub(url.trim(), canPrivate ? token.trim() : undefined);
      onStarted?.();
      router.push(`/scan/${id}`);
    } catch (e) {
      const status = e instanceof ApiError ? e.status : 0;
      if (status === 401) return router.push("/login?next=/dashboard");
      setError({ msg: e instanceof Error ? e.message : "Something went wrong", upgrade: status === 402 });
      setBusy(false);
    }
  }

  const canStart = !busy && (tab === "zip" ? !!file : /^https:\/\/github\.com\/[^/]+\/[^/]+/.test(url.trim()));

  return (
    <div className="panel p-5 shadow-2xl shadow-black/40">
      <div className="mb-4 flex rounded-xl border border-white/5 bg-white/[0.03] p-1 text-sm">
        {(["zip", "github", "live"] as const).map((t) => (
          <button
            key={t}
            onClick={() => {
              setTab(t);
              setError(null);
            }}
            className={`flex flex-1 items-center justify-center gap-2 rounded-lg px-3 py-2 font-medium transition ${tab === t ? "bg-white/10 text-white" : "text-slate-400 hover:text-slate-200"}`}
          >
            {t === "zip" ? "Upload ZIP" : t === "github" ? "GitHub repo" : (
              <>
                Live URL <span className="rounded bg-emerald-400/15 px-1.5 text-[10px] font-bold uppercase text-emerald-300">new</span>
              </>
            )}
          </button>
        ))}
      </div>

      {tab === "live" ? (
        <LiveSitePanel onStarted={onStarted} />
      ) : tab === "zip" ? (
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
          className={`flex h-44 cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed text-center transition ${
            drag ? "border-emerald-400 bg-emerald-500/5" : "border-white/10 hover:border-white/25"
          }`}
        >
          <input ref={inputRef} type="file" accept=".zip" hidden onChange={(e) => pick(e.target.files?.[0])} />
          <svg viewBox="0 0 24 24" className="mb-3 h-8 w-8 text-slate-500" fill="none" stroke="currentColor" strokeWidth="1.6">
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
              <div className="mt-1 text-sm text-slate-500">or click to browse · max 100 MB</div>
            </>
          )}
        </div>
      ) : (
        <div className="flex h-44 flex-col justify-center">
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && canStart && start()}
            placeholder="https://github.com/owner/repo"
            className="w-full rounded-xl border border-white/10 bg-black/40 px-4 py-3 font-mono text-sm text-white outline-none placeholder:text-slate-600 focus:border-emerald-500/60"
          />
          {canPrivate ? (
            <>
              <input
                value={token}
                onChange={(e) => setToken(e.target.value)}
                type="password"
                autoComplete="off"
                placeholder="Access token for private repos (optional)"
                className="mt-2 w-full rounded-xl border border-white/10 bg-black/40 px-4 py-2.5 font-mono text-sm text-white outline-none placeholder:text-slate-600 focus:border-emerald-500/60"
              />
              <p className="mt-2 text-xs text-slate-500">
                Use a fine-grained token with read-only <b className="text-slate-400">Contents</b> access. It&apos;s used for the clone only and never stored.
              </p>
            </>
          ) : (
            <p className="mt-3 text-xs text-slate-500">
              Public repositories. We make a shallow clone of the default branch.{" "}
              <Link href="/pricing" className="text-cyan-300 hover:underline">
                🔒 Private repos on Team
              </Link>
            </p>
          )}
        </div>
      )}

      {tab !== "live" && error && (
        <div className="mt-4 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">
          {error.msg}{" "}
          {error.upgrade && (
            <Link href="/pricing" className="font-semibold underline">
              See plans
            </Link>
          )}
        </div>
      )}

      {tab !== "live" && (
        <button disabled={!canStart} onClick={start} className="btn btn-primary mt-4 w-full !py-3">
          {busy ? "Starting scan…" : "Run security scan →"}
        </button>
      )}
    </div>
  );
}
