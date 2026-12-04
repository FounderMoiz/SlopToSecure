"use client";

import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { ApiError, sitesApi, type Site, type SitesResponse } from "@/lib/api";

function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      onClick={() => {
        navigator.clipboard.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      }}
      className="shrink-0 rounded-md bg-white/5 px-2 py-1 text-[11px] text-slate-300 hover:bg-white/10"
    >
      {done ? "Copied ✓" : "Copy"}
    </button>
  );
}

export default function LiveSitePanel({ onStarted }: { onStarted?: () => void }) {
  const router = useRouter();
  const [data, setData] = useState<SitesResponse | null>(null);
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<{ msg: string; upgrade?: boolean } | null>(null);
  const [open, setOpen] = useState<number | null>(null);

  const load = useCallback(() => sitesApi.list().then(setData).catch(() => {}), []);
  useEffect(() => {
    load();
  }, [load]);

  async function run(key: string, fn: () => Promise<unknown>) {
    setBusy(key);
    setError(null);
    try {
      await fn();
    } catch (e) {
      const status = e instanceof ApiError ? e.status : 0;
      if (status === 401) return router.push("/login?next=/dashboard");
      setError({ msg: e instanceof Error ? e.message : "Something went wrong", upgrade: status === 402 });
    } finally {
      setBusy(null);
    }
  }

  const meta = (s: Site) => `<meta name="${data?.verify_meta}" content="${s.token}" />`;

  return (
    <div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          run("add", async () => {
            const r = await sitesApi.add(url);
            setUrl("");
            setOpen(r.site.id);
            await load();
          });
        }}
        className="flex gap-2"
      >
        <input
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://your-app.com"
          className="min-w-0 flex-1 rounded-xl border border-white/10 bg-black/40 px-4 py-3 font-mono text-sm text-white outline-none placeholder:text-slate-600 focus:border-emerald-500/60"
        />
        <button disabled={!url.trim() || !!busy} className="btn btn-ghost shrink-0">
          {busy === "add" ? "Adding…" : "Add site"}
        </button>
      </form>
      <p className="mt-2 text-xs text-slate-500">
        We attack your live site like a hacker would (read-only): exposed .env/.git, keys in your JS bundle, open Supabase/Firebase data, CORS, cookies and
        headers. You must prove you own the site first.
      </p>

      <div className="mt-4 max-h-72 space-y-2 overflow-y-auto pr-1 scrollbar-thin">
        {data?.sites.length === 0 && <div className="rounded-xl border border-dashed border-white/10 p-4 text-center text-sm text-slate-500">No sites yet.</div>}
        {data?.sites.map((s) => (
          <div key={s.id} className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-3">
            <div className="flex items-center gap-3">
              <span className={`h-2 w-2 shrink-0 rounded-full ${s.verified ? "bg-emerald-400" : "bg-amber-300"}`} />
              <span className="min-w-0 flex-1 truncate font-mono text-sm text-slate-200">{s.origin}</span>
              {s.verified ? (
                <button
                  disabled={!!busy}
                  onClick={() =>
                    run(`scan${s.id}`, async () => {
                      const { id } = await sitesApi.scan(s.id);
                      onStarted?.();
                      router.push(`/scan/${id}`);
                    })
                  }
                  className="btn btn-primary !px-3 !py-1.5 text-xs"
                >
                  {busy === `scan${s.id}` ? "Starting…" : "Live scan →"}
                </button>
              ) : (
                <button onClick={() => setOpen(open === s.id ? null : s.id)} className="rounded-lg px-2 py-1 text-xs text-amber-200 hover:bg-white/5">
                  Verify ownership
                </button>
              )}
              <button
                onClick={() => run(`del${s.id}`, async () => {
                  await sitesApi.remove(s.id);
                  await load();
                })}
                className="text-xs text-slate-600 hover:text-rose-300"
                aria-label="Remove site"
              >
                ✕
              </button>
            </div>
            {!s.verified && open === s.id && data && (
              <div className="mt-3 space-y-3 border-t border-white/5 pt-3 text-xs text-slate-400">
                <div>
                  <div className="mb-1 font-medium text-slate-300">Option A: add this tag inside &lt;head&gt; of your home page</div>
                  <div className="flex items-center gap-2 rounded-lg bg-black/40 px-3 py-2 font-mono text-[11px] text-emerald-200">
                    <span className="min-w-0 flex-1 truncate">{meta(s)}</span>
                    <Copy text={meta(s)} />
                  </div>
                  <div className="mt-1 text-slate-500">Next.js: put it in app/layout.tsx → metadata.other, or directly in the &lt;head&gt;.</div>
                </div>
                <div>
                  <div className="mb-1 font-medium text-slate-300">
                    Option B: serve a file at <span className="font-mono">{data.verify_file}</span> containing only:
                  </div>
                  <div className="flex items-center gap-2 rounded-lg bg-black/40 px-3 py-2 font-mono text-[11px] text-emerald-200">
                    <span className="min-w-0 flex-1 truncate">{s.token}</span>
                    <Copy text={s.token} />
                  </div>
                  <div className="mt-1 text-slate-500">Next.js / Vite: public/.well-known/sloptosecure.txt</div>
                </div>
                <button
                  disabled={!!busy}
                  onClick={() =>
                    run(`ver${s.id}`, async () => {
                      await sitesApi.verify(s.id);
                      await load();
                    })
                  }
                  className="btn btn-primary w-full !py-2 text-xs"
                >
                  {busy === `ver${s.id}` ? "Checking your site…" : "I've deployed it, verify now"}
                </button>
              </div>
            )}
          </div>
        ))}
      </div>

      {error && (
        <div className="mt-3 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">
          {error.msg}{" "}
          {error.upgrade && (
            <Link href="/pricing" className="font-semibold underline">
              See plans
            </Link>
          )}
        </div>
      )}
    </div>
  );
}
