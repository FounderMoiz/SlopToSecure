export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8080";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface CtxLine {
  n: number;
  text: string;
  hit: boolean;
}

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  category: string;
  owasp: string;
  severity: Severity;
  cwe: string;
  file: string;
  line: number;
  snippet: string;
  context: CtxLine[];
  description: string;
  fix_hint: string;
  secure_example: string;
  fixed_line: string | null;
  auto_fixable: boolean;
}

export interface CategorySummary {
  name: string;
  owasp: string;
  count: number;
  worst: Severity | null;
}

export interface ScanView {
  id: string;
  status: "queued" | "running" | "completed" | "failed";
  source: string;
  created_at: string;
  error: string | null;
  stats: {
    files_scanned: number;
    lines_scanned: number;
    modules_run: number;
    signatures: number;
    checks_performed: number;
    packages_checked: number;
    languages: [string, number][];
    frameworks: string[];
    duration_ms: number;
  };
  counts: { critical: number; high: number; medium: number; low: number; info: number; total: number; auto_fixable: number };
  score: number;
  grade: string;
  categories: CategorySummary[];
  findings: Finding[];
}

export interface LogLine {
  seq: number;
  ts: string;
  level: "info" | "ok" | "warn" | "vuln" | "attack" | "error" | "done";
  msg: string;
}

async function asJson<T>(res: Response): Promise<T> {
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((body as { error?: string }).error ?? `Request failed (${res.status})`);
  return body as T;
}

export async function uploadZip(file: File): Promise<{ id: string }> {
  const fd = new FormData();
  fd.append("file", file);
  return asJson(await fetch(`${API_URL}/api/scans/upload`, { method: "POST", body: fd }));
}

export async function scanGithub(url: string): Promise<{ id: string }> {
  return asJson(
    await fetch(`${API_URL}/api/scans/github`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url }),
    }),
  );
}

export async function getScan(id: string): Promise<ScanView> {
  return asJson(await fetch(`${API_URL}/api/scans/${id}`, { cache: "no-store" }));
}

export async function getModules(): Promise<{ modules: { name: string; owasp: string; signatures: number }[]; signatures: number }> {
  return asJson(await fetch(`${API_URL}/api/modules`));
}

function saveBlob(blob: Blob, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

export async function downloadFixed(id: string, ids?: string[]): Promise<{ applied: number; skipped: number }> {
  const res = await fetch(`${API_URL}/api/scans/${id}/fix`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ids: ids ?? [] }),
  });
  if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as { error?: string }).error ?? "Fix failed");
  saveBlob(await res.blob(), `fixed-project-${id.slice(0, 8)}.zip`);
  return { applied: Number(res.headers.get("x-fixes-applied") ?? 0), skipped: Number(res.headers.get("x-fixes-skipped") ?? 0) };
}

export async function downloadReport(id: string, format: "html" | "json") {
  const res = await fetch(`${API_URL}/api/scans/${id}/report?format=${format}`);
  if (!res.ok) throw new Error("Report not available yet");
  saveBlob(await res.blob(), `security-report-${id.slice(0, 8)}.${format}`);
}

export const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEV_STYLE: Record<Severity, { badge: string; text: string; dot: string }> = {
  critical: { badge: "bg-red-500/15 text-red-300 ring-red-500/40", text: "text-red-400", dot: "bg-red-500" },
  high: { badge: "bg-orange-500/15 text-orange-300 ring-orange-500/40", text: "text-orange-400", dot: "bg-orange-500" },
  medium: { badge: "bg-amber-500/15 text-amber-200 ring-amber-500/40", text: "text-amber-300", dot: "bg-amber-400" },
  low: { badge: "bg-sky-500/15 text-sky-300 ring-sky-500/40", text: "text-sky-400", dot: "bg-sky-400" },
  info: { badge: "bg-slate-500/15 text-slate-300 ring-slate-500/40", text: "text-slate-400", dot: "bg-slate-400" },
};
