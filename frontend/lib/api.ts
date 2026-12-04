// Same-origin: Next.js rewrites (dev) or Caddy (production) route /api to the Rust engine.
export const API_URL = "";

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

export class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
  }
}

async function asJson<T>(res: Response): Promise<T> {
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError((body as { error?: string }).error ?? `Request failed (${res.status})`, res.status);
  return body as T;
}

// ── Accounts ──
export interface Plan {
  id: "free" | "pro" | "team";
  name: string;
  price_month: number;
  price_week: number;
  scans_per_month: number;
  scans_per_week: number;
  autofix: boolean;
  verified_fix: boolean;
  json_export: boolean;
  private_repos: boolean;
  scan_compare: boolean;
  history_days: number;
}
export type Billing = "week" | "month";
export interface User {
  id: number;
  email: string;
  name: string;
  avatar_url: string | null;
  plan: string;
  billing: Billing;
  github_linked: boolean;
  created_at: string;
}
export interface Me {
  user: User;
  plan: Plan;
  billing: Billing;
  scans_used: number;
  scan_limit: number;
}

const jsonPost = (url: string, body: unknown) =>
  fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

export const authApi = {
  me: async (): Promise<Me | null> => {
    const r = await fetch("/api/auth/me", { cache: "no-store" });
    return r.status === 401 ? null : asJson<Me>(r);
  },
  config: async (): Promise<{ github_login: boolean; google_login: boolean; plans: Plan[] }> => asJson(await fetch("/api/auth/config")),
  login: async (email: string, password: string): Promise<Me> => asJson(await jsonPost("/api/auth/login", { email, password })),
  signup: async (email: string, password: string, name: string): Promise<Me> => asJson(await jsonPost("/api/auth/signup", { email, password, name })),
  logout: async () => {
    await fetch("/api/auth/logout", { method: "POST" });
  },
  upgrade: async (plan: string, billing: Billing): Promise<{ message: string }> => asJson(await jsonPost("/api/billing/upgrade", { plan, billing })),
};

export interface ScanRow {
  id: string;
  source: string;
  status: string;
  score: number | null;
  grade: string | null;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
  created_at: string;
}

export async function listScans(): Promise<ScanRow[]> {
  return (await asJson<{ scans: ScanRow[] }>(await fetch("/api/scans", { cache: "no-store" }))).scans;
}

export async function deleteScan(id: string) {
  return asJson(await fetch(`/api/scans/${id}`, { method: "DELETE" }));
}

export async function uploadZip(file: File): Promise<{ id: string }> {
  const fd = new FormData();
  fd.append("file", file);
  return asJson(await fetch(`${API_URL}/api/scans/upload`, { method: "POST", body: fd }));
}

export async function scanGithub(url: string, token?: string): Promise<{ id: string }> {
  return asJson(
    await fetch(`${API_URL}/api/scans/github`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url, token: token || undefined }),
    }),
  );
}

export interface Brief {
  title: string;
  severity: Severity;
  file: string;
  line: number;
}
export interface Compare {
  previous: { id: string; created_at: string; score: number; grade: string } | null;
  score_before?: number;
  score_after?: number;
  new_issues?: Brief[];
  fixed?: Brief[];
}
export async function compareScan(id: string): Promise<Compare> {
  return asJson(await fetch(`/api/scans/${id}/compare`, { cache: "no-store" }));
}

export async function getScan(id: string): Promise<ScanView> {
  return asJson(await fetch(`${API_URL}/api/scans/${id}`, { cache: "no-store" }));
}

export async function getModules(): Promise<{ modules: { name: string; owasp: string; signatures: number }[]; signatures: number; languages: string[] }> {
  return asJson(await fetch(`${API_URL}/api/modules`));
}

function saveBlob(blob: Blob, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

export interface Verification {
  verified: number;
  still_present: number;
  new_issues: number;
  score_before: number;
  score_after: number;
  grade_after: string;
  remaining_total: number;
}
export async function downloadFixed(id: string, ids?: string[]): Promise<{ applied: number; skipped: number; verification: Verification | null }> {
  const res = await fetch(`${API_URL}/api/scans/${id}/fix`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ids: ids ?? [] }),
  });
  if (!res.ok) throw new ApiError(((await res.json().catch(() => ({}))) as { error?: string }).error ?? "Fix failed", res.status);
  saveBlob(await res.blob(), `fixed-project-${id.slice(0, 8)}.zip`);
  let verification: Verification | null = null;
  try {
    verification = JSON.parse(res.headers.get("x-fix-verification") ?? "null");
  } catch {}
  return { applied: Number(res.headers.get("x-fixes-applied") ?? 0), skipped: Number(res.headers.get("x-fixes-skipped") ?? 0), verification };
}

export async function downloadReport(id: string, format: "html" | "json") {
  const res = await fetch(`${API_URL}/api/scans/${id}/report?format=${format}`);
  if (!res.ok) throw new ApiError(((await res.json().catch(() => ({}))) as { error?: string }).error ?? "Report not available yet", res.status);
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

// ── Live URL scans (ownership-verified sites) ──
export interface Site {
  id: number;
  origin: string;
  token: string;
  verified: boolean;
}
export interface SitesResponse {
  sites: Site[];
  verify_file: string;
  verify_meta: string;
}
export const sitesApi = {
  list: async (): Promise<SitesResponse> => asJson(await fetch("/api/sites", { cache: "no-store" })),
  add: async (url: string): Promise<{ site: Site }> => asJson(await jsonPost("/api/sites", { url })),
  verify: async (id: number): Promise<{ verified: boolean }> => asJson(await fetch(`/api/sites/${id}/verify`, { method: "POST" })),
  remove: async (id: number) => asJson(await fetch(`/api/sites/${id}`, { method: "DELETE" })),
  scan: async (siteId: number): Promise<{ id: string }> => asJson(await jsonPost("/api/scans/url", { site_id: siteId })),
};
