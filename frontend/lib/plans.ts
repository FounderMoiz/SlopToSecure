// Marketing copy for the plans. Limits and prices mirror PLANS in backend/src/auth.rs.
import type { Billing } from "./api";

export interface PlanCopy {
  id: "free" | "pro" | "team";
  name: string;
  tagline: string;
  price: Record<Billing, number>;
  scans: Record<Billing, number>;
  /** The plan's signature feature. */
  star: { title: string; body: string } | null;
  features: string[];
  missing?: string[];
  highlight?: boolean;
}

export const PLAN_COPY: PlanCopy[] = [
  {
    id: "free",
    name: "Free",
    tagline: "Find the security bugs in your AI-built app",
    price: { week: 0, month: 0 },
    scans: { week: 5, month: 5 },
    star: null,
    features: ["All 25 attack modules + data-flow tracing", "Live CVE database for your packages", "Live website scan (verified sites)", "Every bug explained, with a secure example", "Shareable HTML report", "7-day scan history"],
    missing: ["Auto-fix", "Fix verification"],
  },
  {
    id: "pro",
    name: "Pro",
    tagline: "For founders who ship every week",
    price: { week: 6, month: 19 },
    scans: { week: 40, month: 150 },
    star: {
      title: "Verified Auto-Fix",
      body: "One click applies the fixes, then we attack the patched code again with all 25 modules to prove each fix worked.",
    },
    features: ["Fixed project ZIP + change log", "Before → after security score", "JSON export for CI", "1-year scan history"],
    highlight: true,
  },
  {
    id: "team",
    name: "Team",
    tagline: "For agencies & teams shipping client apps",
    price: { week: 18, month: 59 },
    scans: { week: 150, month: 600 },
    star: {
      title: "Private repos + Regression Radar",
      body: "Scan private GitHub repos, and every scan is compared with the last one: what's newly broken, what got fixed.",
    },
    features: ["Everything in Pro", "Private GitHub repositories", "Scan-to-scan comparison", "Priority support"],
  },
];

export const periodLabel = (b: Billing) => (b === "week" ? "week" : "month");
