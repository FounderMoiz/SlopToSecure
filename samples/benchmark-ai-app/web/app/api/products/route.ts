import { NextRequest, NextResponse } from "next/server";
import { searchCatalog } from "@/lib/services/catalog";
import { findProductById, fetchJson } from "@/lib/repo";
import { auth } from "@/lib/auth";

export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams.get("q") ?? "";
  const products = await searchCatalog(q);
  const one = await findProductById(req.nextUrl.searchParams.get("id") ?? "");
  const rates = await fetchJson("https://api.exchangerate.host/latest");
  return NextResponse.json({ products, one, rates });
}

export async function POST(req: NextRequest) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  return NextResponse.json({ ok: true });
}
