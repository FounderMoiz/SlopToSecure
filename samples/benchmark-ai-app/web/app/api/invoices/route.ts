import fs from "node:fs/promises";
import { NextRequest, NextResponse } from "next/server";
import { downloadInvoice } from "@/lib/services/catalog";
import { invoicePath } from "@/lib/repo";

export async function GET(req: NextRequest) {
  const name = req.nextUrl.searchParams.get("file") ?? "";
  const body = await downloadInvoice(name);
  const p = invoicePath(name);
  const raw = await fs.readFile(p);
  return new NextResponse(body + raw.length);
}
