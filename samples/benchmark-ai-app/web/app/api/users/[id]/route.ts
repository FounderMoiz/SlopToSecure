import { NextRequest, NextResponse } from "next/server";
import { db } from "@/lib/db";

export async function GET(req: NextRequest, { params }: { params: { id: string } }) {
  const userId = params.id;
  const sort = req.nextUrl.searchParams.get("sort") ?? "created_at";
  const sql = `SELECT id, email, name FROM users WHERE id = ${userId} ORDER BY ${sort}`;
  const rows = await db.query(sql);
  return NextResponse.json(rows);
}

export async function DELETE(req: NextRequest, { params }: { params: { id: string } }) {
  await db.query("DELETE FROM users WHERE id = $1", [params.id]);
  return NextResponse.json({ ok: true });
}
