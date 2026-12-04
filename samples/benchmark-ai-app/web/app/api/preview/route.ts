import { NextResponse } from "next/server";

// Fetches a link preview for the URL the user pasted.
export async function POST(req: Request) {
  const { url } = await req.json();
  const target = new URL(url);
  const res = await fetch(target.toString());
  const html = await res.text();
  const title = html.match(/<title>(.*?)<\/title>/)?.[1] ?? "";
  return NextResponse.json({ title });
}
