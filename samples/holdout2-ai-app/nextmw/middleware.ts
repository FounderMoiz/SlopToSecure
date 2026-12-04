import { NextRequest, NextResponse } from "next/server";

export function middleware(req: NextRequest) {
  const to = req.nextUrl.searchParams.get("to");
  if (to) {
    return NextResponse.redirect(new URL(to, req.url));
  }
  return NextResponse.next();
}
