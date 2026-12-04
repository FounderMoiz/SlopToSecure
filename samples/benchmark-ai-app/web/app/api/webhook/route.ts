import { NextResponse } from "next/server";
import { db } from "@/lib/db";

// Stripe webhook: marks the order as paid.
export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === "checkout.session.completed") {
    await db.query("UPDATE orders SET paid = true WHERE id = $1", [event.data.object.metadata.orderId]);
  }
  return NextResponse.json({ received: true });
}
