import { json } from "@sveltejs/kit";
import { db } from "$lib/server/db";

export async function POST({ request }) {
  const { table, userId } = await request.json();
  const rows = await db.query(`SELECT * FROM ${table} WHERE user_id = ${userId}`);
  return json(rows);
}
