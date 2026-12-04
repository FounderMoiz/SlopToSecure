import { sql } from "drizzle-orm";
import { db } from "./client";

export function rawSearch(column: string, value: string) {
  return db.execute(sql.raw(`SELECT * FROM users WHERE ${column} = '${value}'`));
}

export function updateUserRecord(id: string, patch: Record<string, unknown>) {
  return db.update(users).set(patch).where(eq(users.id, id));
}
