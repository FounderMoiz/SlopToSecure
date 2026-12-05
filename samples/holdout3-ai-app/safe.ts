// Safe patterns: nothing here should be reported.
import { execFile } from "node:child_process";
import path from "node:path";

export async function getUser(db: any, id: string) {
  return db.query("SELECT id, name FROM users WHERE id = $1", [id]);
}

export function convert(format: "pdf" | "png") {
  return execFile("convert", ["data.csv", `data.${format}`]);
}

export function avatarPath(name: string) {
  return path.join("uploads", path.basename(name));
}

export const STRIPE_PUBLISHABLE_KEY = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;
