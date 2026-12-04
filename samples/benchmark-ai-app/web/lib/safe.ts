// Safe patterns: none of these lines should be reported.
import DOMPurify from "isomorphic-dompurify";
import path from "node:path";
import { execFile } from "node:child_process";
import { db } from "./db";

export async function getUser(id: string) {
  return db.query("SELECT id, email FROM users WHERE id = $1", [id]);
}

export function renderBio(bio: string) {
  return { __html: DOMPurify.sanitize(bio) };
}

const ALLOWED_HOSTS = new Set(["api.github.com", "api.stripe.com"]);
export async function fetchAllowed(raw: string) {
  const u = new URL(raw);
  if (!ALLOWED_HOSTS.has(u.hostname)) throw new Error("host not allowed");
  return fetch(u);
}

export function safeFile(name: string) {
  return path.join("/srv/uploads", path.basename(name));
}

export function thumbnail(file: string) {
  return execFile("convert", [path.basename(file), "out.png"]);
}

export const apiBase = process.env.NEXT_PUBLIC_API_URL;
export const isProd = process.env.NODE_ENV === "production";
