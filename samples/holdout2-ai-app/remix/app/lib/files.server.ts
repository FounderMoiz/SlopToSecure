import { readFile } from "node:fs/promises";
import { join } from "node:path";

export async function loadDoc(slug: string) {
  return readFile(join(process.cwd(), "docs", slug + ".md"), "utf8");
}

export function renderGreeting(name: string) {
  return "<h2>Welcome back, " + name + "</h2>";
}
