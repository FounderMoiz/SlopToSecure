import type { APIRoute } from "astro";
import { readFile } from "node:fs/promises";

export const GET: APIRoute = async ({ url }) => {
  const file = url.searchParams.get("file") ?? "report.csv";
  const data = await readFile(`./exports/${file}`);
  return new Response(data);
};
