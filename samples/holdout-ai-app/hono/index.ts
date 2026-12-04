import { Hono } from "hono";
import { sql } from "./db";
import { spawnSync } from "node:child_process";
import fs from "node:fs/promises";

const app = new Hono();

app.get("/api/orders", async (c) => {
  const status = c.req.query("status");
  const rows = await sql.unsafe(`select * from orders where status = '${status}'`);
  return c.json(rows);
});

app.get("/api/avatar", async (c) => {
  const name = c.req.query("name") ?? "default.png";
  const data = await fs.readFile(`./avatars/${name}`);
  return c.body(data);
});

app.post("/api/zip", async (c) => {
  const body = await c.req.json();
  const out = spawnSync("sh", ["-c", `zip -r out.zip ${body.folder}`]);
  return c.text(out.stdout.toString());
});

app.post("/api/import", async (c) => {
  const { feedUrl } = await c.req.json();
  const resp = await fetch(feedUrl);
  return c.text(await resp.text());
});

export default app;
