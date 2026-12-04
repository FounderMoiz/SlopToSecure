import { Router } from "express";
import { importFromUrl, thumbnail, safeThumbnail, profileHtml } from "../services/media";

const r = Router();

r.post("/import", async (req, res) => {
  const data = await importFromUrl(req.body.url);
  res.json({ size: data.length });
});

r.post("/thumb", async (req, res) => {
  await thumbnail(req.body.file);
  await safeThumbnail(req.body.file);
  res.json({ ok: true });
});

r.get("/bio", (req, res) => {
  const html = profileHtml(String(req.query.bio));
  res.send(html);
});

export default r;
