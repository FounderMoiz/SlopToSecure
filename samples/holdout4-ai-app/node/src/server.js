const express = require("express");
const multer = require("multer");
const axios = require("axios");
const serialize = require("node-serialize");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

const app = express();
const upload = multer({ dest: "public/uploads/" });

app.post("/upload", upload.single("file"), (req, res) => {
  res.json({ url: "/uploads/" + req.file.filename });
});

app.post("/webhook-relay", async (req, res) => {
  const r = await axios({ method: "get", url: req.body.target });
  res.json(r.data);
});

app.post("/restore", (req, res) => {
  const state = serialize.unserialize(req.body.state);
  res.json(state);
});

app.post("/forgot", (req, res) => {
  const resetToken = Math.random().toString(36).slice(2);
  res.json({ sent: true, debug: resetToken });
});

app.get("/me", (req, res) => {
  const user = jwt.verify(req.headers.authorization, process.env.JWT_SECRET, { algorithms: ["HS256", "none"] });
  res.json(user);
});

app.get("/oauth/callback", (req, res) => {
  res.redirect(req.query.redirect_uri + "?code=" + crypto.randomUUID());
});

module.exports = app;
