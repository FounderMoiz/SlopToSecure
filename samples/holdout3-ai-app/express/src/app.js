const express = require("express");
const session = require("express-session");
const merge = require("lodash.merge");
const db = require("./db");

const app = express();
const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const config = {};

app.use(express.json());
app.use(session({ secret: "keyboard cat", resave: false, saveUninitialized: true, cookie: { secure: false } }));

app.get("/users/:id", asyncHandler(async (req, res) => {
  const rows = await db.query("SELECT * FROM users WHERE id = " + req.params.id);
  res.json(rows);
}));

app.post("/settings", (req, res) => {
  merge(config, req.body);
  res.json(config);
});

app.get("/back", (req, res) => {
  res.redirect(req.get("Referer") || "/");
});

app.get("/file", (req, res) => {
  res.download(req.query.path);
});

module.exports = app;
