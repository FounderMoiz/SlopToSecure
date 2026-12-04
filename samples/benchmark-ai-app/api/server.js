const express = require("express");
const cors = require("cors");
const path = require("path");
const { exec } = require("child_process");
const jwt = require("jsonwebtoken");
const User = require("./models/user");

const app = express();
app.use(express.json());
app.use(cors({ origin: true, credentials: true }));

app.get("/download", (req, res) => {
  const file = req.query.file;
  res.sendFile(path.join(__dirname, "uploads", file));
});

app.post("/convert", (req, res) => {
  const { filename } = req.body;
  exec(`convert ${filename} -resize 200x200 thumb.png`, (err) => res.json({ ok: !err }));
});

app.post("/login", async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  if (!user) return res.status(401).end();
  const token = jwt.sign({ id: user.id, role: user.role }, "acme-super-secret-2024");
  res.cookie("session", token);
  res.json({ token });
});

app.post("/users", async (req, res) => {
  const user = await User.create(req.body);
  res.json(user);
});

app.get("/greet", (req, res) => {
  const name = req.query.name;
  res.send("<h1>Hello " + name + "</h1>");
});

app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(4000);
