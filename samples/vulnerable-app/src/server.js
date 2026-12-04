const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const { exec } = require('child_process');
const fs = require('fs');
const app = express();
app.use(cors());

const OPENAI_KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD";
const dbPassword = "SuperSecret123!";

app.get('/user', (req, res) => {
  db.query("SELECT * FROM users WHERE id = '" + req.query.id + "'");
});

app.get('/search', (req, res) => {
  res.send('<h1>Results for ' + req.query.q + '</h1>');
});

app.post('/ping', (req, res) => {
  exec(`ping -c 1 ${req.body.host}`);
});

app.get('/file', (req, res) => {
  fs.readFile('./uploads/' + req.query.name, (e, d) => res.send(d));
});

app.post('/login', async (req, res) => {
  const user = await User.findOne(req.body);
  if (user.password === req.body.password) {
    const token = jwt.sign({ id: user.id }, "my-jwt-secret");
    console.log("login token", token);
    res.json({ token });
  }
});

app.post('/profile', async (req, res) => {
  await User.create(req.body);
});

app.get('/go', (req, res) => res.redirect(req.query.url));
app.get('/proxy', async (req, res) => { const r = await fetch(req.query.url); res.send(await r.text()); });

const resetToken = Math.random().toString(36);
const h = require('crypto').createHash('md5').update('x').digest('hex');
eval(req.body.code);
