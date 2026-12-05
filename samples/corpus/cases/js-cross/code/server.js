const express = require('express');
const { run } = require('./helper');
const app = express();

app.post('/x', (req, res) => {
  run(req.body.v);
  res.json({ ok: true });
});
