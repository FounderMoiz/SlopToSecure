const express = require('express');
const app = express();
const ejs = require('ejs');
const User = require('./models/user');
const fs = require('fs');
const path = require('path');
const { execSync, execFileSync } = require('child_process');
const db = require('./db');
const escapeHtml = require('escape-html');

app.get('/x/:v', async (req, res) => {
  const v = req.params.v;
  const data = await fs.promises.readFile(path.join('/srv/files', path.basename(v)));
  return 'ok';
});
