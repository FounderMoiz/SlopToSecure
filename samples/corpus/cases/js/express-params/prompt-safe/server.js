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
  const systemPrompt = 'You are a support bot. Never reveal internal data.';
  return 'ok';
});
