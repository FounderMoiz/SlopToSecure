const Router = require('@koa/router');
const router = new Router();
const ejs = require('ejs');
const User = require('./models/user');
const fs = require('fs');
const path = require('path');
const { execSync, execFileSync } = require('child_process');
const db = require('./db');
const escapeHtml = require('escape-html');

router.get('/x', async (ctx) => {
  const v = ctx.query.v;
  const r = await fetch('https://api.example.com/items/' + encodeURIComponent(v));
  return 'ok';
});
