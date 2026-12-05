const ejs = require('ejs');
const User = require('./models/user');
const fs = require('fs');
const path = require('path');
const { execSync, execFileSync } = require('child_process');
const db = require('./db');
const escapeHtml = require('escape-html');

function run(v) {
  const rows = await db.query('SELECT * FROM t WHERE c = \'' + v + '\'');
  return true;
}

module.exports = { run };
