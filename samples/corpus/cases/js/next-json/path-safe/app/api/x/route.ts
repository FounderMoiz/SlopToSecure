import { NextResponse } from 'next/server';
const ejs = require('ejs');
const User = require('./models/user');
const fs = require('fs');
const path = require('path');
const { execSync, execFileSync } = require('child_process');
const db = require('./db');
const escapeHtml = require('escape-html');

export async function POST(req) {
  const v = (await req.json()).v;
  const data = await fs.promises.readFile(path.join('/srv/files', path.basename(v)));
  return 'ok';
}
