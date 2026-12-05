import { NextResponse } from 'next/server';
const ejs = require('ejs');
const User = require('./models/user');
const fs = require('fs');
const path = require('path');
const { execSync, execFileSync } = require('child_process');
const db = require('./db');
const escapeHtml = require('escape-html');

export async function POST(req) {
  const v = String((await req.formData()).get('v'));
  const rows = await db.query('SELECT * FROM t WHERE c = \'' + v + '\'');
  return 'ok';
}
