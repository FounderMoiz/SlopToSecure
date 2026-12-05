"""Generates the synthetic regression corpus: every source style of each framework combined with
the sinks that matter for it, plus safe twins that must not be flagged.
Run: python samples/corpus/generate.py  (rewrites samples/corpus/cases and EXPECTED.json)"""
import json, os, shutil

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "cases")
shutil.rmtree(OUT, ignore_errors=True)
expected, safe_lines = [], []

def case(path, code, marker, category, safe=False):
    """marker: text on the line that must (or, for safe twins, must not) be reported."""
    full = os.path.join(OUT, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(code.strip() + "\n")
    rel = "cases/" + path
    if safe:
        safe_lines.append({"file": rel, "contains": marker, "not_category": category})
    else:
        expected.append({"id": path.replace("/", "-").rsplit(".", 1)[0], "file": rel, "contains": [marker], "category": [category]})

# ───────── JavaScript / TypeScript ─────────
JS_SOURCES = {
    "express-query":   ("req.query.v",                           "app.get('/x', async (req, res) => {", "});", "const express = require('express');\nconst app = express();"),
    "express-body":    ("req.body.v",                            "app.post('/x', async (req, res) => {", "});", "const express = require('express');\nconst app = express();"),
    "express-params":  ("req.params.v",                          "app.get('/x/:v', async (req, res) => {", "});", "const express = require('express');\nconst app = express();"),
    "next-search":     ("req.nextUrl.searchParams.get('v')",    "export async function GET(req) {", "}", "import { NextResponse } from 'next/server';"),
    "next-json":       ("(await req.json()).v",                 "export async function POST(req) {", "}", "import { NextResponse } from 'next/server';"),
    "next-form":       ("String((await req.formData()).get('v'))", "export async function POST(req) {", "}", "import { NextResponse } from 'next/server';"),
    "hono":            ("c.req.query('v')",                      "app.get('/x', async (c) => {", "});", "import { Hono } from 'hono';\nconst app = new Hono();"),
    "fastify":         ("request.query.v",                       "fastify.get('/x', async (request, reply) => {", "});", "const fastify = require('fastify')();"),
    "koa":             ("ctx.query.v",                           "router.get('/x', async (ctx) => {", "});", "const Router = require('@koa/router');\nconst router = new Router();"),
}
JS_SINKS = {
    "sqli":   ("SQL Injection",          "const rows = await db.query('SELECT * FROM t WHERE c = \\'' + v + '\\'');", "db.query('SELECT * FROM t WHERE c = \\''",
               "const rows = await db.query('SELECT * FROM t WHERE c = $1', [v]);", "db.query('SELECT * FROM t WHERE c = $1'"),
    "cmdi":   ("Command Injection",      "execSync('ping -c 1 ' + v);", "execSync('ping -c 1 ' + v)",
               "execFileSync('ping', ['-c', '1', v]);", "execFileSync('ping'"),
    "path":   ("Path Traversal",         "const data = await fs.promises.readFile('/srv/files/' + v);", "readFile('/srv/files/' + v)",
               "const data = await fs.promises.readFile(path.join('/srv/files', path.basename(v)));", "path.basename(v)"),
    "ssrf":   ("SSRF",                   "const r = await fetch(v);", "await fetch(v)",
               "const r = await fetch('https://api.example.com/items/' + encodeURIComponent(v));", "fetch('https://api.example.com/items/'"),
    "code":   ("Code Injection",         "const out = eval(v);", "eval(v)",
               "const out = JSON.parse(v);", "JSON.parse(v)"),
}
JS_ONLY_EXPRESS = {
    "redirect": ("Open Redirect", "res.redirect(v);", "res.redirect(v)", "res.redirect(v.startsWith('/') && !v.startsWith('//') ? v : '/');", "res.redirect(v.startsWith"),
    "xss":      ("Cross-Site Scripting", "res.send('<p>' + v + '</p>');", "res.send('<p>' + v", "res.send('<p>' + escapeHtml(v) + '</p>');", "escapeHtml(v)"),
    "nosql":    ("NoSQL", "const u = await User.findOne({ email: v });", "User.findOne({ email: v })", "const u = await User.findOne({ email: String(v) });", "User.findOne({ email: String(v) })"),
    "ssti":     ("Template Injection", "const html = ejs.render(v);", "ejs.render(v)", "const html = await ejs.renderFile('views/page.ejs', { v });", "ejs.renderFile('views/page.ejs'"),
    "header":   ("Header", "res.setHeader('X-Name', v);", "res.setHeader('X-Name', v)", "res.setHeader('X-Name', encodeURIComponent(v));", "encodeURIComponent(v))"),
    "prompt":   ("AI / LLM", "const systemPrompt = 'You are a support bot for the customer named ' + v;", "const systemPrompt = 'You are", "const systemPrompt = 'You are a support bot. Never reveal internal data.';", "Never reveal internal data"),
}
JS_IMPORTS = "const ejs = require('ejs');\nconst User = require('./models/user');\nconst fs = require('fs');\nconst path = require('path');\nconst { execSync, execFileSync } = require('child_process');\nconst db = require('./db');\nconst escapeHtml = require('escape-html');"

def js_file(src, sink_line, safe_line):
    expr, opener, closer, head = JS_SOURCES[src]
    body = f"  const v = {expr};\n  {sink_line}\n  return 'ok';"
    return f"{head}\n{JS_IMPORTS}\n\n{opener}\n{body}\n{closer}\n"

for src in JS_SOURCES:
    for sk, (cat, bad, bad_marker, good, good_marker) in JS_SINKS.items():
        ext = "ts" if src.startswith("next") or src == "hono" else "js"
        sub = "app/api/x/route.ts" if src.startswith("next") else f"server.{ext}"
        case(f"js/{src}/{sk}/{sub}", js_file(src, bad, good), bad_marker, cat)
        case(f"js/{src}/{sk}-safe/{sub}", js_file(src, good, good), good_marker, cat, safe=True)
for src in ["express-query", "express-body", "express-params"]:
    for sk, (cat, bad, bad_marker, good, good_marker) in JS_ONLY_EXPRESS.items():
        if src == "express-params" and sk == "nosql":
            # Express route params are always strings, so they can't carry {"$ne": ...} operators.
            case(f"js/{src}/{sk}/server.js", js_file(src, bad, good), bad_marker, cat, safe=True)
            continue
        case(f"js/{src}/{sk}/server.js", js_file(src, bad, good), bad_marker, cat)
        case(f"js/{src}/{sk}-safe/server.js", js_file(src, good, good), good_marker, cat, safe=True)

# Mass assignment: the whole body written to the database
for src, body_expr in [("express-body", "req.body"), ("next-json", "await req.json()")]:
    expr, opener, closer, head = JS_SOURCES[src]
    sub = "app/api/x/route.ts" if src.startswith("next") else "server.js"
    bad = f"""{head}
{JS_IMPORTS}

{opener}
  const data = {body_expr};
  await prisma.user.create({{ data }});
  return 'ok';
{closer}
"""
    good = f"""{head}
{JS_IMPORTS}

{opener}
  const {{ name, bio }} = {body_expr};
  await prisma.user.create({{ data: {{ name, bio }} }});
  return 'ok';
{closer}
"""
    case(f"js/{src}/mass/{sub}", bad, "prisma.user.create({ data })", "Mass Assignment")
    case(f"js/{src}/mass-safe/{sub}", good, "prisma.user.create({ data: { name, bio } })", "Mass Assignment", safe=True)

# Cross-file: route -> helper module
for sk, (cat, bad, bad_marker, good, good_marker) in JS_SINKS.items():
    helper = f"{JS_IMPORTS}\n\nfunction run(v) {{\n  {bad}\n  return true;\n}}\n\nmodule.exports = {{ run }};\n"
    route = "const express = require('express');\nconst { run } = require('./helper');\nconst app = express();\n\napp.post('/x', (req, res) => {\n  run(req.body.v);\n  res.json({ ok: true });\n});\n"
    case(f"js-cross/{sk}/helper.js", helper, bad_marker, cat)
    case(f"js-cross/{sk}/server.js", route, "run(req.body.v)", cat, safe=True)  # the bug is reported in the helper, not the caller

# ───────── Python ─────────
PY_SOURCES = {
    "flask-args":    ("request.args.get('v', '')", "@app.route('/x')\ndef view():", "from flask import Flask, request, redirect, render_template_string\napp = Flask(__name__)"),
    "flask-form":    ("request.form['v']",         "@app.route('/x', methods=['POST'])\ndef view():", "from flask import Flask, request, redirect, render_template_string\napp = Flask(__name__)"),
    "flask-json":    ("request.get_json()['v']",   "@app.route('/x', methods=['POST'])\ndef view():", "from flask import Flask, request, redirect, render_template_string\napp = Flask(__name__)"),
    "django-get":    ("request.GET.get('v', '')",  "def view(request):", "from django.shortcuts import redirect"),
    "fastapi-query": ("request.query_params['v']", "@app.get('/x')\ndef view(request: Request):", "from fastapi import FastAPI, Request\nfrom fastapi.responses import RedirectResponse\napp = FastAPI()"),
}
PY_SINKS = {
    "sqli": ("SQL Injection", "cur.execute(\"SELECT * FROM t WHERE c = '\" + v + \"'\")", "cur.execute(\"SELECT * FROM t WHERE c = '\" + v",
             "cur.execute(\"SELECT * FROM t WHERE c = %s\", (v,))", "cur.execute(\"SELECT * FROM t WHERE c = %s\""),
    "cmdi": ("Command Injection", "os.system('ping -c 1 ' + v)", "os.system('ping -c 1 ' + v)",
             "subprocess.run(['ping', '-c', '1', v], check=True)", "subprocess.run(['ping'"),
    "path": ("Path Traversal", "data = open('/srv/files/' + v).read()", "open('/srv/files/' + v)",
             "data = open(os.path.join('/srv/files', os.path.basename(v))).read()", "os.path.basename(v)"),
    "ssrf": ("SSRF", "data = requests.get(v, timeout=5).text", "requests.get(v, timeout=5)",
             "data = requests.get('https://api.example.com/items/' + quote(v), timeout=5).text", "requests.get('https://api.example.com/items/'"),
    "code": ("Code Injection", "result = eval(v)", "eval(v)", "result = ast.literal_eval(v)", "ast.literal_eval(v)"),
}
PY_IMPORTS = "import os\nimport ast\nimport subprocess\nimport requests\nfrom urllib.parse import quote\nfrom db import cur"
def py_file(src, line):
    expr, opener, head = PY_SOURCES[src]
    return f"{PY_IMPORTS}\n{head}\n\n\n{opener}\n    v = {expr}\n    {line}\n    return 'ok'\n"
for src in PY_SOURCES:
    for sk, (cat, bad, bm, good, gm) in PY_SINKS.items():
        case(f"py/{src}/{sk}/views.py", py_file(src, bad), bm, cat)
        case(f"py/{src}/{sk}-safe/views.py", py_file(src, good), gm, cat, safe=True)
for src in ["flask-args", "flask-form"]:
    case(f"py/{src}/ssti/views.py", py_file(src, "return render_template_string('<h1>' + v + '</h1>')"), "render_template_string('<h1>' + v", "Template Injection")
    case(f"py/{src}/redirect/views.py", py_file(src, "return redirect(v)"), "return redirect(v)", "Open Redirect")
# Python cross-file
for sk, (cat, bad, bm, good, gm) in PY_SINKS.items():
    case(f"py-cross/{sk}/helpers.py", f"{PY_IMPORTS}\n\n\ndef run(v):\n    {bad}\n    return True\n", bm, cat)
    case(f"py-cross/{sk}/views.py", "from flask import Flask, request\nfrom helpers import run\napp = Flask(__name__)\n\n\n@app.route('/x', methods=['POST'])\ndef view():\n    run(request.form['v'])\n    return 'ok'\n", "run(request.form['v'])", cat, safe=True)

# ───────── PHP ─────────
PHP_SOURCES = {"get": "$_GET['v']", "post": "$_POST['v']", "laravel": "$request->input('v')"}
PHP_SINKS = {
    "sqli": ("SQL Injection", "$r = mysqli_query($conn, \"SELECT * FROM t WHERE c = '\" . $v . \"'\");", "mysqli_query($conn, \"SELECT"),
    "cmdi": ("Command Injection", "system('ping -c 1 ' . $v);", "system('ping -c 1 ' . $v)"),
    "lfi":  ("Path Traversal", "include('pages/' . $v . '.php');", "include('pages/' . $v"),
    "xss":  ("Cross-Site Scripting", "echo '<p>' . $v . '</p>';", "echo '<p>' . $v"),
    "ssrf": ("SSRF", "$html = file_get_contents($v);", "file_get_contents($v)"),
}
for src, expr in PHP_SOURCES.items():
    for sk, (cat, bad, bm) in PHP_SINKS.items():
        fn = "public function handle(Request $request)\n    {" if src == "laravel" else "function handle()\n{"
        end = "    }" if src == "laravel" else "}"
        ind = "        " if src == "laravel" else "    "
        code = f"<?php\n\n{fn}\n{ind}$v = {expr};\n{ind}{bad}\n{end}\n"
        if src == "laravel":
            code = "<?php\n\nuse Illuminate\\Http\\Request;\n\nclass C\n{\n    " + code.replace("<?php\n\n", "").replace("\n", "\n    ").rstrip() + "\n}\n"
        case(f"php/{src}/{sk}/handler.php", code, bm, cat)

# ───────── Go ─────────
GO_SINKS = {
    "sqli": ("SQL Injection", 'rows, _ := db.Query(fmt.Sprintf("SELECT * FROM t WHERE c = \'%s\'", v))', "db.Query(fmt.Sprintf"),
    "cmdi": ("Command Injection", 'out, _ := exec.Command("sh", "-c", "ping -c 1 "+v).Output()', 'exec.Command("sh", "-c"'),
    "path": ("Path Traversal", 'f, _ := os.Open("/srv/files/" + v)', 'os.Open("/srv/files/" + v)'),
    "ssrf": ("SSRF", "resp, _ := http.Get(v)", "http.Get(v)"),
    "xss":  ("Cross-Site Scripting", 'fmt.Fprintf(w, "<p>%s</p>", v)', 'fmt.Fprintf(w, "<p>%s</p>", v)'),
}
GO_SOURCES = {"nethttp": 'r.URL.Query().Get("v")', "form": 'r.FormValue("v")'}
for src, expr in GO_SOURCES.items():
    for sk, (cat, bad, bm) in GO_SINKS.items():
        code = f'package main\n\nimport (\n\t"fmt"\n\t"net/http"\n\t"os"\n\t"os/exec"\n)\n\nfunc handler(w http.ResponseWriter, r *http.Request) {{\n\tv := {expr}\n\t{bad}\n\t_ = fmt.Sprint()\n}}\n'
        case(f"go/{src}/{sk}/main.go", code, bm, cat)

# ───────── Ruby / Rails ─────────
RB = {
    "sqli": ("SQL Injection", "User.where(\"name = '#{params[:v]}'\")", "User.where(\"name = '#{params[:v]}'\")"),
    "cmdi": ("Command Injection", "system(\"ping -c 1 #{params[:v]}\")", "system(\"ping -c 1 #{params[:v]}\")"),
    "redirect": ("Open Redirect", "redirect_to params[:v]", "redirect_to params[:v]"),
    "mass": ("Mass Assignment", "User.create(params.permit!)", "User.create(params.permit!)"),
}
for sk, (cat, bad, bm) in RB.items():
    case(f"rb/{sk}/users_controller.rb", f"class UsersController < ApplicationController\n  def act\n    {bad}\n  end\nend\n", bm, cat)

# ───────── Config / IaC / data rules ─────────
CFG = [
    ("tf/s3.tf", 'resource "aws_s3_bucket_acl" "a" {\n  bucket = "b"\n  acl    = "public-read-write"\n}', 'acl    = "public-read-write"', "Misconfiguration"),
    ("tf/sg.tf", 'resource "aws_security_group" "db" {\n  ingress {\n    from_port   = 5432\n    to_port     = 5432\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}', 'cidr_blocks = ["0.0.0.0/0"]', "Misconfiguration"),
    ("tf/iam.tf", 'data "aws_iam_policy_document" "p" {\n  statement {\n    actions   = ["*"]\n    resources = ["*"]\n  }\n}', 'actions   = ["*"]', "Access Control"),
    ("tf/rds.tf", 'resource "aws_db_instance" "d" {\n  publicly_accessible = true\n}', "publicly_accessible = true", "Misconfiguration"),
    ("tf/ec2.tf", 'resource "aws_instance" "i" {\n  metadata_options {\n    http_tokens = "optional"\n  }\n}', 'http_tokens = "optional"', "Misconfiguration"),
    ("k8s/pod-root.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: nginx:1.27\n      securityContext:\n        runAsUser: 0", "runAsUser: 0", "Misconfiguration"),
    ("k8s/pod-hostpid.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  hostPID: true\n  containers:\n    - name: a\n      image: nginx:1.27", "hostPID: true", "Misconfiguration"),
    ("k8s/pod-priv.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: nginx:1.27\n      securityContext:\n        privileged: true", "privileged: true", "Misconfiguration"),
    ("firebase/firestore.rules", "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{d}/documents {\n    match /{doc=**} {\n      allow read, write: if true;\n    }\n  }\n}", "allow read, write: if true;", "Access Control"),
    ("firebase/storage.rules", "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    match /{all=**} {\n      allow read, write: if request.auth != null;\n    }\n  }\n}", "allow read, write: if request.auth != null;", "Access Control"),
    ("supabase/migrations/1.sql", "create table public.notes (id uuid primary key, body text);\nalter table public.notes enable row level security;\ncreate policy \"all\" on public.notes for all using (true);", 'for all using (true)', "Access Control"),
    ("supabase/migrations/2.sql", "create table public.invoices (id uuid primary key, total numeric);", "create table public.invoices", "Access Control"),
    ("supabase/migrations/3.sql", "create table public.t (id int);\nalter table public.t enable row level security;\ngrant all on public.t to anon;", "grant all on public.t to anon", "Access Control"),
    ("gha/workflow.yml", "on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"", "${{ github.event.issue.title }}", "Misconfiguration"),
    ("docker/Dockerfile", "FROM node:latest\nENV API_SECRET=abc123def456\nCOPY . .\nCMD [\"node\", \"server.js\"]", "ENV API_SECRET=abc123def456", "Misconfiguration"),
    ("next/next.config.js", "module.exports = { productionBrowserSourceMaps: true };", "productionBrowserSourceMaps: true", "Misconfiguration"),
    ("express/cors.js", "const cors = require('cors');\napp.use(cors({ origin: true, credentials: true }));", "origin: true", "Misconfiguration"),
    ("express/cookie.js", "app.post('/login', (req, res) => {\n  res.cookie('session', token);\n});", "res.cookie('session', token)", "Misconfiguration"),
    ("py/settings.py", "DEBUG = True\nALLOWED_HOSTS = ['*']", "ALLOWED_HOSTS = ['*']", "Misconfiguration"),
    ("py/jwt_util.py", "import jwt\n\ndef claims(t):\n    return jwt.decode(t, options={'verify_signature': False})", "verify_signature': False", "Authentication"),
    ("js/jwt.js", "const jwt = require('jsonwebtoken');\nconst t = jwt.sign({ id: 1, role: 'user' }, 'super-secret-signing-key');", "jwt.sign({ id: 1, role: 'user' }, 'super-secret-signing-key')", "Authentication"),
    ("js/login.js", "function login(user, pass) {\n  if (user === 'admin' && pass === 'hunter2!') return true;\n  return false;\n}", "user === 'admin' && pass === 'hunter2!'", "Authentication"),
    ("js/role.ts", "export const isAdmin = (u: any) => u?.user_metadata?.role === 'admin';", "user_metadata?.role", "Access Control"),
    ("js/price.ts", "import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\nexport async function POST(req: Request) {\n  const body = await req.json();\n  return stripe.paymentIntents.create({ amount: body.amount, currency: 'usd' });\n}", "amount: body.amount", "Access Control"),
    ("js/llm.ts", "import OpenAI from 'openai';\nconst ai = new OpenAI({ apiKey: k, dangerouslyAllowBrowser: true });", "dangerouslyAllowBrowser: true", "AI / LLM"),
    ("js/tls.js", "const https = require('https');\nconst agent = new https.Agent({ rejectUnauthorized: false });", "rejectUnauthorized: false", "Cryptographic"),
    ("py/hash.py", "import hashlib\n\ndef h(pw):\n    return hashlib.md5(pw.encode()).hexdigest()", "hashlib.md5(", "Cryptographic"),
    ("py/yaml_load.py", "import yaml\n\ndef load(s):\n    return yaml.load(s, Loader=yaml.Loader)", "yaml.load(s, Loader=yaml.Loader)", "Deserialization"),
    ("c/util.c", "#include <stdio.h>\nvoid f(void) {\n  char b[16];\n  gets(b);\n}", "gets(b)", "Memory Safety"),
    ("laravel/.env.production", "APP_NAME=Shop\nAPP_DEBUG=true\nAPP_ENV=production", "APP_DEBUG=true", "Misconfiguration"),
    ("k8s/pod-hostnet.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers:\n    - name: a\n      image: nginx:1.27", "hostNetwork: true", "Misconfiguration"),
    ("gha/release.yml", "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest", "permissions: write-all", "Misconfiguration"),
    ("sol/Vault.sol", "pragma solidity ^0.8.0;\ncontract V {\n  function w() public {\n    require(tx.origin == owner);\n  }\n}", "tx.origin == owner", "Smart Contract"),
]
for path, code, marker, cat in CFG:
    case(f"cfg/{path}", code, marker, cat)

with open(os.path.join(ROOT, "EXPECTED.json"), "w", encoding="utf-8") as fh:
    json.dump({"expected": expected, "safe": {"files": [], "lines": safe_lines}}, fh, indent=1)
print(f"{len(expected)} planted bugs, {len(safe_lines)} safe twins")
