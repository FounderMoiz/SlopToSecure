# SlopToSecure

**Turn AI-generated code into secure code.** Upload a ZIP, connect a GitHub repo or scan a
live site you own:

- **25 attack modules, 300+ signatures** across 15+ languages and infra formats
- **Data-flow (taint) tracing**: user input followed through variables into 37 sink types
  (SQL, shell, eval, file paths, fetch/SSRF, redirects, HTML, templates, ORM writes, LLM prompts)
- **Missing-auth detection**: Next.js Server Actions / API routes, edge & Firebase functions, unsigned webhooks
- **Live CVE lookups** for npm, PyPI, Composer, Go and Cargo via [OSV.dev](https://osv.dev)
  (only package names + versions are sent; falls back to a built-in list offline; `OSV=off` disables)
- **Live website scan** (ownership verified by meta tag / `.well-known` file): exposed .env/.git,
  secrets in JS bundles, readable Supabase tables & Firebase data, CORS, cookies, headers, source maps
- **Verified auto-fix**: fixes are applied, then the patched project is fully re-scanned
- A live terminal streams every test; an Attack Library teaches 79 attacks.

### Benchmarks and real-world evaluation

Three AI-style apps with an `EXPECTED.json` answer key and safe code that must not be flagged:
`samples/benchmark-ai-app` (65 bugs), `samples/holdout-ai-app` (28) and `samples/holdout2-ai-app`
(11, mostly cross-file). `cd backend && cargo test --release benchmark -- --nocapture` prints the results.

| Engine | Benchmark | Holdout 1 | Holdout 2 (cross-file) |
|---|---|---|---|
| v0.2 line patterns | 27/56 (48%) | – | – |
| v0.3 + data-flow, rules, OSV | 56/56 | 23/28 on first run (82%) | – |
| v0.4 + cross-file data-flow | 65/65 | 28/28 | 7/11 on first run (64%), 11/11 now |

All with 0 false positives on the answer keys. "First run" = measured before any rule was tuned
for that app; later numbers are after fixing the generic gaps it revealed.

**Real-world check:** 25 public Lovable-built repos from GitHub (scanned, never executed).
Fixing what that review found cut findings from 866 to 387. In a random sample of 40 high/critical
findings, 2 were false positives and 2 were uncertain (5-10%). Confirmed real bugs include hardcoded
admin logins, a Supabase service_role key and a MongoDB Atlas password in code, admin API routes
with no auth, and RLS policies that let anyone update or delete rows. 25 repos and one 40-finding
sample are small, so treat these numbers as early evidence.

## Free and open source

Every feature is free for everyone: verified auto-fix, live website scans, private repos, scan
comparison and JSON export. There are no paid plans. The hosted instance only has a daily scan
quota per account (`SCANS_PER_DAY`, default 30) so it stays usable for everyone; self-hosted
instances can raise it. Free accounts never lose access to fixes, and deleting a scan does not
refund quota.

## Deploy to your own server (VPS + domain)

1. Create an Ubuntu 22.04/24.04 VPS (DigitalOcean / Hetzner, 2 GB RAM+).
2. At your domain registrar add an **A record** `@` → the VPS IP (and `www` → same IP).
3. SSH in and run:
   ```bash
   curl -fsSL https://raw.githubusercontent.com/FounderMoiz/SlopToSecure/main/deploy/install.sh -o install.sh
   sudo bash install.sh
   ```
   It installs Docker, opens the firewall, asks for your domain/admin email, builds everything
   and starts it. Caddy obtains the HTTPS certificate automatically.
4. Update later: `cd /opt/sloptosecure && git pull && cd deploy && docker compose up -d --build`

Optional social login (put the ID/secret in `deploy/.env`):
- **Google:** https://console.cloud.google.com/apis/credentials → Create credentials → OAuth client ID →
  Web application. Authorized redirect URI: `https://YOUR_DOMAIN/api/auth/google/callback`.
  Then `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET`.
- **GitHub:** create an OAuth App at https://github.com/settings/developers with callback
  `https://YOUR_DOMAIN/api/auth/github/callback`, then `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`.

## Structure

| Folder      | What                                                              |
|-------------|-------------------------------------------------------------------|
| `backend/`  | Rust (axum) scan engine, auth, SQLite, REST/SSE API on port 8080   |
| `frontend/` | Next.js 16 + TypeScript + Tailwind UI on port 3000                |
| `samples/`  | `vulnerable-app.zip` – intentionally insecure demo project        |
| `deploy/`   | Docker Compose + Caddy (auto HTTPS) + one-command VPS installer   |

## Requirements
- [Rust](https://rustup.rs) (stable)
- [Node.js](https://nodejs.org) 20+
- Git

## Setup & run (Windows PowerShell)

```powershell
git clone https://github.com/FounderMoiz/SlopToSecure.git
cd SlopToSecure
./setup.ps1      # one time: installs packages, builds backend + frontend
./start.ps1      # launches http://localhost:3000  (use ./start.ps1 -Dev for hot reload)
```

macOS / Linux:
```bash
cd backend && cargo run --release &
cd frontend && npm ci && npx next build && npx next start -p 3000
```

Open http://localhost:3000 and upload `samples/vulnerable-app.zip` to see a full scan.
All caches and temp files stay inside the project folder (`.cache/`).

## Attack modules
Secrets & keys · AI/LLM security · SQL injection · NoSQL injection · XSS · Command injection ·
Code injection/RCE · SSTI · LDAP/XPath/CRLF/log injection · Path traversal/LFI/uploads · SSRF ·
Open redirect · XXE · Insecure deserialization · Auth & JWT · Access control (Supabase RLS,
Firebase rules) · Crypto/TLS · Misconfiguration (CORS, debug, cookies, Docker, CI, mobile) ·
Mass assignment/prototype pollution · ReDoS · Sensitive logging · Memory safety (C/C++/Rust) ·
Smart contracts (Solidity) · Vulnerable dependencies (npm/PyPI) · Infrastructure (.env, headers, rate limits).

Rules live in `backend/src/rules.rs`; dependency advisories in `backend/src/deps.rs`.

## API
| Method | Path                         | Purpose                               |
|--------|------------------------------|---------------------------------------|
| POST   | `/api/auth/signup` / `login` / `logout` | email + password (argon2, HttpOnly session cookie) |
| GET    | `/api/auth/me`, `/api/auth/github`, `/api/auth/google` | current user + plan, OAuth logins |
| GET    | `/api/scans`                 | your scan history                     |
| POST   | `/api/scans/upload`          | multipart `file` (.zip, ≤100 MB)      |
| POST   | `/api/scans/github`          | `{ "url": "https://github.com/o/r" }` |
| GET    | `/api/scans/{id}`            | status, score, findings               |
| GET    | `/api/scans/{id}/events`     | live log stream (SSE)                 |
| GET    | `/api/scans/{id}/report`     | `?format=html|json`                   |
| POST   | `/api/scans/{id}/fix`        | `{ "ids": [] }` → fixed project ZIP   |

All scan endpoints require login and only return your own scans.

Backend env vars: `BIND_ADDR` (127.0.0.1:8080), `DATA_DIR` (data), `PUBLIC_URL`,
`SCANS_PER_DAY`, `ADMIN_EMAILS`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `TRUST_PROXY`.
Frontend: `BACKEND_URL` (dev proxy target, default http://127.0.0.1:8080).

## Platform safety
Uploaded code is never executed. ZIP extraction blocks zip-slip and zip bombs
(500 MB / 50k entries); git clone is shallow, HTTPS-GitHub only, no symlinks,
180 s timeout. Project files are deleted after 24 hours; results stay in your history.
Login is rate-limited, passwords use argon2id, sessions are HttpOnly/SameSite cookies.

## Limitations / next steps
- Static analysis only: no running app is attacked yet (dynamic testing needs a Docker sandbox).
- Dependency check uses a built-in advisory list; plug in OSV.dev for full CVE coverage.
- Payments: plans and limits exist; connect Paddle / Lemon Squeezy to the upgrade button.

## License

Copyright (C) 2026 FounderMoiz and contributors.

SlopToSecure is free software: you can redistribute it and/or modify it under the terms of the
[GNU Affero General Public License v3.0](LICENSE) or (at your option) any later version.

In short: you may use, study, change and share it. If you run a modified version as a service for
other people, you must also make your modified source code available to them under the same license.
