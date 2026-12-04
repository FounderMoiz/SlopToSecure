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

### Benchmarks

`samples/benchmark-ai-app` (56 planted bugs) and `samples/holdout-ai-app` (28 planted bugs, different
stacks) are AI-style apps with an `EXPECTED.json` answer key and safe code that must not be flagged.
`cd backend && cargo test --release benchmark -- --nocapture` prints the detection rate.

| | Benchmark | Holdout (first run, before any tuning) | Holdout (now) |
|---|---|---|---|
| Line-pattern engine only (v0.2) | 27/56 (48%) | – | – |
| + data-flow, new rules, OSV (v0.3) | 56/56 (100%), 59/59 with OSV, 0 false alarms | 23/28 (82%), 1 false alarm | 28/28, 0 false alarms |

These are our own test apps: they show the engine works on realistic AI-written code, not that it
finds every bug in yours.

**Coverage:** OWASP Top 10 · CWE Top 25 · OWASP API Top 10 · OWASP LLM Top 10 · SWC (Solidity) · OWASP MASVS (mobile)
**Languages:** JS/TS, Python, PHP, Java/Kotlin, Go, Ruby, C#, C/C++, Rust, Swift, Dart/Flutter, Solidity,
SQL, Dockerfile, Kubernetes/YAML, GitHub Actions, Firebase rules, Android/iOS config, env files.

## Plans

| | Free | Pro | Team |
|---|---|---|---|
| Price | $0 | $6/week or $19/month | $18/week or $59/month |
| Scans | 5 / month | 40 / week or 150 / month | 150 / week or 600 / month |
| All 25 modules, explanations, HTML report, Attack Library | ✓ | ✓ | ✓ |
| Auto-fix (fixed code, one-click fixed ZIP) | – | ✓ | ✓ |
| **Verified Auto-Fix**: full re-scan proves each fix | – | ★ | ✓ |
| JSON export, 1-year history | – | ✓ | ✓ |
| **Private GitHub repos** (read-only token, never stored) | – | – | ★ |
| **Regression Radar**: compare with the previous scan | – | – | ★ |

Limits are enforced server-side (`backend/src/auth.rs`). Free accounts never receive fixed code
from the API. Deleting a scan does not refund quota. Payments are not connected yet: upgrade
buttons add the user to an early-access list (`upgrade_requests` table).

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
`ADMIN_EMAILS`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `TRUST_PROXY`.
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
