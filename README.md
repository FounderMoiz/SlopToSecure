# SecureForge

Security testing platform for founders and developers who build apps with AI.
Upload a ZIP or paste a GitHub link → 21 attack modules scan the code → every
vulnerability is explained → rule-based auto-fixes → downloadable report.
A live terminal at the bottom of the scan page streams every test as it runs.

## Structure

| Folder      | What                                                              |
|-------------|-------------------------------------------------------------------|
| `backend/`  | Rust (axum) scan engine + REST/SSE API on port 8080               |
| `frontend/` | Next.js 16 + TypeScript + Tailwind UI on port 3000                |
| `samples/`  | `vulnerable-app.zip` – intentionally insecure demo project        |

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
Secrets & keys · SQL injection · NoSQL injection · XSS · Command injection ·
Code injection/RCE · SSTI · Path traversal/LFI · SSRF · Open redirect · XXE ·
Insecure deserialization · Auth & JWT · Access control (Supabase RLS, Firebase
rules) · Crypto/TLS · Misconfiguration (CORS, debug, cookies, Docker, CI) ·
Mass assignment/prototype pollution · ReDoS · Sensitive logging ·
Vulnerable dependencies (npm/PyPI) · Infrastructure (.env, headers, rate limits).

Rules live in `backend/src/rules.rs`; dependency advisories in `backend/src/deps.rs`.

## API
| Method | Path                         | Purpose                               |
|--------|------------------------------|---------------------------------------|
| POST   | `/api/scans/upload`          | multipart `file` (.zip, ≤100 MB)      |
| POST   | `/api/scans/github`          | `{ "url": "https://github.com/o/r" }` |
| GET    | `/api/scans/{id}`            | status, score, findings               |
| GET    | `/api/scans/{id}/events`     | live log stream (SSE)                 |
| GET    | `/api/scans/{id}/report`     | `?format=html|json`                   |
| POST   | `/api/scans/{id}/fix`        | `{ "ids": [] }` → fixed project ZIP   |

Env vars: `BIND_ADDR` (127.0.0.1:8080), `FRONTEND_ORIGIN` (CORS list),
`WORK_DIR` (data/scans), frontend `NEXT_PUBLIC_API_URL`.

## Platform safety
Uploaded code is never executed. ZIP extraction blocks zip-slip and zip bombs
(500 MB / 50k entries); git clone is shallow, HTTPS-GitHub only, no symlinks,
180 s timeout. Scan data is deleted after 2 hours.

## Limitations / next steps
- Static analysis only: no running app is attacked yet (dynamic testing needs a Docker sandbox).
- Dependency check uses a built-in advisory list; plug in OSV.dev for full CVE coverage.
- Scans are in memory; add a database + user accounts before going public.
