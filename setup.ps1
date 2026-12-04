# One-time setup: installs dependencies and builds everything.
# All caches/temp/build output stay inside this folder (works when C: is full).
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$env:TEMP = "$root\.cache\tmp"; $env:TMP = $env:TEMP
$env:npm_config_cache = "$root\.cache\npm"
$env:NEXT_TELEMETRY_DISABLED = "1"
New-Item -ItemType Directory -Force $env:TEMP, $env:npm_config_cache | Out-Null

foreach ($tool in "cargo", "node", "npm", "git") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool is not installed. See README.md -> Requirements." }
}

Write-Host "==> Building Rust scan engine (release)..." -ForegroundColor Cyan
Push-Location "$root\backend"; cargo build --release; if ($LASTEXITCODE) { throw "backend build failed" }; Pop-Location

Write-Host "==> Installing frontend packages..." -ForegroundColor Cyan
Push-Location "$root\frontend"
if (-not (Test-Path ".env.local")) { Copy-Item ".env.local.example" ".env.local" }
npm ci --no-audit --no-fund; if ($LASTEXITCODE) { throw "npm install failed" }
Write-Host "==> Building frontend (production)..." -ForegroundColor Cyan
npx next build; if ($LASTEXITCODE) { throw "frontend build failed" }
Pop-Location

Write-Host "`nSetup complete. Run ./start.ps1 to launch SecureForge." -ForegroundColor Green
