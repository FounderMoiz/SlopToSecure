# Launches SlopToSecure in production mode:
#   scan engine -> http://localhost:8080   web app -> http://localhost:3000
param([switch]$Dev)
$root = $PSScriptRoot
$env:TEMP = "$root\.cache\tmp"; $env:TMP = $env:TEMP
$env:npm_config_cache = "$root\.cache\npm"; $env:NEXT_TELEMETRY_DISABLED = "1"
New-Item -ItemType Directory -Force $env:TEMP | Out-Null

# Optional local settings (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET, ADMIN_EMAILS, ...) from the git-ignored local.env
if (Test-Path "$root\local.env") {
    foreach ($line in Get-Content "$root\local.env") {
        if ($line -match '^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*?)\s*$') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] }
    }
    Write-Host "Loaded settings from local.env" -ForegroundColor DarkGray
}

$exe = "$root\backend\target\release\sloptosecure-backend.exe"
if (-not $Dev -and -not (Test-Path $exe)) { Write-Host "Run ./setup.ps1 first." -ForegroundColor Yellow; exit 1 }

$envs = "`$env:TEMP='$env:TEMP'; `$env:TMP='$env:TEMP'; `$env:npm_config_cache='$env:npm_config_cache'; `$env:NEXT_TELEMETRY_DISABLED='1';"
if ($Dev) {
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "$envs cd '$root\backend'; cargo run"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "$envs cd '$root\frontend'; npx next dev -p 3000"
} else {
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "$envs cd '$root\backend'; & '$exe'"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "$envs cd '$root\frontend'; npx next start -p 3000"
}
Start-Sleep -Seconds 4
Start-Process "http://localhost:3000"
Write-Host "SlopToSecure is running: http://localhost:3000 (close the two PowerShell windows to stop)" -ForegroundColor Green
