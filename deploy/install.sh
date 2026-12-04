#!/usr/bin/env bash
# One-command install on a fresh Ubuntu 22.04/24.04 VPS (DigitalOcean, Hetzner, etc.)
#   curl -fsSL https://raw.githubusercontent.com/FounderMoiz/SlopToSecure/main/deploy/install.sh -o install.sh
#   sudo bash install.sh
set -euo pipefail
REPO="${REPO:-https://github.com/FounderMoiz/SlopToSecure.git}"
DIR=/opt/sloptosecure

if ! command -v docker >/dev/null; then
  echo "==> Installing Docker"
  apt-get update -y && apt-get install -y ca-certificates curl git ufw
  curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
  sh /tmp/get-docker.sh
fi

echo "==> Firewall: allow SSH, HTTP, HTTPS"
ufw allow OpenSSH >/dev/null; ufw allow 80/tcp >/dev/null; ufw allow 443 >/dev/null; ufw --force enable >/dev/null

if [ -d "$DIR/.git" ]; then git -C "$DIR" pull --ff-only; else git clone "$REPO" "$DIR"; fi
cd "$DIR/deploy"

if [ ! -f .env ]; then
  read -rp "Domain (e.g. slopsecure.com): " DOMAIN
  read -rp "Admin email (gets Team plan): " ADMIN
  read -rp "GitHub OAuth Client ID (enter to skip): " GHID
  GHSECRET=""
  if [ -n "$GHID" ]; then read -rsp "GitHub OAuth Client Secret: " GHSECRET; echo; fi
  read -rp "Google OAuth Client ID (enter to skip): " GOID
  GOSECRET=""
  if [ -n "$GOID" ]; then read -rsp "Google OAuth Client Secret: " GOSECRET; echo; fi
  cat > .env <<ENV
DOMAIN=$DOMAIN
ADMIN_EMAILS=$ADMIN
GITHUB_CLIENT_ID=$GHID
GITHUB_CLIENT_SECRET=$GHSECRET
GOOGLE_CLIENT_ID=$GOID
GOOGLE_CLIENT_SECRET=$GOSECRET
ENV
  chmod 600 .env
fi

echo "==> Building and starting (first build takes ~5-10 minutes)"
docker compose up -d --build
docker compose ps
echo
echo "Done. Open https://$(grep ^DOMAIN= .env | cut -d= -f2)"
echo "Update later with:  cd $DIR && git pull && cd deploy && docker compose up -d --build"
