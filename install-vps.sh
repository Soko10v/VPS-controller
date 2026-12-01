#!/usr/bin/env bash
set -euo pipefail
umask 077

domain=${1:-}
if [[ ! $domain =~ ^([a-zA-Z0-9][a-zA-Z0-9-]*\.)+[a-zA-Z][a-zA-Z0-9-]*$ ]]; then
  printf 'Usage: bash install-vps.sh <hostname>\n' >&2
  exit 2
fi
if (( EUID != 0 )); then
  printf 'Run this installer as root.\n' >&2
  exit 2
fi

if ! docker compose version >/dev/null 2>&1 || ! command -v openssl >/dev/null; then
  apt-get update
  if command -v docker >/dev/null; then
    if ! docker compose version >/dev/null 2>&1; then
      if apt-cache show docker-compose-plugin >/dev/null 2>&1 && apt-cache policy docker-compose-plugin | grep -q 'Candidate: [0-9]'; then
        apt-get install -y docker-compose-plugin
      else
        apt-get install -y docker-compose-v2
      fi
    fi
    apt-get install -y openssl
  else
    apt-get install -y docker.io docker-compose-v2 openssl
  fi
fi
if ! docker info >/dev/null 2>&1; then
  systemctl start docker
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl -fsSL --retry 3 https://codeload.github.com/Soko10v/VPS-controller/tar.gz/refs/heads/main -o "$work/source.tar.gz"
tar -xzf "$work/source.tar.gz" -C "$work" --strip-components=1
install_dir=/opt/vps-controller
mkdir -p "$install_dir"
cd "$install_dir"
if [[ -f .env ]] && ! grep -Fxq "VPS_DOMAIN=$domain" .env; then
  printf 'Existing configuration uses a different domain. Check %s/.env.\n' "$install_dir" >&2
  exit 1
fi
cp -- "$work"/{compose.yaml,Caddyfile,Dockerfile,.dockerignore,package.json,package-lock.json,server.cjs,ssh.cjs,terminal.cjs,vpn.cjs,vpn.py,web.cjs} .
cp -R -- "$work/public" .
if [[ ! -f .env ]]; then
  password=$(openssl rand -hex 24)
  printf 'VPS_DOMAIN=%s\nVPS_ADMIN_PASSWORD=%s\n' "$domain" "$password" > .env
fi
docker compose -p vps-controller up -d --build
if ! curl -fsS --retry 10 --retry-all-errors --retry-delay 4 --max-time 8 \
  "https://$domain/api/session" | grep -Fq '"local":false'; then
  printf '\nHTTPS check failed for %s. Check DNS and inbound TCP ports 80 and 443.\n' "$domain" >&2
  docker compose -p vps-controller logs --tail=20 caddy >&2
  exit 1
fi
printf '\nPanel: https://%s\n' "$domain"
printf 'Panel password: %s\n' "$(sed -n 's/^VPS_ADMIN_PASSWORD=//p' .env)"
