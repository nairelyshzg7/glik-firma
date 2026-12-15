#!/usr/bin/env bash
# QA: trae lo último de git, reconstruye y reinicia firma-qa.
# En el VPS:  bash ~/firma-qa/deploy.sh
# Desde tu Mac:  ssh firma-qa 'bash ~/firma-qa/deploy.sh'
set -euo pipefail

cd "$(dirname "$0")"
BRANCH="${FIRMA_BRANCH:-main}"
PORT="${HOST_PORT:-8093}"

[ -f .env.qa ] || { echo "Falta .env.qa en $(pwd) (copiarlo de la instalación anterior)"; exit 1; }

echo "==> 1) git pull $BRANCH"
git fetch origin "$BRANCH"
git checkout "$BRANCH"
git pull --ff-only origin "$BRANCH"
git log -1 --oneline

dc() {
  if docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  else
    docker-compose "$@"
  fi
}

echo "==> 2) build y reinicio"
dc -f docker-compose.yml -f docker-compose.qa.yml --env-file .env.qa up -d --build

echo "==> 3) health"
for _ in $(seq 1 15); do
  if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    echo "firma-qa OK ($(git rev-parse --short HEAD))"
    exit 0
  fi
  sleep 2
done
echo "firma-qa no responde en /health; revisar: docker logs firma-qa" >&2
exit 1
