#!/usr/bin/env bash
# UNA SOLA VEZ, en el VPS (usuario glik-pruebas): prepara el clone de firma-qa.
#   1) bash setup-vps.sh            -> crea la llave y la muestra
#   2) agregar la llave en GitHub: repo glik-firma > Settings > Deploy keys (solo lectura)
#   3) bash setup-vps.sh            -> clona y deja listo; luego usar deploy.sh
set -euo pipefail

KEY="$HOME/.ssh/glik_firma_deploy"
REPO_SSH="git@github-glik-firma:nairelyshzg7/glik-firma.git"
DEST="$HOME/firma-qa"
OLD="$HOME/firma-qa-docker"

if [ ! -f "$KEY" ]; then
  ssh-keygen -t ed25519 -N "" -C "firma-qa-deploy" -f "$KEY" >/dev/null
  cat >>"$HOME/.ssh/config" <<EOF

Host github-glik-firma
  HostName github.com
  User git
  IdentityFile $KEY
  IdentitiesOnly yes
EOF
  chmod 600 "$HOME/.ssh/config"
  echo "Agrega esta llave en GitHub (Deploy keys, solo lectura) y vuelve a correr este script:"
  echo
  cat "$KEY.pub"
  exit 0
fi

ssh-keyscan -t ed25519 github.com >>"$HOME/.ssh/known_hosts" 2>/dev/null || true
[ -d "$DEST/.git" ] || git clone "$REPO_SSH" "$DEST"
if [ ! -f "$DEST/.env.qa" ]; then
  cp "$OLD/.env.qa" "$DEST/.env.qa"
  chmod 600 "$DEST/.env.qa"
fi
echo "Listo. Para desplegar: bash $DEST/deploy.sh"
