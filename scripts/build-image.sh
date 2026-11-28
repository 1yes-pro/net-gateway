#!/usr/bin/env bash
# Сборка образа шлюза без Docker: проверенный по подписи образ LiteLLM + слой с netgw (только стандартная библиотека).
#   scripts/build-image.sh <реестр/имя:тег>
# Нужны crane и cosign. Базовый образ – по отпечатку из BASE_IMAGE (меняется только вместе с проверкой подписи).
set -euo pipefail
cd "$(dirname "$0")/.."
DEST=${1:?реестр/имя:тег, например cr.example.ru/sec/net-gateway:1.0.0}
BASE=$(grep -v '^#' BASE_IMAGE | head -1)
cosign verify "$BASE" \
  --certificate-identity "https://github.com/BerriAI/project-releaser/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null
echo "подпись базового образа проверена: $BASE"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work/app/netgw"
cp netgw/*.py "$work/app/netgw/"
VER=$(python3 -c 'import re;print(re.search(r"__version__ = \"(.+?)\"", open("netgw/__init__.py").read())[1])')
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=2026-01-01 --mode=a+rX,u+w,go-w \
  -C "$work" -cf "$work/layer.tar" app
crane append -b "$BASE" -f "$work/layer.tar" -t "$DEST.tmp" >/dev/null
crane mutate "$DEST.tmp" -t "$DEST" --entrypoint /app/docker-entrypoint.sh --cmd python,-m,netgw,egress \
  -l org.opencontainers.image.source=https://github.com/1yes-pro/net-gateway \
  -l org.opencontainers.image.version="$VER" -l org.opencontainers.image.licenses=Apache-2.0 \
  -l org.opencontainers.image.base.name="$BASE" \
  -e PYTHONPATH=/app -e NETGW_CONFIG=/etc/netgw/gateway.yaml >/dev/null
crane delete "$DEST.tmp" 2>/dev/null || true
echo "$DEST@$(crane digest "$DEST")"
