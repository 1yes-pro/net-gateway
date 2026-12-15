#!/usr/bin/env bash
# Сборка образа шлюза без Docker: проверенный по подписи образ LiteLLM + слой с netgw и пакетами из VENDOR (по sha256).
#   scripts/build-image.sh <реестр/имя:тег>
# Нужны crane и cosign. Базовый образ – по отпечатку из BASE_IMAGE (меняется только вместе с проверкой подписи).
# Примечание по рантайм-бинарникам туннелей: базовый образ LiteLLM содержит Python 3.13 (relay и TOTP/push MFA работают
# из коробки); для in-process запуска ssh / openconnect / snx-rs / wireproxy / openvpn либо соберите tunnel-sidecar с
# нужными бинарниками (options.socks_addr), либо добавьте их в свой производный контейнер туннеля (см. docs/tunnels.md).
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
(cd netgw && find . -name '*.py' -print0 | xargs -0 -I{} sh -c 'mkdir -p "$1/$(dirname "$2")" && cp "$2" "$1/$2"' _ "$work/app/netgw" {})
mkdir -p "$work/app/vendor"
grep -v '^#' VENDOR | while read -r url sum; do   # колёса – по sha256, распаковываются в /app/vendor
  [ -n "$url" ] || continue
  curl -fsSL "$url" -o "$work/pkg.whl"
  echo "$sum  $work/pkg.whl" | sha256sum -c - >/dev/null || { echo "sha256 не совпал: $url" >&2; exit 1; }
  python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$work/pkg.whl" "$work/app/vendor"
  rm "$work/pkg.whl"
done
VER=$(python3 -c 'import re;print(re.search(r"__version__ = \"(.+?)\"", open("netgw/__init__.py").read())[1])')
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=2026-01-01 --mode=a+rX,u+w,go-w \
  -C "$work" -cf "$work/layer.tar" app
crane append -b "$BASE" -f "$work/layer.tar" -t "$DEST.tmp" >/dev/null
crane mutate "$DEST.tmp" -t "$DEST" --entrypoint /app/docker-entrypoint.sh --cmd python,-m,netgw,egress \
  -l org.opencontainers.image.source=https://github.com/1yes-pro/net-gateway \
  -l org.opencontainers.image.version="$VER" -l org.opencontainers.image.licenses=Apache-2.0 \
  -l org.opencontainers.image.base.name="$BASE" \
  -e PYTHONPATH=/app:/app/vendor -e NETGW_CONFIG=/etc/netgw/gateway.yaml >/dev/null
crane delete "$DEST.tmp" 2>/dev/null || true
echo "$DEST@$(crane digest "$DEST")"
