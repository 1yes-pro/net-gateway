#!/usr/bin/env bash
# Docker-less сборка egress/tunnel-образа net-gateway (для Ubuntu x86_64 с crane, python3, dpkg-deb, tar, curl, uv).
#
#   scripts/build-egress-image.sh [реестр/имя:тег]
#
# По умолчанию собирает:
#   cr.selcloud.ru/ssp-prod/oaf-net/net-gateway-egress:<VER>
# поверх:
#   BASE=cr.selcloud.ru/ssp-prod/oaf-web/python:3.12.7-slim-bookworm
#
# Состав дополнительного слоя:
# - Debian Bookworm amd64 .deb closure: openssh-client, openconnect, ocproxy, ca-certificates, iproute2, iptables, libnss3
#   (с нормализацией usrmerge: bin/sbin/lib/lib64 -> usr/*, без перезаписи /etc/passwd, /etc/group, /etc/shadow)
# - snx-rs v6.7.2 + snxctl -> /usr/local/bin/
# - pyyaml==6.0.2, cedarpy==4.12.2 -> /app/vendor (Python 3.12 manylinux_2_28 x86_64)
# - netgw/ -> /app/netgw
set -euo pipefail
cd "$(dirname "$0")/.."

VER=$(python3 -c 'import re; print(re.search(r"__version__ = \"(.+?)\"", open("netgw/__init__.py").read())[1])')
DEST="${1:-cr.selcloud.ru/ssp-prod/oaf-net/net-gateway-egress:${VER}}"
BASE="${BASE:-cr.selcloud.ru/ssp-prod/oaf-web/python:3.12.7-slim-bookworm}"
DEBIAN_MIRROR="${DEBIAN_MIRROR:-http://deb.debian.org/debian}"
SNX_RS_VER="${SNX_RS_VER:-6.8.0}"
SNX_RS_URL="${SNX_RS_URL:-https://github.com/ancwrd1/snx-rs/releases/download/v${SNX_RS_VER}/snx-rs-v${SNX_RS_VER}-linux-x86_64.tar.xz}"

for bin in crane python3 dpkg-deb tar curl; do
  command -v "$bin" >/dev/null 2>&1 || { echo "не найден обязательный инструмент: $bin" >&2; exit 1; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rootfs="$work/rootfs"
deb_cache="$work/debs"
mkdir -p "$rootfs/app/netgw" "$rootfs/app/vendor" "$rootfs/usr/local/bin" "$deb_cache"

echo "[1/5] Разрешение и загрузка .deb-зависимостей Debian Bookworm (amd64)..."
curl -fsSL "${DEBIAN_MIRROR}/dists/bookworm/main/binary-amd64/Packages.gz" -o "$work/Packages.gz"

python3 - "$work/Packages.gz" "$deb_cache" "$rootfs" "$DEBIAN_MIRROR" <<'PY'
import gzip
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

packages_gz, deb_cache, rootfs, mirror = sys.argv[1:5]
deb_cache_p = Path(deb_cache)
rootfs_p = Path(rootfs)

ROOT_PKGS = [
    "openssh-client",
    "openconnect",
    "ocproxy",
    "ca-certificates",
    "iproute2",
    "iptables",
    "libnss3",
]

# Базовые/essential пакеты, уже присутствующие в python:3.12.7-slim-bookworm (debian:bookworm-slim).
# Не скачиваем и не перезаписываем их поверх базового образа.
BASE_SKIP = {
    "adduser",
    "base-files",
    "base-passwd",
    "bash",
    "bsdutils",
    "coreutils",
    "dash",
    "debconf",
    "debconf-2.0",
    "debian-archive-keyring",
    "debianutils",
    "diffutils",
    "dpkg",
    "findutils",
    "gcc-12-base",
    "gpgv",
    "grep",
    "gzip",
    "hostname",
    "init",
    "init-system-helpers",
    "libacl1",
    "libapt-pkg6.0",
    "libattr1",
    "libaudit-common",
    "libaudit1",
    "libblkid1",
    "libbz2-1.0",
    "libc-bin",
    "libc6",
    "libcap-ng0",
    "libcrypt1",
    "libdb5.3",
    "libdebconfclient0",
    "libexpat1",
    "libffi8",
    "libgcc-s1",
    "libgcrypt20",
    "libgmp10",
    "libgnutls30",
    "libgpg-error0",
    "libhogweed6",
    "libidn2-0",
    "liblz4-1",
    "liblzma5",
    "libmd0",
    "libmount1",
    "libncursesw6",
    "libnettle8",
    "libp11-kit0",
    "libpam-modules",
    "libpam-modules-bin",
    "libpam-runtime",
    "libpam0g",
    "libpcre2-8-0",
    "libseccomp2",
    "libselinux1",
    "libsemanage-common",
    "libsemanage2",
    "libsepol2",
    "libsmartcols1",
    "libsqlite3-0",
    "libssl3",
    "libstdc++6",
    "libsystemd0",
    "libtasn1-6",
    "libtinfo6",
    "libudev1",
    "libunistring2",
    "libuuid1",
    "libxxhash0",
    "libzstd1",
    "login",
    "mawk",
    "mount",
    "ncurses-base",
    "ncurses-bin",
    "passwd",
    "perl-base",
    "sed",
    "sensible-utils",
    "systemd",
    "systemd-sysv",
    "sysvinit-utils",
    "tar",
    "tzdata",
    "ucf",
    "usr-is-merged",
    "util-linux",
    "util-linux-extra",
    "zlib1g",
}

USRMERGE_PREFIXES = ("bin", "sbin", "lib", "lib64")
SKIP_REL_PATHS = {
    "etc/passwd",
    "etc/group",
    "etc/shadow",
    "etc/gshadow",
    "etc/subuid",
    "etc/subgid",
}
SKIP_DIR_PREFIXES = (
    "usr/share/doc/",
    "usr/share/man/",
    "usr/share/info/",
    "usr/share/lintian/",
    "var/lib/dpkg/",
)


def parse_packages(path: str) -> tuple[dict[str, dict[str, str]], dict[str, list[str]]]:
    pkgs: dict[str, dict[str, str]] = {}
    provides: dict[str, list[str]] = {}
    cur: dict[str, str] = {}
    last_key: str | None = None
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                if cur.get("Package"):
                    name = cur["Package"]
                    pkgs[name] = cur
                    for prov in cur.get("Provides", "").split(","):
                        pname = prov.strip().split()[0].split(":")[0] if prov.strip() else ""
                        if pname:
                            provides.setdefault(pname, []).append(name)
                cur = {}
                last_key = None
                continue
            if line[0] in (" ", "\t"):
                if last_key:
                    cur[last_key] += "\n" + line.strip()
            elif ":" in line:
                k, v = line.split(":", 1)
                cur[k.strip()] = v.strip()
                last_key = k.strip()
    if cur.get("Package"):
        pkgs[cur["Package"]] = cur
    return pkgs, provides


def parse_dep_groups(raw: str) -> list[list[str]]:
    groups: list[list[str]] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        alts: list[str] = []
        for alt in part.split("|"):
            tok = alt.strip().split()[0] if alt.strip() else ""
            tok = re.sub(r":.*$", "", tok)
            if tok:
                alts.append(tok)
        if alts:
            groups.append(alts)
    return groups


pkgs, provides = parse_packages(packages_gz)

selected: dict[str, dict[str, str]] = {}
queue = list(ROOT_PKGS)
while queue:
    name = queue.pop(0)
    if name in BASE_SKIP or name in selected:
        continue
    meta = pkgs.get(name)
    if meta is None:
        providers = provides.get(name) or []
        if any(p in BASE_SKIP or p in selected for p in providers):
            continue
        if providers:
            name = providers[0]
            meta = pkgs.get(name)
    if meta is None:
        raise SystemExit(f"не найден пакет Debian Bookworm: {name}")
    if name in BASE_SKIP or name in selected:
        continue
    selected[name] = meta
    for field in ("Pre-Depends", "Depends"):
        for alts in parse_dep_groups(meta.get(field, "")):
            if any(a in BASE_SKIP or a in selected for a in alts):
                continue
            chosen = None
            for a in alts:
                if a in pkgs:
                    chosen = a
                    break
            if chosen is None:
                for a in alts:
                    provs = provides.get(a) or []
                    if any(p in BASE_SKIP or p in selected for p in provs):
                        chosen = ""
                        break
                    if provs and provs[0] in pkgs:
                        chosen = provs[0]
                        break
            if chosen:
                queue.append(chosen)

print(f"  выбрано пакетов: {len(selected)} ({', '.join(sorted(selected))})")


def normalize_rel(rel: str) -> str | None:
    rel = rel.lstrip("./")
    if not rel or rel in USRMERGE_PREFIXES:
        return None
    parts = rel.split("/", 1)
    if parts[0] in USRMERGE_PREFIXES and len(parts) == 2:
        rel = f"usr/{parts[0]}/{parts[1]}"
    if rel in SKIP_REL_PATHS:
        return None
    if any(rel.startswith(pref) for pref in SKIP_DIR_PREFIXES):
        return None
    return rel


def merge_tree(src_root: Path, dst_root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(src_root)
        # переносим директории (если не symlink)
        for dname in list(dirnames):
            sp = Path(dirpath) / dname
            rel = str((rel_dir / dname).as_posix())
            if sp.is_symlink():
                # симлинк на каталог обрабатываем как файл-симлинк и не спускаемся внутрь
                dirnames.remove(dname)
                nrel = normalize_rel(rel)
                if not nrel:
                    continue
                dp = dst_root / nrel
                dp.parent.mkdir(parents=True, exist_ok=True)
                if dp.is_symlink() or dp.is_file():
                    dp.unlink()
                if not dp.exists():
                    os.symlink(os.readlink(sp), dp)
            else:
                nrel = normalize_rel(rel)
                if nrel:
                    (dst_root / nrel).mkdir(parents=True, exist_ok=True)
        for fname in filenames:
            sp = Path(dirpath) / fname
            rel = str((rel_dir / fname).as_posix())
            nrel = normalize_rel(rel)
            if not nrel:
                continue
            dp = dst_root / nrel
            dp.parent.mkdir(parents=True, exist_ok=True)
            if dp.is_symlink() or dp.is_file():
                dp.unlink()
            if sp.is_symlink():
                os.symlink(os.readlink(sp), dp)
            else:
                shutil.copy2(sp, dp)


for name in sorted(selected):
    meta = selected[name]
    rel_url = meta["Filename"]
    expected_sha = meta.get("SHA256", "").strip().lower()
    deb_path = deb_cache_p / Path(rel_url).name
    url = f"{mirror.rstrip('/')}/{rel_url.lstrip('/')}"
    urllib.request.urlretrieve(url, deb_path)
    if expected_sha:
        got_sha = hashlib.sha256(deb_path.read_bytes()).hexdigest().lower()
        if got_sha != expected_sha:
            raise SystemExit(f"sha256 не совпал для {name}: {got_sha} != {expected_sha}")
    with tempfile.TemporaryDirectory() as td:
        subprocess.run(["dpkg-deb", "-x", str(deb_path), td], check=True)
        merge_tree(Path(td), rootfs_p)

# Защита usrmerge и системных файлов
for forbidden in ("bin", "sbin", "lib", "lib64", "etc/passwd", "etc/group", "etc/shadow"):
    fp = rootfs_p / forbidden
    if fp.exists() or fp.is_symlink():
        raise SystemExit(f"ОШИБКА usrmerge/безопасности: в слое обнаружен запрещённый путь '{forbidden}'")

# Сборка /etc/ssl/certs/ca-certificates.crt из пакета ca-certificates (без dpkg postinst)
mozilla_dir = rootfs_p / "usr/share/ca-certificates/mozilla"
ca_bundle = rootfs_p / "etc/ssl/certs/ca-certificates.crt"
if mozilla_dir.is_dir() and not ca_bundle.exists():
    ca_bundle.parent.mkdir(parents=True, exist_ok=True)
    certs = sorted(mozilla_dir.glob("*.crt"))
    with ca_bundle.open("wb") as out:
        for cert in certs:
            data = cert.read_bytes()
            out.write(data)
            if not data.endswith(b"\n"):
                out.write(b"\n")
    print(f"  собран CA-бандл: {len(certs)} сертификатов -> /etc/ssl/certs/ca-certificates.crt")

# Симлинки alternatives для iptables (xtables-nft-multi) и доступность openconnect/ip в /usr/bin
xtables = rootfs_p / "usr/sbin/xtables-nft-multi"
if xtables.exists():
    for tool in ("iptables", "iptables-save", "iptables-restore", "ip6tables", "ip6tables-save", "ip6tables-restore"):
        link = rootfs_p / "usr/sbin" / tool
        if not link.exists() and not link.is_symlink():
            os.symlink("xtables-nft-multi", link)

for sbin_tool in ("openconnect", "iptables", "ip6tables", "ip"):
    src = rootfs_p / "usr/sbin" / sbin_tool
    dst = rootfs_p / "usr/bin" / sbin_tool
    if (src.exists() or src.is_symlink()) and not dst.exists() and not dst.is_symlink():
        os.symlink(f"../sbin/{sbin_tool}", dst)
PY

echo "[2/5] Загрузка и установка snx-rs v${SNX_RS_VER} + snxctl -> /usr/local/bin..."
curl -fsSL "$SNX_RS_URL" -o "$work/snx-rs.tar.xz"
tar -xJf "$work/snx-rs.tar.xz" -C "$work"
snx_dir=$(find "$work" -maxdepth 1 -type d -name 'snx-rs-*' | head -1)
[ -n "$snx_dir" ] || { echo "не найден каталог snx-rs-* в архиве" >&2; exit 1; }
install -m 0755 "$snx_dir/snx-rs" "$rootfs/usr/local/bin/snx-rs"
install -m 0755 "$snx_dir/snxctl" "$rootfs/usr/local/bin/snxctl"

echo "[3/5] Установка Python-зависимостей (pyyaml==6.0.2, cedarpy==4.12.2) в /app/vendor..."
if command -v uv >/dev/null 2>&1; then
  uv pip install \
    --target "$rootfs/app/vendor" \
    --python-platform x86_64-manylinux_2_28 \
    --python-version 3.12 \
    --only-binary :all: \
    pyyaml==6.0.2 cedarpy==4.12.2
else
  python3 -m pip install \
    --target "$rootfs/app/vendor" \
    --platform manylinux_2_28_x86_64 \
    --python-version 3.12 \
    --implementation cp \
    --only-binary=:all: \
    pyyaml==6.0.2 cedarpy==4.12.2
fi

echo "[3.5/5] Добавление пользователя nonroot (uid/gid 65532) в /etc/passwd и /etc/group для ssh..."
mkdir -p "$rootfs/etc"
crane export "$BASE" - | tar -xC "$rootfs" etc/passwd etc/group
if ! grep -q ':65532:' "$rootfs/etc/passwd"; then
  echo 'nonroot:x:65532:65532:nonroot:/tmp:/bin/sh' >> "$rootfs/etc/passwd"
fi
if ! grep -q ':65532:' "$rootfs/etc/group"; then
  echo 'nonroot:x:65532:' >> "$rootfs/etc/group"
fi
chmod 0644 "$rootfs/etc/passwd" "$rootfs/etc/group"

echo "[4/5] Копирование netgw/ -> /app/netgw..."
(
  cd netgw
  find . -name '*.py' -print0 | xargs -0 -I{} sh -c 'mkdir -p "$1/$(dirname "$2")" && cp "$2" "$1/$2"' _ "$rootfs/app/netgw" {}
)

echo "[5/5] Упаковка слоя и публикация через crane -> ${DEST}..."
mapfile -t top_entries < <(cd "$rootfs" && ls -A)
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=2026-01-01 \
  -C "$rootfs" -cf "$work/layer.tar" "${top_entries[@]}"

crane append -b "$BASE" -f "$work/layer.tar" -t "${DEST}.tmp" >/dev/null
crane mutate "${DEST}.tmp" -t "$DEST" \
  --entrypoint=/usr/bin/env \
  --cmd=python,-m,netgw,egress \
  -l org.opencontainers.image.source=https://github.com/1yes-pro/net-gateway \
  -l org.opencontainers.image.version="$VER" \
  -l org.opencontainers.image.licenses=Apache-2.0 \
  -l org.opencontainers.image.base.name="$BASE" \
  -e PYTHONPATH=/app:/app/vendor \
  -e NETGW_CONFIG=/etc/netgw/gateway.yaml \
  -e PATH=/usr/local/bin:/usr/bin:/bin >/dev/null
crane delete "${DEST}.tmp" 2>/dev/null || true

echo "${DEST}@$(crane digest "$DEST")"
