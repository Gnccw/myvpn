#!/usr/bin/env bash
# 唯一入口：sudo bash start.sh
# 首次运行会安装依赖、执行 bootstrap；之后运行只做增量重建和启动。
# 强制重装：sudo bash start.sh --rebuild
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "需要 root，正在通过 sudo 重新执行..."
  exec sudo bash "$0" "$@"
fi

SRC=$(cd "$(dirname "$0")" && pwd)
APP=/opt/vpnd

if [[ "${1:-}" == "--rebuild" ]]; then
  rm -f "$APP/.install-hash"
fi

# 1. 系统依赖：只在缺失时安装
need_apt=0
command -v curl >/dev/null 2>&1 || need_apt=1
command -v tar >/dev/null 2>&1 || need_apt=1
python3 -c "import ensurepip" >/dev/null 2>&1 || need_apt=1
if [[ $need_apt -eq 1 ]]; then
  command -v apt-get >/dev/null 2>&1 || {
    echo "缺少 python3-venv/curl/tar，且系统没有 apt-get" >&2
    exit 1
  }
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  command -v python3 >/dev/null 2>&1 || apt-get install -y python3
  PYVER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
  apt-get install -y "python3.${PYVER#*.}-venv" curl iproute2
fi

# 2. 代码或依赖变化时重建；否则跳过 bootstrap
SOURCE_HASH=$(tar -C "$SRC" \
  --exclude=__pycache__ \
  --exclude='*.pyc' \
  --exclude=.venv \
  --mtime='@0' --owner=0 --group=0 --numeric-owner --sort=name \
  -cf - panel pyproject.toml deploy | sha256sum | awk '{print $1}')
INSTALLED_HASH=""
if [[ -f "$APP/.install-hash" ]]; then
  INSTALLED_HASH=$(cat "$APP/.install-hash" 2>/dev/null || true)
fi

if [[ ! -x "$APP/.venv/bin/python" || ! -x "$APP/.venv/bin/uvicorn" || "$SOURCE_HASH" != "$INSTALLED_HASH" ]]; then
  echo "安装或更新到 $APP ..."
  bash "$SRC/deploy/bootstrap.sh"
  printf '%s\n' "$SOURCE_HASH" > "$APP/.install-hash"
  chown vpnd:vpnd "$APP/.install-hash" 2>/dev/null || true
  chmod 0600 "$APP/.install-hash" 2>/dev/null || true
else
  echo "代码未变化，跳过重新安装"
fi

# 3. 启动并健康检查
bash "$APP/deploy/start.sh"
