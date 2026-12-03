#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "请用 root 运行：sudo $0" >&2
  exit 1
fi

APP=/opt/vpnd
SRC=$(cd "$(dirname "$0")/.." && pwd)

if ! command -v python3 >/dev/null 2>&1; then
  echo "缺少 python3" >&2
  exit 1
fi

if ! python3 -c "import ensurepip" >/dev/null 2>&1; then
  echo "缺少 python3-venv，请先安装：apt install -y python3.12-venv" >&2
  exit 1
fi

if ! id vpnd >/dev/null 2>&1; then
  useradd --system --home-dir "$APP" --shell /usr/sbin/nologin vpnd
fi

install -d -m 0700 -o vpnd -g vpnd "$APP"

if [[ "$SRC" != "$APP" ]]; then
  tar -C "$SRC" \
    --exclude=.git \
    --exclude=.venv \
    --exclude=__pycache__ \
    --exclude=.pytest_cache \
    --exclude='*.pyc' \
    --exclude=state.json \
    --exclude=state.json.lock \
    --exclude=state.json.tmp \
    --exclude=xray.tmp.json \
    --exclude=xray.json \
    --exclude=xray.json.bak \
    --exclude=usage.json \
    --exclude=usage.json.tmp \
    --exclude=xray-access.log \
    --exclude='xray-access.log.*' \
    --exclude=.xray-config-version \
    -cf - . | tar -C "$APP" -xf -
fi

chown -R vpnd:vpnd "$APP"

if [[ ! -x "$APP/.venv/bin/python" ]]; then
  python3 -m venv "$APP/.venv" || {
    echo "venv 创建失败，请安装 python3.12-venv 后重试" >&2
    exit 1
  }
fi

"$APP/.venv/bin/pip" install --upgrade pip >/dev/null
"$APP/.venv/bin/pip" install -e "$APP"

install -d -m 0755 -o root -g root "$APP/bin"
install -d -m 0700 -o root -g root "$APP/tmp"
chown -R root:root "$APP/bin"

install -m 0644 "$SRC/deploy/xray.service" /etc/systemd/system/xray.service
install -m 0644 "$SRC/deploy/vpnd-panel.service" /etc/systemd/system/vpnd-panel.service
sed -i 's/\r$//' /etc/systemd/system/xray.service /etc/systemd/system/vpnd-panel.service

SYSTEMCTL=$(command -v systemctl)
cat > /etc/sudoers.d/vpnd-panel <<EOF
Defaults:vpnd !requiretty
vpnd ALL=(root) NOPASSWD: $SYSTEMCTL restart xray, $SYSTEMCTL is-active xray
EOF
chmod 0440 /etc/sudoers.d/vpnd-panel
visudo -cf /etc/sudoers.d/vpnd-panel >/dev/null

# 访问日志已改为 /run 下的临时文件，清理旧版持久日志与轮转配置。
rm -f /etc/logrotate.d/vpnd-xray
rm -f "$APP"/xray-access.log "$APP"/xray-access.log.*

install -d -m 0755 "$APP/deploy"
install -m 0755 "$SRC"/deploy/start.sh "$SRC"/deploy/stop.sh \
  "$SRC"/deploy/restart.sh "$SRC"/deploy/status.sh "$APP/deploy/"
sed -i 's/\r$//' "$APP"/deploy/*.sh

systemctl daemon-reload
systemctl enable vpnd-panel >/dev/null
systemctl enable xray >/dev/null

echo
echo "安装完成。执行：$APP/deploy/start.sh"
