#!/usr/bin/env bash
set -euo pipefail

APP=/opt/vpnd

[[ $EUID -eq 0 ]] || { echo "请用 root 运行：sudo $0" >&2; exit 1; }
[[ -x "$APP/.venv/bin/python" ]] || { echo "缺少 venv，请先执行 bootstrap.sh" >&2; exit 1; }

cd "$APP"
if ! "$APP/.venv/bin/python" -m panel.cli ensure-core; then
  echo "核心准备失败，面板仍会启动；请在面板中查看错误并用 install-core 重试。" >&2
fi
if ! "$APP/.venv/bin/python" -m panel.cli ensure-cert; then
  echo "TLS 证书准备失败，面板无法以 HTTPS 启动。" >&2
  exit 1
fi

systemctl daemon-reload
systemctl enable xray >/dev/null 2>&1 || true
systemctl enable vpnd-panel >/dev/null 2>&1 || true
systemctl restart xray || true
systemctl restart vpnd-panel

ok=0
for _ in {1..20}; do
  if curl -fsS --max-time 2 --cacert "$APP/certs/panel.crt" \
      https://127.0.0.1:18443/healthz >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 1
done
[[ $ok -eq 1 ]] || {
  echo "面板健康检查失败：journalctl -u vpnd-panel -n 50" >&2
  exit 1
}

IP=""
if command -v ip >/dev/null 2>&1; then
  IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="src") {print $(i+1); exit}}' || true)
fi
if [[ -z "${IP:-}" ]]; then
  IP=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
fi
echo "面板地址：https://${IP:-<VPS_IP>}:18443"
echo "自签名证书：首次访问浏览器会提示不受信任，属正常现象；登录页可下载证书导入系统信任。"

SETUP_URLS=$("$APP/.venv/bin/python" -m panel.cli setup-url 2>/dev/null || true)
if [[ -n "${SETUP_URLS:-}" ]]; then
  echo "首次初始化链接（一次性，设置密码后失效）："
  printf '%s\n' "$SETUP_URLS"
fi

systemctl --no-pager --lines=0 status xray vpnd-panel || true
