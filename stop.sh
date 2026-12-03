#!/usr/bin/env bash
# 唯一停止入口：sudo bash stop.sh（与 start.sh 对应）
# 停止 Xray 与面板；服务仍保留开机自启，重启服务器后会自动拉起。
# 取消开机自启：sudo bash stop.sh --disable
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "需要 root，正在通过 sudo 重新执行..."
  exec sudo bash "$0" "$@"
fi

if [[ "${1:-}" == "--disable" ]]; then
  systemctl disable vpnd-panel xray 2>/dev/null || true
  echo "已取消开机自启"
fi

systemctl stop vpnd-panel xray 2>/dev/null || true

echo "已停止。再次启动：sudo bash start.sh"
