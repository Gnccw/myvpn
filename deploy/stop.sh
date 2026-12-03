#!/usr/bin/env bash
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "请用 root 运行" >&2; exit 1; }
systemctl stop vpnd-panel xray
echo "已停止。服务仍处于开机自启状态；如需取消：systemctl disable vpnd-panel xray"
