#!/usr/bin/env bash
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "请用 root 运行" >&2; exit 1; }
systemctl restart xray vpnd-panel
echo "已重启"
