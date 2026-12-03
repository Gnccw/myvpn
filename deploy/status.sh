#!/usr/bin/env bash
set -uo pipefail

systemctl --no-pager status xray vpnd-panel || true
echo
if curl -fsS --max-time 3 --cacert /opt/vpnd/certs/panel.crt https://127.0.0.1:18443/healthz; then
  echo
else
  echo "面板无响应"
fi
if command -v openssl >/dev/null 2>&1 && [[ -f /opt/vpnd/certs/panel.crt ]]; then
  echo "证书到期：$(openssl x509 -enddate -noout -in /opt/vpnd/certs/panel.crt 2>/dev/null | cut -d= -f2)"
fi
