from __future__ import annotations

import os
from pathlib import Path

APP_DIR = Path(os.environ.get("VPND_APP_DIR", "/opt/vpnd"))
STATE_PATH = Path(os.environ.get("VPND_STATE", str(APP_DIR / "state.json")))
XRAY_BIN = Path(os.environ.get("VPND_XRAY_BIN", str(APP_DIR / "bin" / "xray")))
XRAY_CONFIG = Path(os.environ.get("VPND_XRAY_CONFIG", str(APP_DIR / "xray.json")))
TMP_DIR = Path(os.environ.get("VPND_TMP_DIR", str(APP_DIR / "tmp")))

PANEL_HOST = os.environ.get("VPND_PANEL_HOST", "0.0.0.0")
PANEL_PORT = int(os.environ.get("VPND_PANEL_PORT", "18443"))
SESSION_COOKIE = "vpnd_session"

CERT_DIR = Path(os.environ.get("VPND_CERT_DIR", str(APP_DIR / "certs")))
CERT_PATH = CERT_DIR / "panel.crt"
KEY_PATH = CERT_DIR / "panel.key"
CERT_DAYS = 3650

XRAY_ACCESS_LOG = Path(
    os.environ.get("VPND_XRAY_ACCESS_LOG", "/run/vpnd/xray-access.log")
)
XRAY_ERROR_LOG = Path(
    os.environ.get("VPND_XRAY_ERROR_LOG", "/run/vpnd/xray-error.log")
)
XRAY_CONFIG_STAMP = Path(
    os.environ.get("VPND_XRAY_STAMP", str(APP_DIR / ".xray-config-version"))
)
XRAY_API_PORT = int(os.environ.get("VPND_XRAY_API_PORT", "10085"))
XRAY_API_ADDR = f"127.0.0.1:{XRAY_API_PORT}"
USAGE_PATH = Path(os.environ.get("VPND_USAGE", str(APP_DIR / "usage.json")))

# Optional mirror prefix, e.g. https://mirror.example.com/xray
DOWNLOAD_BASE = os.environ.get("VPND_DOWNLOAD_BASE", "").rstrip("/")

GITHUB_API_LATEST = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
GITHUB_API_TAG = "https://api.github.com/repos/XTLS/Xray-core/releases/tags/{tag}"
GITHUB_DOWNLOAD = "https://github.com/XTLS/Xray-core/releases/download/{tag}/{asset}"
