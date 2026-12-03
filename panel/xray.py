from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Callable

from . import settings as cfg
from .asyncutil import get_lock
from .models import ApplyResult, FLOW, Settings
from .upstream import (
    UpstreamError,
    normalize_targets,
    parse_vless_link,
    routing_entries,
)

CONFIG_VERSION = 2
INBOUND_TAG = "vless-in"
API_TAG = "api"
UPSTREAM_TAG = "upstream"


def _parse_upstream(link: str):
    """启动时也要跑，存储的链接无法解析就按未配置处理，不让整个配置生成失败。"""
    if not link:
        return None
    try:
        return parse_vless_link(link)
    except UpstreamError:
        return None


def render_config(s: Settings) -> dict:
    # 分流关闭时完全不写上游出站和规则，所有流量直连。
    upstream = _parse_upstream(s.upstream_link) if s.upstream_enabled else None
    domains, ips = [], []
    if upstream is not None and not s.upstream_global:
        domains, ips = routing_entries(normalize_targets(s.upstream_targets))
    config = {
        "log": {
            # Xray 只有在 info 级别才写访问日志；运行日志也放 tmpfs，避免落盘。
            "loglevel": "info",
            "access": str(cfg.XRAY_ACCESS_LOG),
            "error": str(cfg.XRAY_ERROR_LOG),
        },
        "stats": {},
        "api": {"tag": API_TAG, "services": ["StatsService"]},
        "policy": {
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
            }
        },
        "inbounds": [
            {
                "listen": "::",
                "port": s.xray_port,
                "protocol": "vless",
                "tag": INBOUND_TAG,
                "settings": {
                    "decryption": "none",
                    "clients": [{"id": s.uuid, "flow": FLOW}],
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": f"{s.sni}:443",
                        "xver": 0,
                        "serverNames": [s.sni],
                        "privateKey": s.private_key,
                        "shortIds": [s.short_id],
                        "spiderX": "/",
                    },
                },
            },
            {
                "listen": "127.0.0.1",
                "port": cfg.XRAY_API_PORT,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
                "tag": API_TAG,
            },
        ],
        "outbounds": [{"protocol": "freedom"}],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": [API_TAG],
                    "outboundTag": API_TAG,
                }
            ]
        },
    }
    if upstream is not None:
        config["outbounds"].append({**upstream.outbound, "tag": UPSTREAM_TAG})
    if upstream is not None and s.upstream_global:
        config["routing"]["rules"].append(
            {"type": "field", "network": "tcp,udp", "outboundTag": UPSTREAM_TAG}
        )
    if domains:
        config["inbounds"][0]["sniffing"] = {
            "enabled": True,
            "destOverride": ["http", "tls", "quic"],
            "routeOnly": True,
        }
        config["routing"]["rules"].append(
            {"type": "field", "domain": domains, "outboundTag": UPSTREAM_TAG}
        )
    if ips:
        config["routing"]["rules"].append(
            {"type": "field", "ip": ips, "outboundTag": UPSTREAM_TAG}
        )
    return config


def _write_stamp(path: Path) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(f"{CONFIG_VERSION}\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _default_run(cmd: list[str]) -> tuple[int, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


def _default_restart() -> tuple[int, str]:
    if _is_root():
        return _default_run(["systemctl", "restart", "xray"])
    return _default_run(["sudo", "-n", "systemctl", "restart", "xray"])


def _default_is_active() -> bool:
    try:
        proc = subprocess.run(
            ["systemctl", "is-active", "--quiet", "xray"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _default_port_open(port: int) -> bool:
    for host in ("127.0.0.1", "::1"):
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return True
        except OSError:
            continue
    return False


def service_active() -> bool:
    return _default_is_active()


def _restore(config_path: Path, backup: Path, had_config: bool) -> None:
    try:
        if had_config and backup.exists():
            shutil.copy2(backup, config_path)
        elif not had_config:
            config_path.unlink(missing_ok=True)
    except Exception:
        pass


async def apply(
    s: Settings,
    *,
    run_test: Callable[[list[str]], tuple[int, str]] | None = None,
    restart: Callable[[], tuple[int, str]] | None = None,
    is_active: Callable[[], bool] | None = None,
    port_open: Callable[[int], bool] | None = None,
    config_path: Path | None = None,
    backup_path: Path | None = None,
    stamp_path: Path | None = None,
) -> ApplyResult:
    config_path = Path(config_path or cfg.XRAY_CONFIG)
    backup = (
        Path(backup_path)
        if backup_path
        else config_path.with_name(config_path.name + ".bak")
    )
    stamp = (
        Path(stamp_path)
        if stamp_path
        else config_path.with_name(cfg.XRAY_CONFIG_STAMP.name)
    )
    run_test = run_test or _default_run
    restart = restart or _default_restart
    is_active = is_active or _default_is_active
    port_open = port_open or _default_port_open

    async with get_lock("xray-apply"):
        config_path.parent.mkdir(parents=True, exist_ok=True)
        # 扩展名必须是 .json：xray run -test 按扩展名识别格式，".tmp" 会被拒。
        tmp = config_path.with_name(config_path.stem + ".tmp" + config_path.suffix)
        tmp.write_text(
            json.dumps(render_config(s), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.chmod(tmp, 0o600)

        try:
            code, output = run_test(
                [str(cfg.XRAY_BIN), "run", "-test", "-c", str(tmp)]
            )
        except Exception as exc:
            tmp.unlink(missing_ok=True)
            return ApplyResult(False, f"无法执行核心校验：{exc}")
        if code != 0:
            tmp.unlink(missing_ok=True)
            return ApplyResult(
                False, f"配置校验失败：{output.strip()[-500:] or code}"
            )

        had_config = config_path.exists()
        if had_config:
            shutil.copy2(config_path, backup)
        os.replace(tmp, config_path)
        os.chmod(config_path, 0o600)

        try:
            code, output = restart()
        except Exception as exc:
            _restore(config_path, backup, had_config)
            return ApplyResult(False, f"重启失败，已回滚：{exc}")
        if code != 0:
            _restore(config_path, backup, had_config)
            try:
                restart()
            except Exception:
                pass
            return ApplyResult(
                False, f"重启失败，已回滚：{output.strip()[-500:] or code}"
            )

        for _ in range(10):
            try:
                healthy = is_active() and port_open(s.xray_port)
            except Exception:
                healthy = False
            if healthy:
                _write_stamp(stamp)
                return ApplyResult(True, "配置已生效")
            await asyncio.sleep(0.2)

        _restore(config_path, backup, had_config)
        try:
            restart()
        except Exception:
            pass
        return ApplyResult(False, "重启后健康检查失败，已回滚")
