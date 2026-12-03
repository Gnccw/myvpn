from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import os
import platform
import re
import secrets
import shutil
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path

import aiohttp

from . import store as db
from . import settings as cfg
from .models import CoreResult, Settings
from .xray import CONFIG_VERSION, render_config

log = logging.getLogger("vpnd.core")


class CoreError(RuntimeError):
    pass


ARCH_MAP = {
    "x86_64": "Xray-linux-64.zip",
    "amd64": "Xray-linux-64.zip",
    "aarch64": "Xray-linux-arm64-v8a.zip",
    "arm64": "Xray-linux-arm64-v8a.zip",
    "armv7l": "Xray-linux-arm32-v7a.zip",
    "armv6l": "Xray-linux-arm32-v7a.zip",
    "i386": "Xray-linux-32.zip",
    "i686": "Xray-linux-32.zip",
    "riscv64": "Xray-linux-riscv64.zip",
    "s390x": "Xray-linux-s390x.zip",
}


@dataclass(frozen=True)
class ReleaseInfo:
    tag: str
    asset_name: str
    asset_url: str
    dgst_url: str


def asset_name_for_machine(machine: str | None = None) -> str:
    name = (machine or platform.machine() or "").lower()
    return ARCH_MAP.get(name, "Xray-linux-64.zip")


def _chown_user(path: Path) -> None:
    geteuid = getattr(os, "geteuid", None)
    if not geteuid or geteuid() != 0:
        return
    try:
        import pwd

        entry = pwd.getpwnam("vpnd")
    except (ImportError, KeyError):
        return
    try:
        os.chown(path, entry.pw_uid, entry.pw_gid)
    except OSError:
        pass


def _chown_vpnd(path: Path) -> None:
    _chown_user(path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _ensure_tmp_log(path: Path) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.touch()
        os.chmod(path, 0o660)
        _chown_user(path)
    except OSError as exc:
        log.warning("log setup failed for %s: %s", path, exc)


def _ensure_access_log() -> None:
    _ensure_tmp_log(cfg.XRAY_ACCESS_LOG)
    _ensure_tmp_log(cfg.XRAY_ERROR_LOG)


def _remove_legacy_access_logs() -> None:
    base = cfg.APP_DIR / "xray-access.log"
    for path in [base, *base.parent.glob(base.name + ".*")]:
        try:
            path.unlink()
        except OSError:
            pass


def _stamp_value() -> str:
    try:
        return cfg.XRAY_CONFIG_STAMP.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _write_stamp() -> None:
    tmp = cfg.XRAY_CONFIG_STAMP.with_name(cfg.XRAY_CONFIG_STAMP.name + ".tmp")
    tmp.write_text(f"{CONFIG_VERSION}\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, cfg.XRAY_CONFIG_STAMP)
    _chown_vpnd(cfg.XRAY_CONFIG_STAMP)


def _ensure_config(values: dict[str, str]) -> None:
    cfg.XRAY_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    _remove_legacy_access_logs()
    _ensure_access_log()
    if cfg.XRAY_CONFIG.exists() and _stamp_value() == str(CONFIG_VERSION):
        _chown_vpnd(cfg.XRAY_CONFIG)
        return
    settings_obj = Settings.from_dict(values)
    tmp = cfg.XRAY_CONFIG.with_name(
        cfg.XRAY_CONFIG.stem + ".tmp" + cfg.XRAY_CONFIG.suffix
    )
    tmp.write_text(
        json.dumps(render_config(settings_obj), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(tmp, 0o600)
    os.replace(tmp, cfg.XRAY_CONFIG)
    _chown_vpnd(cfg.XRAY_CONFIG)
    _write_stamp()


async def ensure_config() -> None:
    _ensure_config(await db.get_all_settings())


async def _get_json(url: str) -> dict:
    timeout = aiohttp.ClientTimeout(total=20)
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "vpnd-panel",
    }
    async with aiohttp.ClientSession(timeout=timeout, headers=headers) as sess:
        async with sess.get(url) as resp:
            if resp.status != 200:
                raise CoreError(f"GitHub API {resp.status}: {url}")
            return await resp.json()


async def _get_bytes(url: str) -> bytes:
    timeout = aiohttp.ClientTimeout(total=180)
    async with aiohttp.ClientSession(timeout=timeout) as sess:
        async with sess.get(url) as resp:
            if resp.status != 200:
                raise CoreError(f"下载失败 {resp.status}: {url}")
            return await resp.read()


async def _get_text(url: str) -> str:
    timeout = aiohttp.ClientTimeout(total=30)
    async with aiohttp.ClientSession(timeout=timeout) as sess:
        async with sess.get(url) as resp:
            if resp.status != 200:
                raise CoreError(f"下载失败 {resp.status}: {url}")
            return await resp.text()


async def resolve_release(version: str | None = None) -> ReleaseInfo:
    asset = asset_name_for_machine()
    tag = version.strip() if version else ""
    if tag and not tag.startswith("v"):
        tag = "v" + tag

    try:
        api = cfg.GITHUB_API_TAG.format(tag=tag) if tag else cfg.GITHUB_API_LATEST
        data = await _get_json(api)
    except Exception as exc:
        if not tag:
            raise CoreError(f"无法获取最新版本：{exc}") from exc
        base = (
            f"{cfg.DOWNLOAD_BASE}/{tag}"
            if cfg.DOWNLOAD_BASE
            else f"https://github.com/XTLS/Xray-core/releases/download/{tag}"
        )
        return ReleaseInfo(tag, asset, f"{base}/{asset}", f"{base}/{asset}.dgst")

    assets = data.get("assets") or []
    actual_tag = data.get("tag_name") or tag or "latest"
    linux_zips = [
        a
        for a in assets
        if a.get("name", "").endswith(".zip")
        and "linux" in a.get("name", "").lower()
    ]
    match = next((a for a in linux_zips if a["name"] == asset), None)
    if match is None:
        key = asset.replace("Xray-linux-", "").replace(".zip", "")
        match = next((a for a in linux_zips if key in a["name"]), None)
    if match is None:
        raise CoreError(
            f"release {actual_tag} 中没有适配 {platform.machine()} 的 Linux 包"
        )

    if cfg.DOWNLOAD_BASE:
        asset_url = f"{cfg.DOWNLOAD_BASE}/{actual_tag}/{match['name']}"
        dgst_url = asset_url + ".dgst"
    else:
        asset_url = match["browser_download_url"]
        dgst_asset = next(
            (a for a in assets if a.get("name") == match["name"] + ".dgst"), None
        )
        dgst_url = (
            dgst_asset["browser_download_url"]
            if dgst_asset
            else asset_url + ".dgst"
        )
    return ReleaseInfo(actual_tag, match["name"], asset_url, dgst_url)


def parse_dgst(text: str) -> str:
    match = re.search(r"\b([0-9a-fA-F]{64})\b", text)
    if not match:
        raise CoreError("校验文件中没有 SHA-256")
    return match.group(1).lower()


def extract_binary(zip_bytes: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        names = [
            n
            for n in zf.namelist()
            if Path(n).name == "xray" and not n.endswith("/")
        ]
        if not names:
            raise CoreError("发布包中没有 xray 可执行文件")
        return zf.read(names[0])


def version_of(binary: Path) -> str:
    proc = subprocess.run(
        [str(binary), "version"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        output = (proc.stdout or "") + (proc.stderr or "")
        raise CoreError(f"xray version 失败：{output.strip()[:300]}")
    match = re.search(r"Xray\s+v?([0-9][0-9A-Za-z.\-+]*)", proc.stdout or proc.stderr)
    if not match:
        raise CoreError("无法解析 xray 版本输出")
    return match.group(1)


def current_version(binary: Path | None = None) -> str | None:
    path = Path(binary or cfg.XRAY_BIN)
    if not path.exists():
        return None
    try:
        return version_of(path)
    except Exception:
        return None


async def download_core(version: str | None = None) -> CoreResult:
    info = await resolve_release(version)
    zip_bytes, dgst_text = await asyncio.gather(
        _get_bytes(info.asset_url),
        _get_text(info.dgst_url),
    )
    expected = parse_dgst(dgst_text)
    actual = hashlib.sha256(zip_bytes).hexdigest()
    if not secrets.compare_digest(expected, actual):
        raise CoreError(
            f"SHA-256 校验失败（期望 {expected}，实际 {actual}）"
        )

    binary = extract_binary(zip_bytes)
    cfg.TMP_DIR.mkdir(parents=True, exist_ok=True)
    cfg.XRAY_BIN.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg.TMP_DIR / f"xray-{secrets.token_hex(4)}"
    tmp.write_bytes(binary)
    os.chmod(tmp, 0o755)
    installed = version_of(tmp)

    if cfg.XRAY_BIN.exists():
        shutil.copy2(
            cfg.XRAY_BIN, cfg.XRAY_BIN.with_name(cfg.XRAY_BIN.name + ".bak")
        )
    os.replace(tmp, cfg.XRAY_BIN)
    os.chmod(cfg.XRAY_BIN, 0o755)

    return CoreResult(installed, True, f"已安装 {info.tag}")


async def ensure_core() -> CoreResult:
    installed = current_version()
    values = await db.get_all_settings()
    if installed:
        _ensure_config(values)
        return CoreResult(installed, False, "核心已就绪")
    result = await download_core(None)
    _ensure_config(await db.get_all_settings())
    return result
