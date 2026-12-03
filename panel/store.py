from __future__ import annotations

import base64
import json
import os
import secrets
import uuid as uuidlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

try:
    import fcntl
except ImportError:  # Windows 开发环境没有 fcntl
    fcntl = None  # type: ignore[assignment]

from . import settings as cfg
from .models import Candidate, InventoryAddress, NetState, Settings


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _owner_hint() -> tuple[int, int] | None:
    geteuid = getattr(os, "geteuid", None)
    if not geteuid or geteuid() != 0:
        return None
    try:
        import pwd

        entry = pwd.getpwnam("vpnd")
        return entry.pw_uid, entry.pw_gid
    except (ImportError, KeyError):
        return None


def _fix_ownership(path: Path) -> None:
    hint = _owner_hint()
    if hint is not None:
        try:
            os.chown(path, hint[0], hint[1])
        except OSError:
            pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _new_x25519() -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return _b64(priv_raw), _b64(pub_raw)


def _default_settings() -> dict[str, str]:
    private_key, public_key = _new_x25519()
    return {
        "uuid": str(uuidlib.uuid4()),
        "private_key": private_key,
        "public_key": public_key,
        "short_id": secrets.token_hex(8),
        "sni": "swcdn.apple.com",
        "xray_port": "443",
        "node_name": "home",
        "interval_s": "300",
        "sub_token": secrets.token_urlsafe(32),
        "admin_password_hash": "",
        "setup_token": secrets.token_urlsafe(32),
        "session_secret": secrets.token_urlsafe(48),
        "last_scan_at": "",
    }


class _FileLock:
    def __init__(self) -> None:
        cfg.STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        self.path = cfg.STATE_PATH.with_name(cfg.STATE_PATH.name + ".lock")
        self._fh = None

    def __enter__(self) -> "_FileLock":
        self._fh = open(self.path, "a+")
        if fcntl is not None:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc) -> None:
        if self._fh is not None:
            if fcntl is not None:
                try:
                    fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            self._fh.close()
            self._fh = None
        _fix_ownership(self.path)


def _read_raw() -> dict:
    try:
        data = json.loads(cfg.STATE_PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_raw(state: dict) -> None:
    cfg.STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg.STATE_PATH.with_name(cfg.STATE_PATH.name + ".tmp")
    payload = json.dumps(state, ensure_ascii=False, indent=2) + "\n"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    _fix_ownership(tmp)
    os.replace(tmp, cfg.STATE_PATH)
    _fix_ownership(cfg.STATE_PATH)


def _sections(state: dict) -> dict:
    state.setdefault("settings", {})
    state.setdefault("inventory", {})
    state.setdefault("net_state", {})
    return state


def _mutate(fn: Callable[[dict], None]) -> dict:
    with _FileLock():
        state = _sections(_read_raw())
        fn(state)
        _write_raw(state)
        return state


def init_store_sync() -> str:
    def fill(state: dict) -> None:
        for key, value in _default_settings().items():
            state["settings"].setdefault(key, value)

    state = _mutate(fill)
    return state["settings"]["session_secret"]


async def get_all_settings() -> dict[str, str]:
    return dict(_read_raw().get("settings") or {})


async def get_settings_obj() -> Settings:
    return Settings.from_dict(await get_all_settings())


async def set_setting(key: str, value: str) -> None:
    await set_settings({key: value})


async def set_settings(values: dict[str, str]) -> None:
    def apply(state: dict) -> None:
        for key, value in values.items():
            state["settings"][key] = value

    _mutate(apply)


async def record_net_state(
    family: int,
    address: str | None,
    source: str | None,
    error: str | None,
) -> None:
    now = utcnow()

    def apply(state: dict) -> None:
        key = str(family)
        old = state["net_state"].get(key) or {}
        state["net_state"][key] = {
            "address": address or old.get("address"),
            "source": source if address else old.get("source"),
            "checked_at": now if address else old.get("checked_at"),
            "last_attempt_at": now,
            "last_error": error,
        }

    _mutate(apply)


async def get_net_states() -> list[NetState]:
    data = _read_raw().get("net_state") or {}
    states: list[NetState] = []
    for family in (4, 6):
        item = data.get(str(family))
        if not item:
            continue
        states.append(
            NetState(
                family,
                item.get("address"),
                item.get("source"),
                item.get("checked_at"),
                item.get("last_attempt_at"),
                item.get("last_error"),
            )
        )
    return states


async def upsert_inventory(candidates: Iterable[Candidate], now: str) -> None:
    def apply(state: dict) -> None:
        inventory = state["inventory"]
        for candidate in candidates:
            existing = inventory.get(candidate.address) or {}
            inventory[candidate.address] = {
                "family": candidate.family,
                "iface": candidate.iface,
                "stable": bool(candidate.stable),
                "egress_verified": bool(existing.get("egress_verified", False)),
                "enabled": bool(existing.get("enabled", False)),
                "last_seen": now,
            }

    _mutate(apply)


async def list_inventory() -> list[InventoryAddress]:
    data = _read_raw().get("inventory") or {}
    items: list[InventoryAddress] = []
    for address, item in data.items():
        items.append(
            InventoryAddress(
                address=address,
                family=int(item.get("family", 4)),
                iface=str(item.get("iface") or ""),
                stable=bool(item.get("stable", True)),
                egress_verified=bool(item.get("egress_verified", False)),
                enabled=bool(item.get("enabled", False)),
                last_seen=str(item.get("last_seen") or ""),
            )
        )
    items.sort(key=lambda i: (i.family, i.address))
    return items


async def set_enabled(address: str, enabled: bool) -> None:
    def apply(state: dict) -> None:
        item = state["inventory"].get(address)
        if item is not None:
            item["enabled"] = bool(enabled)

    _mutate(apply)


async def mark_egress_verified(address: str) -> None:
    def apply(state: dict) -> None:
        item = state["inventory"].get(address)
        if item is not None:
            item["egress_verified"] = True

    _mutate(apply)


async def set_admin_password(password_hash: str) -> None:
    await set_setting("admin_password_hash", password_hash)
