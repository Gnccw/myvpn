from __future__ import annotations

import json
from dataclasses import dataclass

FLOW = "xtls-rprx-vision"


@dataclass(frozen=True)
class Settings:
    uuid: str
    private_key: str
    public_key: str
    short_id: str
    sni: str
    xray_port: int
    node_name: str
    interval_s: int
    sub_token: str
    admin_password_hash: str
    session_secret: str
    setup_token: str = ""
    upstream_link: str = ""
    upstream_targets: str = ""
    upstream_global: bool = False
    upstream_enabled: bool = True
    # upstream_link 是当前选中的那条，必须属于 upstream_links
    upstream_links: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, d: dict[str, str]) -> "Settings":
        return cls(
            uuid=d["uuid"],
            private_key=d["private_key"],
            public_key=d["public_key"],
            short_id=d["short_id"],
            sni=d["sni"],
            xray_port=int(d.get("xray_port", "443")),
            node_name=d.get("node_name", "home"),
            interval_s=int(d.get("interval_s", "300")),
            sub_token=d["sub_token"],
            admin_password_hash=d.get("admin_password_hash", ""),
            session_secret=d["session_secret"],
            setup_token=d.get("setup_token", ""),
            upstream_link=d.get("upstream_link", ""),
            upstream_targets=d.get("upstream_targets", ""),
            upstream_global=d.get("upstream_global", "") == "1",
            upstream_enabled=d.get("upstream_enabled", "1") == "1",
            upstream_links=_upstream_links(d),
        )


def _upstream_links(d: dict[str, str]) -> tuple[str, ...]:
    raw = d.get("upstream_links", "")
    if not raw:
        legacy = d.get("upstream_link", "")
        return (legacy,) if legacy else ()
    try:
        items = json.loads(raw)
    except json.JSONDecodeError:
        return ()
    if not isinstance(items, list):
        return ()
    return tuple(item for item in items if isinstance(item, str) and item)


@dataclass(frozen=True)
class Candidate:
    address: str
    family: int
    iface: str
    stable: bool = True


@dataclass(frozen=True)
class InventoryAddress:
    address: str
    family: int
    iface: str
    stable: bool
    egress_verified: bool
    enabled: bool
    last_seen: str


@dataclass(frozen=True)
class EgressResult:
    family: int
    address: str | None
    source: str | None
    error: str | None = None


@dataclass(frozen=True)
class NetState:
    family: int
    address: str | None
    source: str | None
    checked_at: str | None
    last_attempt_at: str | None
    last_error: str | None


@dataclass(frozen=True)
class CoreResult:
    version: str
    changed: bool
    message: str = ""


@dataclass(frozen=True)
class ApplyResult:
    ok: bool
    message: str
