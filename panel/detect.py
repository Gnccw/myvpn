from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import random
import socket
import subprocess
from typing import Awaitable, Callable

import aiohttp

from . import store
from .asyncutil import get_lock
from .models import Candidate, EgressResult

log = logging.getLogger("vpnd.detect")

ECHO_SOURCES = {
    4: [
        "https://api.ipify.org",
        "https://ipv4.icanhazip.com",
        "https://ifconfig.co/ip",
    ],
    6: [
        "https://ipv6.icanhazip.com",
        "https://v6.ident.me",
        "https://ifconfig.co/ip",
    ],
}

EXCLUDED_IFACE_PREFIXES = (
    "docker",
    "veth",
    "br-",
    "virbr",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "cni",
    "flannel",
)

CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _excluded_iface(name: str) -> bool:
    if not name or name == "lo":
        return True
    return any(name.startswith(prefix) for prefix in EXCLUDED_IFACE_PREFIXES)


def parse_ip_json(data: list[dict]) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    for link in data or []:
        ifname = link.get("ifname") or ""
        if _excluded_iface(ifname):
            continue
        link_flags = set(link.get("flags") or [])
        if "LOOPBACK" in link_flags:
            continue
        for ai in link.get("addr_info") or []:
            family_name = ai.get("family")
            if family_name not in ("inet", "inet6"):
                continue
            family = 4 if family_name == "inet" else 6
            local = ai.get("local")
            if not local or ai.get("scope") != "global":
                continue
            af_flags = set(ai.get("flags") or [])
            if ai.get("temporary"):
                af_flags.add("temporary")
            if ai.get("deprecated"):
                af_flags.add("deprecated")
            if family == 6 and ({"temporary", "deprecated"} & af_flags):
                continue
            try:
                ip = ipaddress.ip_address(local)
            except ValueError:
                continue
            if ip.version != family or not ip.is_global:
                continue
            if family == 4 and ip in CGNAT:
                continue
            prefixlen = ai.get("prefixlen", 32 if family == 4 else 128)
            if family == 4 and prefixlen <= 30:
                try:
                    net = ipaddress.ip_network(f"{local}/{prefixlen}", strict=False)
                except ValueError:
                    continue
                if ip == net.network_address or ip == net.broadcast_address:
                    continue
            elif family == 6 and prefixlen < 128:
                try:
                    net = ipaddress.ip_network(f"{local}/{prefixlen}", strict=False)
                except ValueError:
                    continue
                if ip == net.network_address:
                    continue
            address = str(ip)
            if address in seen:
                continue
            seen.add(address)
            out.append(
                Candidate(
                    address=address,
                    family=family,
                    iface=ifname,
                    stable=not ({"temporary", "deprecated"} & af_flags),
                )
            )
    return out


def list_local_candidates() -> list[Candidate]:
    try:
        proc = subprocess.run(
            ["ip", "-j", "addr"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        log.warning("ip addr failed: %s", exc)
        return []
    if proc.returncode != 0:
        log.warning("ip addr exited %s: %s", proc.returncode, proc.stderr.strip())
        return []
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        log.warning("ip addr returned invalid json: %s", exc)
        return []
    return parse_ip_json(data)


async def _fetch(url: str, family: int) -> str:
    fam = socket.AF_INET6 if family == 6 else socket.AF_INET
    connector = aiohttp.TCPConnector(family=fam)
    timeout = aiohttp.ClientTimeout(total=5)
    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as sess:
        async with sess.get(url) as resp:
            resp.raise_for_status()
            return (await resp.text()).strip()


async def probe_egress(
    family: int,
    fetch: Callable[[str, int], Awaitable[str]] | None = None,
) -> EgressResult:
    fetch = fetch or _fetch
    last_error: str | None = None
    for url in ECHO_SOURCES[family]:
        try:
            text = await fetch(url, family)
            ip = ipaddress.ip_address(text)
            if ip.version != family or not ip.is_global:
                last_error = f"{url}: unexpected address {text!r}"
                continue
            if family == 4 and ip in CGNAT:
                last_error = f"{url}: CGNAT address {text}"
                continue
            return EgressResult(family, str(ip), url, None)
        except Exception as exc:
            last_error = f"{url}: {exc}"
    return EgressResult(family, None, None, last_error)


async def scan_and_store(
    *,
    local_lister: Callable[[], list[Candidate]] | None = None,
    probe: Callable[[int], Awaitable[EgressResult]] | None = None,
) -> None:
    async with get_lock("detect-scan"):
        now = store.utcnow()
        lister = local_lister or list_local_candidates
        prober = probe or probe_egress

        candidates = list(lister())
        egress: dict[int, EgressResult] = {}
        for family in (4, 6):
            try:
                egress[family] = await prober(family)
            except Exception as exc:
                egress[family] = EgressResult(family, None, None, str(exc))

        known = {c.address for c in candidates}
        for result in egress.values():
            if result.address and result.address not in known:
                candidates.append(
                    Candidate(
                        address=result.address,
                        family=result.family,
                        iface="egress",
                        stable=True,
                    )
                )
                known.add(result.address)

        before = await store.list_inventory()
        await store.upsert_inventory(candidates, now)

        for family, result in egress.items():
            await store.record_net_state(
                family, result.address, result.source, result.error
            )
            if result.address:
                await store.mark_egress_verified(result.address)

        inventory = await store.list_inventory()
        # 自动发布规则：
        # - 首次扫描：每个族发布一个首选地址。
        # - 原已发布地址消失（换 IP）：该族自动发布新的首选地址。
        # - 用户手动关闭某族全部地址后，不再自动打开。
        for family in (4, 6):
            had_enabled = any(i.enabled for i in before if i.family == family)
            fresh = [
                item
                for item in inventory
                if item.family == family
                and item.stable
                and item.last_seen == now
            ]
            if not fresh or any(item.enabled for item in fresh):
                continue
            if before and not had_enabled:
                continue
            preferred = next(
                (i for i in fresh if i.address == egress[family].address), None
            )
            pick = preferred or min(
                fresh, key=lambda i: int(ipaddress.ip_address(i.address))
            )
            await store.set_enabled(pick.address, True)

        await store.set_setting("last_scan_at", now)


async def refresh() -> None:
    await scan_and_store()


async def run_forever() -> None:
    while True:
        try:
            await scan_and_store()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("scan failed")
        try:
            values = await store.get_all_settings()
            interval = int(values.get("interval_s", "300"))
        except Exception:
            interval = 300
        interval = max(60, interval)
        await asyncio.sleep(interval + random.uniform(-30, 30))
