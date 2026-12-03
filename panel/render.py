from __future__ import annotations

import base64
import io
import ipaddress
import re
from datetime import datetime
from urllib.parse import quote, urlencode

import segno
import yaml

from .models import FLOW, InventoryAddress, Settings


def vless_uri(s: Settings, host: str, name: str | None = None) -> str:
    query = urlencode(
        {
            "encryption": "none",
            "security": "reality",
            "sni": s.sni,
            "fp": "chrome",
            "pbk": s.public_key,
            "sid": s.short_id,
            "spx": "/",
            "type": "tcp",
            "flow": FLOW,
        }
    )
    host_port = f"[{host}]" if ":" in host else host
    fragment = quote(name or s.node_name, safe="")
    return f"vless://{s.uuid}@{host_port}:{s.xray_port}?{query}#{fragment}"


def build_links(
    s: Settings,
    inventory: list[InventoryAddress],
    now: datetime,
    max_age_s: int | None = None,
) -> list[dict]:
    if max_age_s is None:
        max_age_s = max(1800, 3 * s.interval_s)
    usable: list[InventoryAddress] = []
    for item in inventory:
        if not item.enabled:
            continue
        try:
            seen = datetime.fromisoformat(item.last_seen)
            age = (now - seen).total_seconds()
        except (TypeError, ValueError):
            continue
        if age > max_age_s:
            continue
        usable.append(item)

    usable.sort(key=lambda i: (i.family, int(ipaddress.ip_address(i.address))))
    counters = {4: 0, 6: 0}
    links: list[dict] = []
    for item in usable:
        counters[item.family] += 1
        index = counters[item.family]
        suffix = f"v{item.family}" if index == 1 else f"v{item.family}-{index}"
        name = f"{s.node_name}-{suffix}"
        links.append(
            {
                "address": item.address,
                "family": item.family,
                "name": name,
                "uri": vless_uri(s, item.address, name),
            }
        )
    return links


def subscription_body(
    s: Settings, links: list[dict], user_agent: str = ""
) -> tuple[str, str]:
    if re.search(r"clash|mihomo|stash", user_agent or "", re.I):
        proxies = []
        for link in links:
            proxies.append(
                {
                    "name": link["name"],
                    "type": "vless",
                    "server": link["address"],
                    "port": s.xray_port,
                    "uuid": s.uuid,
                    "network": "tcp",
                    "tls": True,
                    "udp": True,
                    "flow": FLOW,
                    "servername": s.sni,
                    "client-fingerprint": "chrome",
                    "reality-opts": {
                        "public-key": s.public_key,
                        "short-id": s.short_id,
                    },
                }
            )
        body = yaml.safe_dump(
            {"proxies": proxies},
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )
        return body, "text/yaml; charset=utf-8"

    text = "\n".join(link["uri"] for link in links)
    body = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return body, "text/plain; charset=utf-8"


def qr_png(uri: str) -> bytes:
    qr = segno.make(uri, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="png", scale=6, border=2)
    return buf.getvalue()
