from __future__ import annotations

import asyncio
import ipaddress
import re
import uuid as uuidlib
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

MAX_LINK_LENGTH = 2048
KNOWN_PREFIXES = ("domain:", "full:", "keyword:", "regexp:")
SEPARATOR_RE = re.compile(r"[\s,，;；]+")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
)


class UpstreamError(ValueError):
    pass


@dataclass(frozen=True)
class UpstreamNode:
    name: str
    host: str
    port: int
    network: str
    security: str
    outbound: dict


def parse_vless_link(raw: str) -> UpstreamNode:
    link = (raw or "").strip()
    if not link:
        raise UpstreamError("VPN 链接为空")
    if len(link) > MAX_LINK_LENGTH:
        raise UpstreamError("VPN 链接过长")
    if not link.startswith("vless://"):
        raise UpstreamError("目前只支持 vless:// 链接")

    parts = urlsplit(link)
    try:
        user_id = str(uuidlib.UUID(unquote(parts.username or "")))
    except ValueError:
        raise UpstreamError("链接中的 UUID 格式不正确") from None
    try:
        port = parts.port
    except ValueError:
        raise UpstreamError("链接中的端口不正确") from None
    host = parts.hostname or ""
    if not host or port is None:
        raise UpstreamError("链接缺少服务器地址或端口")
    if not 1 <= port <= 65535:
        raise UpstreamError("链接中的端口超出范围")

    params = dict(parse_qsl(parts.query, keep_blank_values=True))
    if params.get("encryption", "none") not in ("", "none"):
        raise UpstreamError("只支持 encryption=none 的 vless 链接")
    network = params.get("type") or "tcp"
    if network not in ("tcp", "ws"):
        raise UpstreamError(f"暂不支持传输方式 {network}，目前只支持 tcp 和 ws")
    if network == "tcp" and params.get("headerType", "none") not in ("", "none"):
        raise UpstreamError("暂不支持 headerType 伪装头")
    security = params.get("security") or "none"
    if security == "reality":
        raise UpstreamError("暂不支持 REALITY 上游链接")
    if security not in ("none", "tls"):
        raise UpstreamError(f"暂不支持安全层 {security}，目前只支持 none 和 tls")

    user: dict[str, str] = {"id": user_id, "encryption": "none"}
    if params.get("flow"):
        user["flow"] = params["flow"]
    stream: dict = {"network": network, "security": security}
    if security == "tls":
        tls: dict = {"serverName": params.get("sni") or host}
        if params.get("fp"):
            tls["fingerprint"] = params["fp"]
        if params.get("alpn"):
            tls["alpn"] = [item for item in params["alpn"].split(",") if item]
        if params.get("allowInsecure") in ("1", "true"):
            tls["allowInsecure"] = True
        stream["tlsSettings"] = tls
    if network == "ws":
        ws: dict = {"path": params.get("path") or "/"}
        if params.get("host"):
            ws["host"] = params["host"]
        stream["wsSettings"] = ws

    outbound = {
        "protocol": "vless",
        "settings": {
            "vnext": [{"address": host, "port": port, "users": [user]}],
        },
        "streamSettings": stream,
    }
    return UpstreamNode(
        name=unquote(parts.fragment).strip() or host,
        host=host,
        port=port,
        network=network,
        security=security,
        outbound=outbound,
    )


def normalize_targets(text: str) -> list[str]:
    items: list[str] = []
    errors: list[str] = []
    for token in SEPARATOR_RE.split((text or "").strip()):
        if not token:
            continue
        try:
            item = _normalize_token(token)
        except UpstreamError as exc:
            errors.append(str(exc))
            continue
        if item not in items:
            items.append(item)
    if errors:
        raise UpstreamError("；".join(errors))
    return items


def routing_entries(tokens: list[str]) -> tuple[list[str], list[str]]:
    domains: list[str] = []
    ips: list[str] = []
    for token in tokens:
        if token.startswith(KNOWN_PREFIXES):
            domains.append(token)
        elif "/" in token:
            ips.append(token)
        else:
            domains.append("domain:" + token)
    return domains, ips


async def probe_tcp(host: str, port: int, timeout: float = 5.0) -> str | None:
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout
        )
    except asyncio.TimeoutError:
        return "连接超时"
    except OSError as exc:
        return str(exc) or "连接失败"
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return None


def _normalize_token(token: str) -> str:
    for prefix in KNOWN_PREFIXES:
        if token[: len(prefix)].lower() == prefix:
            value = token[len(prefix):]
            if not value:
                raise UpstreamError(f"{token} 缺少内容")
            if prefix == "regexp:":
                try:
                    re.compile(value)
                except re.error:
                    raise UpstreamError(f"正则表达式无效：{token}") from None
                return prefix + value
            if prefix == "keyword:":
                return prefix + value.lower()
            return prefix + _domain(value)
    if "/" in token or ":" in token or re.fullmatch(r"[0-9.]+", token):
        try:
            return str(ipaddress.ip_network(token, strict=True))
        except ValueError:
            raise UpstreamError(
                f"无效的 IP 或网段：{token}（只填域名或 IP，不要带 http:// 或路径）"
            ) from None
    return _domain(token)


def _domain(value: str) -> str:
    name = value.lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not DOMAIN_RE.match(name):
        raise UpstreamError(f"无效的域名：{value}")
    return name
