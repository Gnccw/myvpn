from __future__ import annotations

import asyncio
import socket

import pytest

from panel.models import Settings
from panel.upstream import (
    UpstreamError,
    normalize_targets,
    parse_vless_link,
    probe_tcp,
    routing_entries,
)
from panel.xray import render_config

UUID = "8d8958c0-e277-4a77-8e3e-474c80d7584d"
USER_LINK = (
    f"vless://{UUID}@54.64.119.42:443?encryption=none&security=tls"
    "&sni=20261028-4lo.pages.dev&fp=chrome&type=ws&host=20261028-4lo.pages.dev"
    f"&path=%2F{UUID}%3Fed%3D2048#%E9%A6%99%E6%B8%AF%C2%B7Tokyo"
)


def test_parses_ws_tls_link_into_outbound():
    node = parse_vless_link(USER_LINK)
    assert node.name == "香港·Tokyo"
    assert (node.host, node.port, node.network, node.security) == (
        "54.64.119.42",
        443,
        "ws",
        "tls",
    )
    assert node.outbound == {
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": "54.64.119.42",
                    "port": 443,
                    "users": [{"id": UUID, "encryption": "none"}],
                }
            ]
        },
        "streamSettings": {
            "network": "ws",
            "security": "tls",
            "tlsSettings": {
                "serverName": "20261028-4lo.pages.dev",
                "fingerprint": "chrome",
            },
            "wsSettings": {
                "path": f"/{UUID}?ed=2048",
                "host": "20261028-4lo.pages.dev",
            },
        },
    }


def test_tcp_without_tls_keeps_ipv6_host():
    node = parse_vless_link(f"vless://{UUID}@[2001:db8::1]:8443?type=tcp&security=none#v6")
    assert node.host == "2001:db8::1"
    assert node.port == 8443
    assert node.name == "v6"
    assert node.outbound["settings"]["vnext"][0]["address"] == "2001:db8::1"
    assert node.outbound["streamSettings"] == {"network": "tcp", "security": "none"}


def test_name_falls_back_to_host_and_uuid_is_normalized():
    node = parse_vless_link(f"vless://{UUID.upper()}@example.com:443?type=tcp&security=tls")
    assert node.name == "example.com"
    assert node.outbound["settings"]["vnext"][0]["users"][0]["id"] == UUID
    assert node.outbound["streamSettings"]["tlsSettings"] == {"serverName": "example.com"}


@pytest.mark.parametrize(
    "link, message",
    [
        ("", "为空"),
        ("vmess://abc", "vless://"),
        ("vless://not-a-uuid@1.2.3.4:443?type=tcp", "UUID"),
        (f"vless://{UUID}@1.2.3.4:70000?type=tcp", "端口"),
        (f"vless://{UUID}@1.2.3.4?type=tcp", "端口"),
        (f"vless://{UUID}@1.2.3.4:443?type=grpc", "grpc"),
        (f"vless://{UUID}@1.2.3.4:443?type=tcp&headerType=http", "headerType"),
        (f"vless://{UUID}@1.2.3.4:443?type=tcp&security=reality&pbk=x", "REALITY"),
        (f"vless://{UUID}@1.2.3.4:443?type=tcp&encryption=mlkem768x25519", "encryption"),
    ],
)
def test_rejects_unsupported_or_broken_links(link, message):
    with pytest.raises(UpstreamError, match=message):
        parse_vless_link(link)


def test_normalizes_targets_and_removes_duplicates():
    text = (
        "Google.com, *.youtube.com\n"
        "1.2.3.4 10.0.0.0/8；2001:db8::1\n"
        "domain:example.org keyword:Tele regexp:^a\\.b$ google.com"
    )
    assert normalize_targets(text) == [
        "google.com",
        "youtube.com",
        "1.2.3.4/32",
        "10.0.0.0/8",
        "2001:db8::1/128",
        "domain:example.org",
        "keyword:tele",
        "regexp:^a\\.b$",
    ]


@pytest.mark.parametrize(
    "text, message",
    [
        ("https://google.com/path", "无效的 IP 或网段"),
        ("10.0.0.1/24", "无效的 IP 或网段"),
        ("geosite:cn", "无效的 IP 或网段"),
        ("bad", "无效的域名"),
        ("domain:", "缺少内容"),
        ("regexp:(", "正则表达式无效"),
    ],
)
def test_rejects_invalid_targets(text, message):
    with pytest.raises(UpstreamError, match=message):
        normalize_targets(text)


def test_routing_entries_split_domains_and_ips():
    domains, ips = routing_entries(
        ["google.com", "domain:example.org", "keyword:tele", "regexp:^a\\.b$", "1.2.3.4/32", "2001:db8::1/128"]
    )
    assert domains == ["domain:google.com", "domain:example.org", "keyword:tele", "regexp:^a\\.b$"]
    assert ips == ["1.2.3.4/32", "2001:db8::1/128"]


async def test_probe_tcp_reports_reachable_and_unreachable():
    async def close_at_once(reader, writer):
        writer.close()

    server = await asyncio.start_server(close_at_once, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        assert await probe_tcp("127.0.0.1", port) is None
    finally:
        server.close()
        await server.wait_closed()

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()
    assert await probe_tcp("127.0.0.1", closed_port) is not None


def _settings(**overrides) -> Settings:
    values = dict(
        uuid="11111111-1111-1111-1111-111111111111",
        private_key="private",
        public_key="public",
        short_id="abcd1234",
        sni="www.microsoft.com",
        xray_port=443,
        node_name="home",
        interval_s=300,
        sub_token="token",
        admin_password_hash="",
        session_secret="secret",
    )
    values.update(overrides)
    return Settings(**values)


def test_render_config_without_upstream_is_unchanged():
    config = render_config(_settings())
    assert "sniffing" not in config["inbounds"][0]
    assert config["outbounds"] == [{"protocol": "freedom"}]
    assert config["routing"]["rules"] == [
        {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}
    ]


def test_render_config_routes_domains_and_ips_through_upstream():
    config = render_config(
        _settings(upstream_link=USER_LINK, upstream_targets="google.com\n1.2.3.4")
    )
    assert config["outbounds"][0] == {"protocol": "freedom"}
    upstream = config["outbounds"][1]
    assert upstream["tag"] == "upstream"
    assert upstream["protocol"] == "vless"
    assert config["inbounds"][0]["sniffing"] == {
        "enabled": True,
        "destOverride": ["http", "tls", "quic"],
        "routeOnly": True,
    }
    assert config["routing"]["rules"] == [
        {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
        {"type": "field", "domain": ["domain:google.com"], "outboundTag": "upstream"},
        {"type": "field", "ip": ["1.2.3.4/32"], "outboundTag": "upstream"},
    ]


def test_render_config_ip_only_targets_skip_sniffing():
    config = render_config(_settings(upstream_link=USER_LINK, upstream_targets="10.0.0.0/8"))
    assert "sniffing" not in config["inbounds"][0]
    assert config["routing"]["rules"][-1] == {
        "type": "field",
        "ip": ["10.0.0.0/8"],
        "outboundTag": "upstream",
    }


def test_render_config_global_routes_everything_through_upstream():
    config = render_config(
        _settings(upstream_link=USER_LINK, upstream_targets="google.com", upstream_global=True)
    )
    assert config["outbounds"][1]["tag"] == "upstream"
    assert "sniffing" not in config["inbounds"][0]
    assert config["routing"]["rules"] == [
        {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
        {"type": "field", "network": "tcp,udp", "outboundTag": "upstream"},
    ]


def test_render_config_global_without_link_adds_nothing():
    config = render_config(_settings(upstream_global=True))
    assert config["outbounds"] == [{"protocol": "freedom"}]
    assert len(config["routing"]["rules"]) == 1


def test_render_config_ignores_unparseable_stored_link():
    config = render_config(
        _settings(upstream_link="vless://broken", upstream_targets="google.com")
    )
    assert config["outbounds"] == [{"protocol": "freedom"}]
    assert "sniffing" not in config["inbounds"][0]
    assert len(config["routing"]["rules"]) == 1


def test_render_config_disabled_writes_no_upstream():
    config = render_config(
        _settings(
            upstream_link=USER_LINK,
            upstream_targets="google.com",
            upstream_global=True,
            upstream_enabled=False,
        )
    )
    assert config["outbounds"] == [{"protocol": "freedom"}]
    assert "sniffing" not in config["inbounds"][0]
    assert config["routing"]["rules"] == [
        {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}
    ]
