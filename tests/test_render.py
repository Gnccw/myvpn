from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import yaml

from panel.models import InventoryAddress, Settings
from panel.render import build_links, subscription_body, vless_uri


def make_settings() -> Settings:
    return Settings(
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


def test_vless_uri_contains_reality_parameters():
    uri = vless_uri(make_settings(), "69.8.136.237", "home-v4")
    assert uri.startswith(
        "vless://11111111-1111-1111-1111-111111111111@69.8.136.237:443?"
    )
    for part in (
        "security=reality",
        "sni=www.microsoft.com",
        "pbk=public",
        "sid=abcd1234",
        "flow=xtls-rprx-vision",
    ):
        assert part in uri
    assert uri.endswith("#home-v4")


def test_vless_uri_brackets_ipv6():
    uri = vless_uri(make_settings(), "2401:b60:e00e:74ad::1", "home-v6")
    assert "@[2401:b60:e00e:74ad::1]:443?" in uri


def test_build_links_orders_and_names():
    now = datetime.now(timezone.utc)
    stamp = now.isoformat()
    inventory = [
        InventoryAddress(
            "2401:b60:e00e:74ad::2", 6, "eth0", True, False, True, stamp
        ),
        InventoryAddress(
            "69.8.136.237", 4, "eth0", True, True, True, stamp
        ),
        InventoryAddress(
            "2401:b60:e00e:74ad::1", 6, "eth0", True, False, True, stamp
        ),
    ]
    links = build_links(make_settings(), inventory, now)
    assert [link["name"] for link in links] == ["home-v4", "home-v6", "home-v6-2"]
    assert links[0]["address"] == "69.8.136.237"
    assert links[1]["address"] == "2401:b60:e00e:74ad::1"


def test_build_links_filters_stale_and_disabled():
    now = datetime.now(timezone.utc)
    old = (now - timedelta(hours=2)).isoformat()
    inventory = [
        InventoryAddress("1.2.3.4", 4, "eth0", True, False, True, old),
        InventoryAddress(
            "5.6.7.8", 4, "eth0", True, False, False, now.isoformat()
        ),
    ]
    assert build_links(make_settings(), inventory, now) == []


def test_subscription_clash_yaml():
    links = [
        {"uri": "vless://x", "name": "home-v4", "address": "1.2.3.4", "family": 4}
    ]
    body, media_type = subscription_body(make_settings(), links, "Clash.Meta/1.18")
    assert media_type.startswith("text/yaml")
    data = yaml.safe_load(body)
    proxy = data["proxies"][0]
    assert proxy["type"] == "vless"
    assert proxy["server"] == "1.2.3.4"
    assert proxy["flow"] == "xtls-rprx-vision"
    assert proxy["reality-opts"]["public-key"] == "public"
    assert proxy["reality-opts"]["short-id"] == "abcd1234"


def test_subscription_base64_list():
    links = [
        {"uri": "vless://x", "name": "home-v4", "address": "1.2.3.4", "family": 4}
    ]
    body, media_type = subscription_body(make_settings(), links, "v2rayN/6.31")
    assert media_type.startswith("text/plain")
    assert base64.b64decode(body).decode("utf-8") == "vless://x"
