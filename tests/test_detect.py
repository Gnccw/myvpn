from __future__ import annotations

import ipaddress

from panel.detect import parse_ip_json


def _v6(i: int) -> str:
    return f"2401:b60:e00e:74ad::{i}"


FIXTURE = [
    {
        "ifindex": 1,
        "ifname": "lo",
        "flags": ["LOOPBACK", "UP", "LOWER_UP"],
        "addr_info": [
            {"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"},
            {"family": "inet6", "local": "::1", "prefixlen": 128, "scope": "host"},
        ],
    },
    {
        "ifindex": 2,
        "ifname": "eth0",
        "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
        "addr_info": [
            {
                "family": "inet",
                "local": "69.8.136.237",
                "prefixlen": 24,
                "scope": "global",
            },
            *[
                {
                    "family": "inet6",
                    "local": _v6(i),
                    "prefixlen": 64,
                    "scope": "global",
                    "flags": ["permanent"],
                }
                for i in range(1, 11)
            ],
            {
                "family": "inet6",
                "local": "2401:b60:e00e:74ad::",
                "prefixlen": 64,
                "scope": "global",
                "flags": ["permanent"],
            },
            {
                "family": "inet6",
                "local": "fe80::1a97:7ff:fe4d:8231",
                "prefixlen": 64,
                "scope": "link",
            },
        ],
    },
]


def test_keeps_one_v4_and_ten_v6_hosts():
    candidates = parse_ip_json(FIXTURE)
    v4 = [c for c in candidates if c.family == 4]
    v6 = [c for c in candidates if c.family == 6]
    assert [c.address for c in v4] == ["69.8.136.237"]
    assert len(v6) == 10
    addresses = {c.address for c in v6}
    assert "2401:b60:e00e:74ad::" not in addresses
    assert all(not ipaddress.ip_address(a).is_link_local for a in addresses)


def test_cgnat_is_rejected():
    data = [
        {
            "ifname": "eth0",
            "flags": ["UP"],
            "addr_info": [
                {
                    "family": "inet",
                    "local": "100.64.0.5",
                    "prefixlen": 24,
                    "scope": "global",
                }
            ],
        }
    ]
    assert parse_ip_json(data) == []


def test_temporary_and_container_addresses_are_rejected():
    data = [
        {
            "ifname": "docker0",
            "flags": ["UP"],
            "addr_info": [
                {
                    "family": "inet",
                    "local": "172.17.0.1",
                    "prefixlen": 16,
                    "scope": "global",
                }
            ],
        },
        {
            "ifname": "eth0",
            "flags": ["UP"],
            "addr_info": [
                {
                    "family": "inet6",
                    "local": "2401:b60:e00e:74ad::99",
                    "prefixlen": 64,
                    "scope": "global",
                    "flags": ["temporary"],
                }
            ],
        },
    ]
    assert parse_ip_json(data) == []


def test_private_addresses_are_rejected():
    data = [
        {
            "ifname": "eth0",
            "flags": ["UP"],
            "addr_info": [
                {
                    "family": "inet",
                    "local": "192.168.1.10",
                    "prefixlen": 24,
                    "scope": "global",
                }
            ],
        }
    ]
    assert parse_ip_json(data) == []


def test_slash32_ipv4_is_kept():
    data = [
        {
            "ifname": "eth0",
            "flags": ["UP"],
            "addr_info": [
                {
                    "family": "inet",
                    "local": "69.8.136.237",
                    "prefixlen": 32,
                    "scope": "global",
                }
            ],
        }
    ]
    assert [c.address for c in parse_ip_json(data)] == ["69.8.136.237"]


def test_slash128_ipv6_is_kept():
    data = [
        {
            "ifname": "eth0",
            "flags": ["UP"],
            "addr_info": [
                {
                    "family": "inet6",
                    "local": "2401:b60:e00e:74ad::5",
                    "prefixlen": 128,
                    "scope": "global",
                    "flags": ["permanent"],
                }
            ],
        }
    ]
    assert [c.address for c in parse_ip_json(data)] == ["2401:b60:e00e:74ad::5"]
