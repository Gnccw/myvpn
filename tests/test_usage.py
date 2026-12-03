from __future__ import annotations

import json

import pytest

from panel import settings as cfg
from panel import usage


@pytest.fixture(autouse=True)
def _reset(monkeypatch, tmp_path):
    monkeypatch.setattr(cfg, "USAGE_PATH", tmp_path / "usage.json")
    monkeypatch.setattr(cfg, "XRAY_ACCESS_LOG", tmp_path / "xray-access.log")
    monkeypatch.setattr(cfg, "XRAY_ERROR_LOG", tmp_path / "xray-error.log")
    monkeypatch.setattr(usage, "_state", None)
    yield
    usage._state = None


LINE4 = (
    "2026/11/12 16:00:00.123456 from 1.2.3.4:5678 accepted "
    "tcp:example.com:443"
)
LINE6 = (
    "2026/11/12 16:00:01 from [2001:db8::1]:443 accepted "
    "tcp:[2606:4700::1111]:443 [vless-in >> direct]"
)


def test_record_line_ipv4():
    state = usage._load()
    assert usage._record_line(state, LINE4)
    record = state["clients"]["1.2.3.4"]
    assert record["connections"] == 1
    assert "last_target" not in record
    assert record["first_seen"] == record["last_seen"]
    assert "+00:00" in record["last_seen"]


def test_record_line_ipv6():
    state = usage._load()
    assert usage._record_line(state, LINE6)
    assert "2001:db8::1" in state["clients"]


def test_record_line_ignores_unrelated_lines():
    state = usage._load()
    assert not usage._record_line(state, "2026/11/12 16:00:00 rejected something")
    assert state["clients"] == {}


def test_record_line_ignores_api_queries():
    state = usage._load()
    line = (
        "2026/11/12 16:00:00.5 from 127.0.0.1:5000 accepted "
        f"tcp:{cfg.XRAY_API_ADDR}"
    )
    assert not usage._record_line(state, line)
    assert state["clients"] == {}


def test_accumulate_handles_counters_and_restarts():
    traffic: dict = {"up": 0, "down": 0, "raw_up": None, "raw_down": None}
    usage._accumulate(traffic, 100, 200, "t1")
    assert (traffic["up"], traffic["down"]) == (100, 200)
    usage._accumulate(traffic, 150, 260, "t2")
    assert (traffic["up"], traffic["down"]) == (150, 260)
    usage._accumulate(traffic, 10, 20, "t3")
    assert (traffic["up"], traffic["down"]) == (160, 280)
    assert traffic["sampled_at"] == "t3"


def test_parse_statsquery_sums_only_the_inbound():
    payload = {
        "stat": [
            {"name": "inbound>>>vless-in>>>traffic>>>uplink", "value": "123"},
            {"name": "inbound>>>vless-in>>>traffic>>>downlink", "value": 456},
            {"name": "inbound>>>other>>>traffic>>>uplink", "value": 999},
        ]
    }
    assert usage.parse_statsquery(json.dumps(payload)) == (123, 456)
    assert usage.parse_statsquery("noise\n" + json.dumps(payload)) == (123, 456)
    assert usage.parse_statsquery("") == (0, 0)


def test_tail_reads_only_complete_lines():
    line4 = LINE4 + "\n"
    partial = LINE6[:-10]
    cfg.XRAY_ACCESS_LOG.write_text(line4 + partial, encoding="utf-8")
    state = usage._load()
    assert usage._tail(state)
    assert set(state["clients"]) == {"1.2.3.4"}
    assert not usage._tail(state)

    with open(cfg.XRAY_ACCESS_LOG, "a", encoding="utf-8") as fh:
        fh.write(LINE6[-10:] + "\n")
    assert usage._tail(state)
    assert set(state["clients"]) == {"1.2.3.4", "2001:db8::1"}
    assert cfg.XRAY_ACCESS_LOG.stat().st_size == 0
    assert state["log_offset"] == 0


def test_tail_drops_lines_after_reading():
    cfg.XRAY_ACCESS_LOG.write_text(LINE4 + "\n", encoding="utf-8")
    state = usage._load()
    assert usage._tail(state)
    assert cfg.XRAY_ACCESS_LOG.stat().st_size == 0
    assert state["log_offset"] == 0


async def test_clear_clients():
    state = usage._load()
    usage._record_line(state, LINE4)
    usage._record_line(state, LINE6)
    with usage._state_lock:
        usage._state = state
        usage._save(state)
    assert usage.snapshot()["client_count"] == 2
    await usage.clear_clients()
    assert usage.snapshot()["client_count"] == 0


def test_clients_are_memory_only():
    cfg.USAGE_PATH.write_text(
        json.dumps(
            {
                "clients": {"9.9.9.9": {"connections": 1, "last_seen": "x"}},
                "traffic": {"up": 5, "down": 6},
            }
        ),
        encoding="utf-8",
    )
    state = usage._load()
    assert state["clients"] == {}
    assert state["traffic"]["up"] == 5
    with usage._state_lock:
        usage._state = state
        usage._record_line(state, LINE4)
        usage._save(state)
    persisted = json.loads(cfg.USAGE_PATH.read_text(encoding="utf-8"))
    assert "clients" not in persisted
    assert persisted["traffic"]["up"] == 5


def test_prunes_to_100_clients():
    state = usage._load()
    for i in range(105):
        line = (
            f"2026/11/12 16:00:{i % 60:02d}.0 from 10.0.{i // 256}.{i % 256}:1000 "
            "accepted tcp:example.com:80"
        )
        usage._record_line(state, line)
    usage._prune(state)
    assert len(state["clients"]) == usage.MAX_CLIENTS == 100


def test_error_log_is_dropped_on_sample(monkeypatch):
    cfg.XRAY_ERROR_LOG.write_text("some xray info line\n", encoding="utf-8")
    monkeypatch.setattr(usage, "_statsquery", lambda: (0, '{"stat": []}'))
    usage._poll(True)
    assert cfg.XRAY_ERROR_LOG.stat().st_size == 0


def test_human_bytes():
    assert usage.human_bytes(0) == "0 B"
    assert usage.human_bytes(1536) == "1.5 KiB"
    assert usage.human_bytes("1048576") == "1.0 MiB"
