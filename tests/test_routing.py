from __future__ import annotations

import asyncio
import re
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

import panel.detect as detect_module
import panel.main as main_module
import panel.settings as cfg
import panel.upstream as upstream_module
import panel.usage as usage_module
import panel.xray as xray_module
from panel import store as db
from panel.models import ApplyResult

UUID = "8d8958c0-e277-4a77-8e3e-474c80d7584d"
LINK = (
    f"vless://{UUID}@54.64.119.42:443?encryption=none&security=tls"
    "&sni=20261028-4lo.pages.dev&fp=chrome&type=ws&host=20261028-4lo.pages.dev"
    f"&path=%2F{UUID}%3Fed%3D2048#%E9%A6%99%E6%B8%AF%C2%B7Tokyo"
)
PASSWORD = "correct-horse"


async def _noop() -> None:
    return None


@pytest.fixture(autouse=True)
def _fresh_state():
    cfg.STATE_PATH.unlink(missing_ok=True)
    cfg.STATE_PATH.with_name(cfg.STATE_PATH.name + ".lock").unlink(missing_ok=True)
    usage_module._state = None
    yield


@pytest.fixture
def applied(monkeypatch):
    calls: list = []
    outcome: dict = {"result": ApplyResult(True, "配置已生效"), "probe": None}

    async def fake_apply(settings):
        calls.append(settings)
        return outcome["result"]

    async def fake_probe(host, port, timeout=5.0):
        return outcome["probe"]

    monkeypatch.setattr(xray_module, "apply", fake_apply)
    monkeypatch.setattr(upstream_module, "probe_tcp", fake_probe)
    return calls, outcome


def _client(monkeypatch) -> TestClient:
    monkeypatch.setattr(detect_module, "run_forever", _noop)
    monkeypatch.setattr(usage_module, "run_forever", _noop)
    app = main_module.create_app()
    return TestClient(app, base_url="https://testserver")


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf" value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _login(client: TestClient) -> None:
    token = asyncio.run(db.get_all_settings()).get("setup_token", "")
    page = client.get(f"/setup?token={token}")
    client.post(
        "/setup",
        data={
            "csrf": _csrf(page.text),
            "token": token,
            "password": PASSWORD,
            "confirm": PASSWORD,
        },
        follow_redirects=False,
    )


def _save(client: TestClient, link: str, targets: str):
    page = client.get("/routing")
    return client.post(
        "/routing",
        data={"csrf": _csrf(page.text), "link": link, "targets": targets},
        follow_redirects=False,
    )


def _message(resp) -> str:
    location = resp.headers["location"]
    assert location.startswith("/routing?msg=")
    return unquote(location.split("msg=", 1)[1])


def test_routing_requires_login(monkeypatch):
    with _client(monkeypatch) as client:
        resp = client.get("/routing", follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/login"


def test_routing_page_shows_empty_state(monkeypatch):
    with _client(monkeypatch) as client:
        _login(client)
        resp = client.get("/routing")
        assert resp.status_code == 200
        assert "尚未设置上游链接" in resp.text
        assert 'href="/routing"' in resp.text


def test_save_requires_csrf(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        resp = client.post(
            "/routing",
            data={"csrf": "wrong", "link": LINK, "targets": "google.com"},
            follow_redirects=False,
        )
        assert "CSRF" in _message(resp)
    assert calls == []


def test_bad_link_is_rejected_without_applying(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        resp = _save(client, "vmess://abc", "google.com")
        assert "目前只支持 vless" in _message(resp)
    assert calls == []
    assert asyncio.run(db.get_settings_obj()).upstream_link == ""


def test_save_stores_normalized_targets_and_applies(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        message = _message(_save(client, LINK, "google.com\n*.youtube.com\n1.2.3.4"))
    assert "已生效：3 个地址经「香港·Tokyo」出站" in message
    assert len(calls) == 1
    assert calls[0].upstream_link == LINK
    assert calls[0].upstream_targets == "google.com\nyoutube.com\n1.2.3.4/32"
    stored = asyncio.run(db.get_settings_obj())
    assert stored.upstream_link == LINK
    assert stored.upstream_targets == "google.com\nyoutube.com\n1.2.3.4/32"


def test_blank_link_keeps_saved_link(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        assert "已生效" in _message(_save(client, "", "youtube.com"))
    assert calls[-1].upstream_link == LINK
    assert calls[-1].upstream_targets == "youtube.com"


def test_identical_save_skips_restart(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        assert "设置未变化" in _message(_save(client, LINK, "google.com"))
    assert len(calls) == 1


def test_failed_apply_restores_previous_settings(monkeypatch, applied):
    calls, outcome = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        outcome["result"] = ApplyResult(False, "配置校验失败")
        assert "应用失败：配置校验失败" in _message(_save(client, "", "youtube.com"))
    stored = asyncio.run(db.get_settings_obj())
    assert stored.upstream_link == LINK
    assert stored.upstream_targets == "google.com"


def test_unreachable_upstream_is_reported(monkeypatch, applied):
    _, outcome = applied
    outcome["probe"] = "连接超时"
    with _client(monkeypatch) as client:
        _login(client)
        message = _message(_save(client, LINK, "google.com"))
    assert "连接超时" in message
    assert "命中的流量会失败" in message


def test_clear_removes_upstream(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        page = client.get("/routing")
        resp = client.post(
            "/routing/clear",
            data={"csrf": _csrf(page.text)},
            follow_redirects=False,
        )
        assert "已清除分流" in _message(resp)
    assert calls[-1].upstream_link == ""
    assert calls[-1].upstream_targets == ""
    stored = asyncio.run(db.get_settings_obj())
    assert stored.upstream_link == ""
    assert stored.upstream_targets == ""


def _toggle(client: TestClient, enabled: str):
    page = client.get("/routing")
    return client.post(
        "/routing/global",
        data={"csrf": _csrf(page.text), "enabled": enabled},
        follow_redirects=False,
    )


def test_global_requires_saved_link(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        assert "请先保存" in _message(_toggle(client, "1"))
    assert calls == []


def test_global_on_and_off_apply_and_report(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        assert "已开启全局分流" in _message(_toggle(client, "1"))
        assert calls[-1].upstream_global is True
        assert "已关闭全局分流" in _message(_toggle(client, "0"))
        assert calls[-1].upstream_global is False
    assert asyncio.run(db.get_settings_obj()).upstream_global is False


def test_global_toggle_to_same_state_skips_apply(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        assert "未变化" in _message(_toggle(client, "0"))
    assert len(calls) == 1


def test_global_failure_restores_previous_state(monkeypatch, applied):
    _, outcome = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        outcome["result"] = ApplyResult(False, "配置校验失败")
        assert "切换失败：配置校验失败" in _message(_toggle(client, "1"))
    assert asyncio.run(db.get_settings_obj()).upstream_global is False


def test_global_enable_warns_when_upstream_unreachable(monkeypatch, applied):
    _, outcome = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        outcome["probe"] = "连接超时"
        message = _message(_toggle(client, "1"))
    assert "连接超时" in message
    assert "所有流量都会不通" in message


def test_global_save_allows_empty_targets(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        _toggle(client, "1")
        assert "已生效" in _message(_save(client, "", ""))
    assert calls[-1].upstream_targets == ""
    assert calls[-1].upstream_global is True


def test_empty_targets_rejected_without_global(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        assert "请至少填写一个分流地址" in _message(_save(client, LINK, ""))
    assert calls == []


def test_clear_also_turns_global_off(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _save(client, LINK, "google.com")
        _toggle(client, "1")
        page = client.get("/routing")
        client.post(
            "/routing/clear",
            data={"csrf": _csrf(page.text)},
            follow_redirects=False,
        )
    assert calls[-1].upstream_global is False
    assert asyncio.run(db.get_settings_obj()).upstream_global is False


def test_page_shows_global_state(monkeypatch, applied):
    with _client(monkeypatch) as client:
        _login(client)
        assert "当前：<strong>未开启</strong>" in client.get("/routing").text
        _save(client, LINK, "google.com")
        _toggle(client, "1")
        text = client.get("/routing").text
    assert "当前：<strong>已开启</strong>" in text
    assert "关闭全局分流" in text
