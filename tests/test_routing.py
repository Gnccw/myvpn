from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

import panel.detect as detect_module
import panel.main as main_module
import panel.routes.routing as routing_module
import panel.settings as cfg
import panel.upstream as upstream_module
import panel.usage as usage_module
import panel.xray as xray_module
from panel import store as db
from panel.models import ApplyResult, Settings

UUID = "8d8958c0-e277-4a77-8e3e-474c80d7584d"
LINK_A = (
    f"vless://{UUID}@54.64.119.42:443?encryption=none&security=tls"
    "&sni=20261028-4lo.pages.dev&fp=chrome&type=ws&host=20261028-4lo.pages.dev"
    f"&path=%2F{UUID}%3Fed%3D2048#%E9%A6%99%E6%B8%AF%C2%B7Tokyo"
)
LINK_B = (
    "vless://11111111-2222-3333-4444-555555555555@203.0.113.20:443"
    "?encryption=none&security=tls&sni=b.example.com&type=tcp#Node-B"
)
LINK_C = (
    "vless://22222222-2222-3333-4444-555555555555@203.0.113.30:8443"
    "?encryption=none&type=tcp#Node-C"
)
PASSWORD = "correct-horse"


async def _noop() -> None:
    return None


@pytest.fixture(autouse=True)
def _fresh_state():
    cfg.STATE_PATH.unlink(missing_ok=True)
    cfg.STATE_PATH.with_name(cfg.STATE_PATH.name + ".lock").unlink(missing_ok=True)
    usage_module._state = None
    routing_module._latency.clear()
    yield
    routing_module._latency.clear()


@pytest.fixture
def applied(monkeypatch):
    calls: list[Settings] = []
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


def _post(client: TestClient, path: str, **data):
    page = client.get("/routing")
    return client.post(
        path,
        data={"csrf": _csrf(page.text), **data},
        follow_redirects=False,
    )


def _message(resp) -> str:
    location = resp.headers["location"]
    assert location.startswith("/routing?msg=")
    return unquote(location.split("msg=", 1)[1])


def _stored() -> Settings:
    return asyncio.run(db.get_settings_obj())


def test_routing_requires_login(monkeypatch):
    with _client(monkeypatch) as client:
        resp = client.get("/routing", follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/login"


def test_empty_page_shows_hint_and_disabled_global(monkeypatch):
    with _client(monkeypatch) as client:
        _login(client)
        text = client.get("/routing").text
    assert "还没有上游链接" in text
    assert '<button type="submit" disabled>开启全局分流</button>' in text


def test_add_single_link_selects_and_applies(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        message = _message(_post(client, "/routing/add", links=LINK_A))
    assert "已添加 1 条" in message
    assert "设为当前上游" in message
    assert len(calls) == 1
    stored = _stored()
    assert stored.upstream_links == (LINK_A,)
    assert stored.upstream_link == LINK_A
    assert calls[0].upstream_link == LINK_A


def test_add_multiple_lines_skips_duplicates_and_reports_errors(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        message = _message(
            _post(client, "/routing/add", links=f"{LINK_B}\n{LINK_C}\nnot-a-link\n{LINK_A}")
        )
    assert "已添加 2 条" in message
    assert "1 条重复已忽略" in message
    assert "第 3 行" in message
    stored = _stored()
    assert stored.upstream_links == (LINK_A, LINK_B, LINK_C)
    assert stored.upstream_link == LINK_A
    assert len(calls) == 1


def test_add_only_invalid_lines_changes_nothing(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        message = _message(_post(client, "/routing/add", links="garbage"))
    assert "第 1 行" in message
    assert _stored().upstream_links == ()
    assert calls == []


def test_add_rejects_bad_csrf(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        resp = client.post(
            "/routing/add",
            data={"csrf": "wrong", "links": LINK_A},
            follow_redirects=False,
        )
        assert "CSRF" in _message(resp)
    assert calls == []


def test_select_switches_and_applies(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=f"{LINK_A}\n{LINK_B}")
        message = _message(_post(client, "/routing/select", index="1"))
    assert "已切换到「Node-B」" in message
    assert _stored().upstream_link == LINK_B
    assert calls[-1].upstream_link == LINK_B


def test_select_current_or_missing_is_noop(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=f"{LINK_A}\n{LINK_B}")
        assert "已经是当前上游" in _message(_post(client, "/routing/select", index="0"))
        assert "没有这条链接" in _message(_post(client, "/routing/select", index="9"))
    assert len(calls) == 1


def test_select_failure_restores_previous_selection(monkeypatch, applied):
    _, outcome = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=f"{LINK_A}\n{LINK_B}")
        outcome["result"] = ApplyResult(False, "配置校验失败")
        message = _message(_post(client, "/routing/select", index="1"))
    assert "应用失败，已恢复之前的设置：配置校验失败" in message
    assert _stored().upstream_link == LINK_A


def test_delete_unselected_does_not_restart(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=f"{LINK_A}\n{LINK_B}")
        before = len(calls)
        message = _message(_post(client, "/routing/delete", index="1"))
    assert "已删除「Node-B」" in message
    assert len(calls) == before
    assert _stored().upstream_links == (LINK_A,)


def test_delete_selected_switches_to_first_remaining(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=f"{LINK_A}\n{LINK_B}")
        _post(client, "/routing/select", index="1")
        message = _message(_post(client, "/routing/delete", index="1"))
    assert "已切换到「香港·Tokyo」" in message
    stored = _stored()
    assert stored.upstream_links == (LINK_A,)
    assert stored.upstream_link == LINK_A
    assert calls[-1].upstream_link == LINK_A


def test_delete_last_link_clears_everything(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        _post(client, "/routing", targets="google.com")
        _post(client, "/routing/global", enabled="1")
        message = _message(_post(client, "/routing/delete", index="0"))
    assert "已删除最后一条链接" in message
    stored = _stored()
    assert stored.upstream_links == ()
    assert stored.upstream_link == ""
    assert stored.upstream_targets == ""
    assert stored.upstream_global is False
    assert calls[-1].upstream_link == ""


def test_global_requires_selected_upstream(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        assert "请先选择" in _message(_post(client, "/routing/global", enabled="1"))
    assert calls == []


def test_global_on_and_off(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        assert "已开启全局分流" in _message(_post(client, "/routing/global", enabled="1"))
        assert calls[-1].upstream_global is True
        assert "已关闭全局分流" in _message(_post(client, "/routing/global", enabled="0"))
        assert calls[-1].upstream_global is False
    assert _stored().upstream_global is False


def test_global_same_state_is_noop(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        assert "未变化" in _message(_post(client, "/routing/global", enabled="0"))
    assert len(calls) == 1


def test_global_enable_warns_when_upstream_unreachable(monkeypatch, applied):
    _, outcome = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        outcome["probe"] = "连接超时"
        message = _message(_post(client, "/routing/global", enabled="1"))
    assert "连接超时" in message
    assert "所有流量不通" in message


def test_save_targets_without_upstream_only_stores(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        assert "选择上游后生效" in _message(_post(client, "/routing", targets="google.com"))
    assert calls == []
    assert _stored().upstream_targets == "google.com"


def test_save_targets_with_upstream_applies(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        message = _message(_post(client, "/routing", targets="google.com\n1.2.3.4"))
    assert "已生效" in message
    assert calls[-1].upstream_targets == "google.com\n1.2.3.4/32"


def test_save_targets_in_global_mode_does_not_restart(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        _post(client, "/routing/global", enabled="1")
        before = len(calls)
        assert "暂不生效" in _message(_post(client, "/routing", targets="youtube.com"))
    assert len(calls) == before
    assert _stored().upstream_targets == "youtube.com"


def test_save_requires_targets_without_global(monkeypatch, applied):
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        assert "请至少填写一个分流地址" in _message(_post(client, "/routing", targets=""))


def test_clear_resets_everything(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=f"{LINK_A}\n{LINK_B}")
        _post(client, "/routing", targets="google.com")
        _post(client, "/routing/global", enabled="1")
        assert "已清除全部上游" in _message(_post(client, "/routing/clear"))
    stored = _stored()
    assert stored.upstream_links == ()
    assert stored.upstream_link == ""
    assert stored.upstream_targets == ""
    assert stored.upstream_global is False
    assert calls[-1].upstream_link == ""


def test_page_lists_every_link_with_select_button(monkeypatch, applied):
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=f"{LINK_A}\n{LINK_B}")
        text = client.get("/routing").text
    assert "香港·Tokyo" in text
    assert "Node-B" in text
    assert '<tr class="active">' in text
    assert "当前使用" in text
    assert text.count(">选择</button>") == 1


def test_latency_column_shows_measured_value(monkeypatch, applied):
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=f"{LINK_A}\n{LINK_B}")
        text = client.get("/routing").text
    assert routing_module._latency[LINK_A] >= 0
    assert 'class="delay ok"' in text
    assert 'class="delay none"' in text


def test_latency_column_shows_failure_as_minus_one(monkeypatch, applied):
    _, outcome = applied
    outcome["probe"] = "连接超时"
    with _client(monkeypatch) as client:
        _login(client)
        message = _message(_post(client, "/routing/add", links=LINK_A))
        text = client.get("/routing").text
    assert "连接超时" in message
    assert routing_module._latency[LINK_A] == -1
    assert 'class="delay fail"' in text


def _settings_dict(**extra: str) -> dict[str, str]:
    values = {
        "uuid": "11111111-1111-1111-1111-111111111111",
        "private_key": "p",
        "public_key": "q",
        "short_id": "abcd1234",
        "sni": "www.microsoft.com",
        "sub_token": "t",
        "session_secret": "x",
    }
    values.update(extra)
    return values


def test_legacy_single_link_is_migrated_to_list():
    settings = Settings.from_dict(_settings_dict(upstream_link=LINK_A))
    assert settings.upstream_links == (LINK_A,)
    assert settings.upstream_link == LINK_A


def test_stored_list_round_trips_through_settings():
    settings = Settings.from_dict(
        _settings_dict(upstream_links=json.dumps([LINK_A, LINK_B]), upstream_link=LINK_B)
    )
    assert settings.upstream_links == (LINK_A, LINK_B)
    assert settings.upstream_link == LINK_B


def _enable(client: TestClient, enabled: str):
    return _post(client, "/routing/enable", enabled=enabled)


def test_routing_enabled_by_default(monkeypatch, applied):
    with _client(monkeypatch) as client:
        _login(client)
        text = client.get("/routing").text
    assert "分流总开关：<strong>已开启</strong>" in text
    assert "关闭分流" in text


def test_close_routing_keeps_everything_and_makes_all_direct(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        _post(client, "/routing", targets="google.com")
        message = _message(_enable(client, "0"))
        text = client.get("/routing").text
    assert "已关闭分流，所有流量直连" in message
    assert calls[-1].upstream_enabled is False
    assert calls[-1].upstream_link == LINK_A
    assert calls[-1].upstream_targets == "google.com"
    stored = _stored()
    assert stored.upstream_enabled is False
    assert stored.upstream_links == (LINK_A,)
    assert "分流总开关：<strong>已关闭</strong>" in text
    assert "开启分流" in text


def test_reopen_routing_applies_again(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        _post(client, "/routing", targets="google.com")
        _enable(client, "0")
        message = _message(_enable(client, "1"))
    assert "已开启分流" in message
    assert calls[-1].upstream_enabled is True


def test_enable_same_state_is_noop(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        assert "分流状态未变化" in _message(_enable(client, "1"))
    assert calls == []


def test_disable_twice_is_noop(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        _enable(client, "0")
        assert "分流状态未变化" in _message(_enable(client, "0"))
    assert calls[-1].upstream_enabled is False


def test_enable_failure_restores_state(monkeypatch, applied):
    _, outcome = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        outcome["result"] = ApplyResult(False, "配置校验失败")
        assert "配置校验失败" in _message(_enable(client, "0"))
    assert _stored().upstream_enabled is True


def test_closed_routing_select_and_save_do_not_restart(monkeypatch, applied):
    calls, _ = applied
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=f"{LINK_A}\n{LINK_B}")
        _enable(client, "0")
        before = len(calls)
        select_message = _message(_post(client, "/routing/select", index="1"))
        save_message = _message(_post(client, "/routing", targets="youtube.com"))
        toggle_message = _message(_post(client, "/routing/global", enabled="1"))
    assert len(calls) == before
    assert "分流已关闭" in select_message
    assert "分流已关闭" in save_message
    assert "分流已关闭" in toggle_message
    assert _stored().upstream_link == LINK_B
    assert _stored().upstream_global is True


def test_clear_reopens_routing(monkeypatch, applied):
    with _client(monkeypatch) as client:
        _login(client)
        _post(client, "/routing/add", links=LINK_A)
        _enable(client, "0")
        _post(client, "/routing/clear")
    assert _stored().upstream_enabled is True
