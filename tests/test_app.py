from __future__ import annotations

import asyncio
import re

import pytest
from fastapi.testclient import TestClient

import panel.detect as detect_module
import panel.main as main_module
import panel.settings as cfg
import panel.usage as usage_module
from panel import store as db


async def _noop() -> None:
    return None


@pytest.fixture(autouse=True)
def _fresh_state():
    cfg.STATE_PATH.unlink(missing_ok=True)
    cfg.STATE_PATH.with_name(cfg.STATE_PATH.name + ".lock").unlink(missing_ok=True)
    usage_module._state = None
    yield


def _client(monkeypatch) -> TestClient:
    monkeypatch.setattr(detect_module, "run_forever", _noop)
    monkeypatch.setattr(usage_module, "run_forever", _noop)
    app = main_module.create_app()
    return TestClient(app, base_url="https://testserver")


def _setup_token() -> str:
    return asyncio.run(db.get_all_settings()).get("setup_token", "")


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf" value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def test_healthz_and_login_redirect(monkeypatch):
    with _client(monkeypatch) as client:
        resp = client.get("/healthz")
        assert resp.status_code == 200
        assert resp.json() == {"ok": True}

        resp = client.get("/", follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/login"


def test_setup_page_requires_token(monkeypatch):
    with _client(monkeypatch) as client:
        resp = client.get("/setup")
        assert resp.status_code == 403

        resp = client.get("/setup?token=wrong")
        assert resp.status_code == 403

        token = _setup_token()
        assert token
        resp = client.get(f"/setup?token={token}")
        assert resp.status_code == 200
        assert "初始化管理密码" in resp.text
        assert 'name="csrf"' in resp.text
        assert f'name="token" value="{token}"' in resp.text


def test_setup_flow_consumes_token(monkeypatch):
    with _client(monkeypatch) as client:
        token = _setup_token()
        page = client.get(f"/setup?token={token}")
        resp = client.post(
            "/setup",
            data={
                "csrf": _csrf(page.text),
                "token": token,
                "password": "correct-horse",
                "confirm": "correct-horse",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 303
        assert resp.headers["location"] == "/"
        assert _setup_token() == ""

        resp = client.get(f"/setup?token={token}", follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/login"


def test_cert_download(monkeypatch, tmp_path):
    cert_file = tmp_path / "panel.crt"
    payload = b"-----BEGIN CERTIFICATE-----\n"
    cert_file.write_bytes(payload)
    monkeypatch.setattr(cfg, "CERT_PATH", cert_file)
    with _client(monkeypatch) as client:
        resp = client.get("/cert")
        assert resp.status_code == 200
        assert resp.content == payload
        assert "attachment" in resp.headers["content-disposition"]


def test_cert_download_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(cfg, "CERT_PATH", tmp_path / "absent.crt")
    with _client(monkeypatch) as client:
        assert client.get("/cert").status_code == 404


def _complete_setup(client: TestClient) -> None:
    token = _setup_token()
    page = client.get(f"/setup?token={token}")
    client.post(
        "/setup",
        data={
            "csrf": _csrf(page.text),
            "token": token,
            "password": "correct-horse",
            "confirm": "correct-horse",
        },
        follow_redirects=False,
    )


def test_clients_requires_login(monkeypatch):
    with _client(monkeypatch) as client:
        resp = client.get("/clients", follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/login"


def test_dashboard_and_clients_render(monkeypatch):
    with _client(monkeypatch) as client:
        _complete_setup(client)
        resp = client.get("/")
        assert resp.status_code == 200
        assert "流量" in resp.text
        resp = client.get("/clients")
        assert resp.status_code == 200
        assert "接入记录" in resp.text


def test_local_time_filter():
    from panel.web import format_local_time

    assert format_local_time("2026-11-12T01:06:06+00:00") == "2026-11-12 09:06:06"
    assert format_local_time("2026-11-12T01:06:06Z") == "2026-11-12 09:06:06"
    assert format_local_time("2026-11-12T01:06:06") == "2026-11-12 09:06:06"
    assert format_local_time("") == ""
    assert format_local_time(None) == ""
    assert format_local_time("not-a-time") == "not-a-time"


def test_manual_scan_reissues_certificate(monkeypatch, tmp_path):
    from panel import certgen as certgen_module

    monkeypatch.setattr(cfg, "CERT_DIR", tmp_path / "certs")
    monkeypatch.setattr(cfg, "CERT_PATH", tmp_path / "certs" / "panel.crt")
    monkeypatch.setattr(cfg, "KEY_PATH", tmp_path / "certs" / "panel.key")

    async def _noop_refresh() -> None:
        return None

    monkeypatch.setattr(detect_module, "refresh", _noop_refresh)
    monkeypatch.setattr(certgen_module, "reload_tls", lambda: True)

    with _client(monkeypatch) as client:
        token = _setup_token()
        page = client.get(f"/setup?token={token}")
        client.post(
            "/setup",
            data={
                "csrf": _csrf(page.text),
                "token": token,
                "password": "correct-horse",
                "confirm": "correct-horse",
            },
            follow_redirects=False,
        )
        ips = client.get("/ips")
        resp = client.post(
            "/ips/scan",
            data={"csrf": _csrf(ips.text)},
            follow_redirects=False,
        )
        assert resp.status_code == 303
        assert "msg=" in resp.headers["location"]
        assert cfg.CERT_PATH.is_file()
