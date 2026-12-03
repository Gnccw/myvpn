from __future__ import annotations

import json
import os

import pytest

from panel.core import CoreError, asset_name_for_machine, parse_dgst


def test_asset_name_mapping():
    assert asset_name_for_machine("x86_64") == "Xray-linux-64.zip"
    assert asset_name_for_machine("aarch64") == "Xray-linux-arm64-v8a.zip"
    assert asset_name_for_machine("armv7l") == "Xray-linux-arm32-v7a.zip"


def test_parse_dgst_prefers_sha256():
    sha256 = "ab" * 32
    text = f"MD5= {'00' * 16}\nSHA1= {'11' * 20}\nSHA2-256= {sha256}\n"
    assert parse_dgst(text) == sha256


def test_parse_dgst_rejects_missing_hash():
    with pytest.raises(CoreError):
        parse_dgst("MD5= 0011\n")


def test_ensure_config_writes_reality_json(tmp_path, monkeypatch):
    from panel import core
    from panel import settings as cfg

    monkeypatch.setattr(cfg, "XRAY_CONFIG", tmp_path / "xray.json")
    monkeypatch.setattr(cfg, "XRAY_CONFIG_STAMP", tmp_path / ".xray-config-version")
    monkeypatch.setattr(cfg, "XRAY_ACCESS_LOG", tmp_path / "xray-access.log")
    monkeypatch.setattr(cfg, "XRAY_ERROR_LOG", tmp_path / "xray-error.log")
    values = {
        "uuid": "11111111-1111-1111-1111-111111111111",
        "private_key": "private",
        "public_key": "public",
        "short_id": "abcd1234",
        "sni": "swcdn.apple.com",
        "xray_port": "443",
        "node_name": "home",
        "interval_s": "300",
        "sub_token": "token",
        "admin_password_hash": "",
        "session_secret": "secret",
    }

    core._ensure_config(values)

    data = json.loads((tmp_path / "xray.json").read_text(encoding="utf-8"))
    reality = data["inbounds"][0]["streamSettings"]["realitySettings"]
    assert reality["privateKey"] == "private"
    assert reality["dest"] == "swcdn.apple.com:443"
    assert "stats" in data and "api" in data
    assert (tmp_path / ".xray-config-version").read_text().strip() == "2"
    assert (tmp_path / "xray-access.log").exists()
    assert (tmp_path / "xray-error.log").exists()
    if os.name == "posix":
        assert (tmp_path / "xray.json").stat().st_mode & 0o777 == 0o600
        assert (tmp_path / "xray-access.log").stat().st_mode & 0o777 == 0o660
        assert (tmp_path / "xray-error.log").stat().st_mode & 0o777 == 0o660


def test_ensure_config_migrates_previous_schema(tmp_path, monkeypatch):
    from panel import core
    from panel import settings as cfg

    monkeypatch.setattr(cfg, "XRAY_CONFIG", tmp_path / "xray.json")
    monkeypatch.setattr(cfg, "XRAY_CONFIG_STAMP", tmp_path / ".xray-config-version")
    monkeypatch.setattr(cfg, "XRAY_ACCESS_LOG", tmp_path / "xray-access.log")
    monkeypatch.setattr(cfg, "XRAY_ERROR_LOG", tmp_path / "xray-error.log")
    (tmp_path / "xray.json").write_text('{"old": true}', encoding="utf-8")

    core._ensure_config(
        {
            "uuid": "11111111-1111-1111-1111-111111111111",
            "private_key": "private",
            "public_key": "public",
            "short_id": "abcd1234",
            "sni": "swcdn.apple.com",
            "xray_port": "443",
            "node_name": "home",
            "interval_s": "300",
            "sub_token": "token",
            "admin_password_hash": "",
            "session_secret": "secret",
        }
    )

    data = json.loads((tmp_path / "xray.json").read_text(encoding="utf-8"))
    assert data["inbounds"][0]["protocol"] == "vless"
    assert (tmp_path / ".xray-config-version").read_text().strip() == "2"

