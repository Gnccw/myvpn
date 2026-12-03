from __future__ import annotations

import json

from panel import settings as cfg
from panel.models import Settings
from panel.xray import INBOUND_TAG, apply, render_config


def make_settings(**overrides) -> Settings:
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


def test_render_config_minimal_reality_inbound():
    settings = make_settings()
    config = render_config(settings)
    inbound = config["inbounds"][0]
    assert inbound["listen"] == "::"
    assert inbound["port"] == 443
    assert inbound["protocol"] == "vless"
    assert inbound["settings"]["clients"][0] == {
        "id": settings.uuid,
        "flow": "xtls-rprx-vision",
    }
    reality = inbound["streamSettings"]["realitySettings"]
    assert reality["dest"] == "www.microsoft.com:443"
    assert reality["serverNames"] == ["www.microsoft.com"]
    assert reality["privateKey"] == settings.private_key
    assert reality["shortIds"] == [settings.short_id]
    assert reality["spiderX"] == "/"
    assert config["outbounds"] == [{"protocol": "freedom"}]


def test_render_config_adds_stats_api_and_access_log():
    config = render_config(make_settings())
    assert config["stats"] == {}
    assert config["api"] == {"tag": "api", "services": ["StatsService"]}
    assert config["policy"]["system"]["statsInboundUplink"] is True
    assert config["policy"]["system"]["statsInboundDownlink"] is True
    assert config["log"]["access"] == str(cfg.XRAY_ACCESS_LOG)
    assert config["log"]["error"] == str(cfg.XRAY_ERROR_LOG)
    assert config["inbounds"][0]["tag"] == INBOUND_TAG
    api = config["inbounds"][1]
    assert api["tag"] == "api"
    assert api["listen"] == "127.0.0.1"
    assert api["port"] == cfg.XRAY_API_PORT
    assert config["routing"]["rules"] == [
        {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}
    ]


async def test_apply_success_writes_config(tmp_path):
    config = tmp_path / "xray.json"
    result = await apply(
        make_settings(),
        run_test=lambda cmd: (0, ""),
        restart=lambda: (0, ""),
        is_active=lambda: True,
        port_open=lambda port: True,
        config_path=config,
    )
    assert result.ok
    data = json.loads(config.read_text(encoding="utf-8"))
    assert data["inbounds"][0]["port"] == 443


async def test_apply_tmp_file_keeps_json_extension(tmp_path):
    # xray run 按扩展名识别配置格式，".tmp" 会被拒（unsupported config file extension）
    seen: list[str] = []

    def run_test(cmd: list[str]) -> tuple[int, str]:
        seen.append(cmd[-1])
        return (0, "")

    await apply(
        make_settings(),
        run_test=run_test,
        restart=lambda: (0, ""),
        is_active=lambda: True,
        port_open=lambda port: True,
        config_path=tmp_path / "xray.json",
    )

    assert len(seen) == 1
    assert seen[0].endswith(".json")


async def test_apply_validation_failure_keeps_old_config(tmp_path):
    config = tmp_path / "xray.json"
    config.write_text('{"old": true}', encoding="utf-8")
    restarted: list[str] = []

    result = await apply(
        make_settings(),
        run_test=lambda cmd: (1, "bad config"),
        restart=lambda: restarted.append("restart") or (0, ""),
        is_active=lambda: True,
        port_open=lambda port: True,
        config_path=config,
    )

    assert not result.ok
    assert json.loads(config.read_text(encoding="utf-8")) == {"old": True}
    assert restarted == []


async def test_apply_restart_failure_rolls_back(tmp_path):
    config = tmp_path / "xray.json"
    config.write_text('{"old": true}', encoding="utf-8")
    restarts: list[int] = []

    def restart() -> tuple[int, str]:
        restarts.append(1)
        return (1, "boom") if len(restarts) == 1 else (0, "")

    result = await apply(
        make_settings(),
        run_test=lambda cmd: (0, ""),
        restart=restart,
        is_active=lambda: True,
        port_open=lambda port: True,
        config_path=config,
    )

    assert not result.ok
    assert json.loads(config.read_text(encoding="utf-8")) == {"old": True}
    assert len(restarts) == 2


async def test_apply_health_failure_rolls_back(tmp_path):
    config = tmp_path / "xray.json"
    config.write_text('{"old": true}', encoding="utf-8")
    restarts: list[int] = []

    def restart() -> tuple[int, str]:
        restarts.append(1)
        return (0, "")

    result = await apply(
        make_settings(),
        run_test=lambda cmd: (0, ""),
        restart=restart,
        is_active=lambda: True,
        port_open=lambda port: False,
        config_path=config,
    )

    assert not result.ok
    assert json.loads(config.read_text(encoding="utf-8")) == {"old": True}
    assert len(restarts) == 2
