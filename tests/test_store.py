from __future__ import annotations

from panel import settings as cfg
from panel import store
from panel.models import Candidate


async def test_state_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "STATE_PATH", tmp_path / "state.json")

    secret = store.init_store_sync()
    values = await store.get_all_settings()
    assert values["session_secret"] == secret
    assert values["uuid"]

    await store.upsert_inventory(
        [Candidate("69.8.136.237", 4, "eth0")],
        "2026-01-01T00:00:00+00:00",
    )
    inventory = await store.list_inventory()
    assert [item.address for item in inventory] == ["69.8.136.237"]
    assert inventory[0].enabled is False

    await store.set_enabled("69.8.136.237", True)
    inventory = await store.list_inventory()
    assert inventory[0].enabled is True

    await store.set_settings({"node_name": "lab"})
    assert (await store.get_settings_obj()).node_name == "lab"

    await store.record_net_state(4, "69.8.136.237", "src", None)
    states = await store.get_net_states()
    assert states[0].family == 4
    assert states[0].address == "69.8.136.237"
    assert states[0].last_error is None
