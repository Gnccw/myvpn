from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from .. import core, store as db, usage, xray
from ..render import build_links
from ..security import is_logged_in
from ..web import render

router = APIRouter()


@router.get("/")
async def dashboard(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)

    s = await db.get_settings_obj()
    states = {n.family: n for n in await db.get_net_states()}
    inventory = await db.list_inventory()
    now = datetime.now(timezone.utc)
    links = build_links(s, inventory, now)

    values = await db.get_all_settings()
    last_scan = values.get("last_scan_at") or ""
    stale = True
    if last_scan:
        try:
            stale = (now - datetime.fromisoformat(last_scan)).total_seconds() > max(
                3 * s.interval_s, 900
            )
        except (TypeError, ValueError):
            stale = True

    core_version = await asyncio.to_thread(core.current_version)
    xray_active = await asyncio.to_thread(xray.service_active)
    usage_snapshot = await asyncio.to_thread(usage.snapshot)
    traffic = usage_snapshot["traffic"]

    return render(
        request,
        "dashboard.html",
        settings=s,
        states=states,
        inventory=inventory,
        links=links,
        last_scan=last_scan,
        stale=stale,
        core_version=core_version,
        xray_active=xray_active,
        traffic_up=usage.human_bytes(traffic.get("up")),
        traffic_down=usage.human_bytes(traffic.get("down")),
        traffic_sampled=traffic.get("sampled_at") or "",
        traffic_error=traffic.get("last_error") or "",
        client_count=usage_snapshot["client_count"],
        message=request.query_params.get("msg"),
    )
