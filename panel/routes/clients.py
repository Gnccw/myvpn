from __future__ import annotations

import asyncio
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from .. import usage
from ..security import check_csrf, is_logged_in
from ..web import render

router = APIRouter()


@router.get("/clients")
async def clients_page(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    snapshot = await asyncio.to_thread(usage.snapshot)
    traffic = snapshot["traffic"]
    return render(
        request,
        "clients.html",
        clients=snapshot["clients"],
        traffic=traffic,
        traffic_up=usage.human_bytes(traffic.get("up")),
        traffic_down=usage.human_bytes(traffic.get("down")),
        message=request.query_params.get("msg"),
    )


@router.post("/clients/clear")
async def clients_clear(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return RedirectResponse("/clients", 303)
    await usage.clear_clients()
    return RedirectResponse(f"/clients?msg={quote('接入记录已清空')}", 303)
