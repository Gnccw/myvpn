from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from .. import store as db
from ..render import build_links, qr_png
from ..security import is_logged_in
from ..web import render

router = APIRouter()


def _links_for(settings, inventory):
    links = build_links(settings, inventory, datetime.now(timezone.utc))
    for link in links:
        link["qr"] = "/qr?address=" + quote(link["address"], safe="")
    return links


@router.get("/links")
async def links_page(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    s = await db.get_settings_obj()
    inventory = await db.list_inventory()
    links = _links_for(s, inventory)
    base = str(request.base_url).rstrip("/")
    sub_url = f"{base}/sub/{s.sub_token}"
    return render(request, "links.html", settings=s, links=links, sub_url=sub_url)


@router.get("/qr")
async def qr(request: Request, address: str):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    s = await db.get_settings_obj()
    inventory = await db.list_inventory()
    link = next(
        (item for item in _links_for(s, inventory) if item["address"] == address),
        None,
    )
    if link is None:
        raise HTTPException(status_code=404)
    return Response(
        qr_png(link["uri"]),
        media_type="image/png",
        headers={"Cache-Control": "no-store"},
    )
