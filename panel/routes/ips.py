from __future__ import annotations

import asyncio
import logging
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from .. import certgen, detect, store as db
from ..security import check_csrf, is_logged_in
from ..web import render

log = logging.getLogger("vpnd.ips")

router = APIRouter()


@router.get("/ips")
async def ips_page(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    inventory = await db.list_inventory()
    values = await db.get_all_settings()
    return render(
        request,
        "ips.html",
        inventory=inventory,
        last_scan=values.get("last_scan_at", ""),
        message=request.query_params.get("msg"),
    )


async def _scan(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return RedirectResponse("/ips", 303)
    await detect.refresh()

    inventory = await db.list_inventory()
    _, _, status = await asyncio.to_thread(
        certgen.ensure_cert,
        extra_addresses=[item.address for item in inventory],
    )
    if status == "generated":
        try:
            reloaded = certgen.reload_tls()
        except Exception:
            log.exception("TLS hot reload failed")
            reloaded = False
        if reloaded:
            message = "证书与当前 IP 不匹配，已重新签发并立即生效。"
        else:
            message = "证书与当前 IP 不匹配，已重新签发，重启面板后生效。"
    else:
        message = "证书与当前 IP 匹配，无需重签。"
    return RedirectResponse(f"/ips?msg={quote(message)}", 303)


@router.post("/ips/scan")
async def ips_scan(request: Request):
    return await _scan(request)


@router.post("/ip/refresh")
async def ip_refresh(request: Request):
    return await _scan(request)


@router.post("/ips/{address}/toggle")
async def ips_toggle(request: Request, address: str):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return RedirectResponse("/ips", 303)
    inventory = await db.list_inventory()
    item = next((i for i in inventory if i.address == address), None)
    if item is not None:
        await db.set_enabled(address, not item.enabled)
    return RedirectResponse("/ips", 303)
