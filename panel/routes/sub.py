from __future__ import annotations

import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from .. import store as db
from ..render import build_links, subscription_body

router = APIRouter()


@router.get("/sub/{token}")
async def subscription(request: Request, token: str):
    s = await db.get_settings_obj()
    if not token.isascii() or not secrets.compare_digest(token, s.sub_token):
        raise HTTPException(status_code=404)
    inventory = await db.list_inventory()
    links = build_links(s, inventory, datetime.now(timezone.utc))
    body, media_type = subscription_body(
        s, links, request.headers.get("user-agent", "")
    )
    return Response(
        body,
        media_type=media_type,
        headers={"Cache-Control": "no-store"},
    )
