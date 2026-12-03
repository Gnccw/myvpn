from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from .. import settings as cfg

router = APIRouter()


@router.get("/cert")
async def download_cert():
    try:
        pem = cfg.CERT_PATH.read_bytes()
    except OSError:
        raise HTTPException(status_code=404)
    return Response(
        pem,
        media_type="application/x-x509-ca-cert",
        headers={
            "Content-Disposition": 'attachment; filename="vpnd-panel.crt"',
            "Cache-Control": "no-store",
        },
    )
