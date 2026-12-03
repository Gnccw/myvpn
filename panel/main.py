from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from . import detect, store as db, usage
from . import settings as cfg
from .routes import (
    auth,
    cert,
    clients,
    dashboard,
    ips,
    links,
    routing,
    settings as settings_routes,
    sub,
)

log = logging.getLogger("vpnd")


@asynccontextmanager
async def lifespan(app: FastAPI):
    tasks = [
        asyncio.create_task(detect.run_forever()),
        asyncio.create_task(usage.run_forever()),
    ]
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except asyncio.CancelledError:
                pass


def create_app() -> FastAPI:
    secret = db.init_store_sync()
    app = FastAPI(
        title="vpnd",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(
        SessionMiddleware,
        secret_key=secret,
        session_cookie=cfg.SESSION_COOKIE,
        max_age=60 * 60 * 12,
        same_site="strict",
        https_only=True,
    )

    static_dir = Path(__file__).parent / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    app.include_router(auth.router)
    app.include_router(cert.router)
    app.include_router(clients.router)
    app.include_router(dashboard.router)
    app.include_router(ips.router)
    app.include_router(links.router)
    app.include_router(routing.router)
    app.include_router(settings_routes.router)
    app.include_router(sub.router)

    @app.get("/healthz")
    async def healthz():
        return {"ok": True}

    return app


app = create_app()
