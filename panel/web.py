from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.templating import Jinja2Templates
from starlette.responses import RedirectResponse

from .security import get_csrf, is_logged_in

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

LOCAL_TZ = timezone(timedelta(hours=8))


def format_local_time(value, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return text
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(LOCAL_TZ).strftime(fmt)


templates.env.filters["local_time"] = format_local_time


def render(request, name: str, **context):
    context.setdefault("csrf", get_csrf(request))
    context.setdefault("logged_in", is_logged_in(request))
    return templates.TemplateResponse(request, name, context)


def redirect(url: str, status_code: int = 303) -> RedirectResponse:
    return RedirectResponse(url, status_code=status_code)
