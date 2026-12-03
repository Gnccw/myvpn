from __future__ import annotations

import secrets

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse, RedirectResponse

from .. import store as db
from ..security import (
    check_csrf,
    hash_password,
    is_logged_in,
    login_allowed,
    record_login_failure,
    reset_login_failures,
    verify_password,
)
from ..web import render

router = APIRouter()

SETUP_REJECTED = "初始化链接无效或已使用。请在服务器上执行 deploy/start.sh 获取新的初始化链接。"


def _setup_token_ok(expected: str, given: str) -> bool:
    if not expected or not given:
        return False
    if not expected.isascii() or not given.isascii():
        return False
    return secrets.compare_digest(expected, given)


@router.get("/setup")
async def setup_page(request: Request):
    s = await db.get_settings_obj()
    if s.admin_password_hash:
        return RedirectResponse("/login", 303)
    token = request.query_params.get("token", "")
    if not _setup_token_ok(s.setup_token, token):
        return PlainTextResponse(SETUP_REJECTED, status_code=403)
    return render(request, "setup.html", setup_token=token)


@router.post("/setup")
async def setup_submit(request: Request):
    s = await db.get_settings_obj()
    if s.admin_password_hash:
        return RedirectResponse("/login", 303)
    form = await request.form()
    token = str(form.get("token") or "")
    if not _setup_token_ok(s.setup_token, token):
        return PlainTextResponse(SETUP_REJECTED, status_code=403)
    if not check_csrf(request, str(form.get("csrf") or "")):
        return render(
            request, "setup.html", message="CSRF 校验失败", setup_token=token
        )
    password = str(form.get("password") or "")
    confirm = str(form.get("confirm") or "")
    if len(password) < 10:
        return render(
            request, "setup.html", message="密码至少 10 位", setup_token=token
        )
    if password != confirm:
        return render(
            request, "setup.html", message="两次输入不一致", setup_token=token
        )
    await db.set_admin_password(hash_password(password))
    await db.set_setting("setup_token", "")
    request.session["admin"] = True
    return RedirectResponse("/", 303)


@router.get("/login")
async def login_page(request: Request):
    if is_logged_in(request):
        return RedirectResponse("/", 303)
    s = await db.get_settings_obj()
    if not s.admin_password_hash:
        return RedirectResponse("/setup", 303)
    return render(request, "login.html")


@router.post("/login")
async def login_submit(request: Request):
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return render(request, "login.html", message="CSRF 校验失败")
    s = await db.get_settings_obj()
    if not s.admin_password_hash:
        return RedirectResponse("/setup", 303)
    host = request.client.host if request.client else "unknown"
    allowed, wait = login_allowed(host)
    if not allowed:
        return render(
            request, "login.html", message=f"尝试次数过多，请 {wait} 秒后再试"
        )
    if verify_password(s.admin_password_hash, str(form.get("password") or "")):
        reset_login_failures(host)
        request.session["admin"] = True
        return RedirectResponse("/", 303)
    record_login_failure(host)
    return render(request, "login.html", message="密码错误")


@router.post("/logout")
async def logout(request: Request):
    form = await request.form()
    if check_csrf(request, str(form.get("csrf") or "")):
        request.session.clear()
    return RedirectResponse("/login", 303)
