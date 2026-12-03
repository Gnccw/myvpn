from __future__ import annotations

import re
import secrets
import uuid as uuidlib
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from .. import store as db, xray
from ..security import check_csrf, hash_password, is_logged_in, verify_password
from ..web import render

router = APIRouter()

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)


def _msg(text: str) -> RedirectResponse:
    return RedirectResponse(f"/settings?msg={quote(text)}", status_code=303)


@router.get("/settings")
async def settings_page(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    s = await db.get_settings_obj()
    return render(
        request,
        "settings.html",
        settings=s,
        message=request.query_params.get("msg"),
    )


@router.post("/settings")
async def settings_save(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    try:
        sni = str(form.get("sni") or "").strip()
        port = int(str(form.get("xray_port") or ""))
        interval = int(str(form.get("interval_s") or ""))
        node_name = str(form.get("node_name") or "").strip()
    except ValueError:
        return _msg("参数格式错误")
    if not DOMAIN_RE.match(sni):
        return _msg("SNI 必须是合法域名")
    if not (1 <= port <= 65535):
        return _msg("端口必须在 1-65535 之间")
    if not (60 <= interval <= 3600):
        return _msg("检测间隔必须在 60-3600 秒之间")
    if not node_name or len(node_name) > 40 or any(ch in node_name for ch in "\r\n"):
        return _msg("节点名称为空或过长")

    await db.set_settings(
        {
            "sni": sni,
            "xray_port": str(port),
            "interval_s": str(interval),
            "node_name": node_name,
        }
    )
    new = await db.get_settings_obj()

    if sni != old.sni or port != old.xray_port:
        result = await xray.apply(new)
        if not result.ok:
            await db.set_settings(
                {"sni": old.sni, "xray_port": str(old.xray_port)}
            )
            return _msg(f"应用失败：{result.message}")

    return _msg("已保存")


@router.post("/settings/password")
async def change_password(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")
    s = await db.get_settings_obj()
    if not verify_password(
        s.admin_password_hash, str(form.get("old_password") or "")
    ):
        return _msg("当前密码错误")
    new_password = str(form.get("new_password") or "")
    confirm = str(form.get("confirm") or "")
    if len(new_password) < 10:
        return _msg("新密码至少 10 位")
    if new_password != confirm:
        return _msg("两次输入不一致")
    await db.set_admin_password(hash_password(new_password))
    return _msg("密码已修改")


@router.post("/rotate-uuid")
async def rotate_uuid(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")
    old = await db.get_settings_obj()
    await db.set_setting("uuid", str(uuidlib.uuid4()))
    new = await db.get_settings_obj()
    result = await xray.apply(new)
    if not result.ok:
        await db.set_setting("uuid", old.uuid)
        await xray.apply(old)
        return _msg(f"轮换失败：{result.message}")
    return _msg("UUID 已轮换，所有客户端需要重新导入链接")


@router.post("/rotate-sub-token")
async def rotate_sub_token(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")
    await db.set_setting("sub_token", secrets.token_urlsafe(32))
    return _msg("订阅 token 已轮换")
