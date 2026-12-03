from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from .. import store as db, upstream, xray
from ..models import Settings
from ..security import check_csrf, is_logged_in
from ..upstream import UpstreamError, UpstreamNode, normalize_targets, parse_vless_link
from ..web import render

router = APIRouter()


def _msg(text: str) -> RedirectResponse:
    return RedirectResponse(f"/routing?msg={quote(text)}", status_code=303)


def _current_node(s: Settings) -> UpstreamNode | None:
    if not s.upstream_link:
        return None
    try:
        return parse_vless_link(s.upstream_link)
    except UpstreamError:
        return None


@router.get("/routing")
async def routing_page(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    s = await db.get_settings_obj()
    return render(
        request,
        "routing.html",
        node=_current_node(s),
        link_saved=bool(s.upstream_link),
        targets=s.upstream_targets,
        message=request.query_params.get("msg"),
    )


@router.post("/routing")
async def routing_save(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    link = str(form.get("link") or "").strip() or old.upstream_link
    try:
        node = parse_vless_link(link)
        targets = normalize_targets(str(form.get("targets") or ""))
    except UpstreamError as exc:
        return _msg(str(exc))
    if not targets:
        return _msg("请至少填写一个分流地址")
    return await _apply(old, link, targets, node)


@router.post("/routing/clear")
async def routing_clear(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    if not old.upstream_link and not old.upstream_targets:
        return _msg("当前没有分流设置")
    await db.set_settings({"upstream_link": "", "upstream_targets": ""})
    result = await xray.apply(await db.get_settings_obj())
    if not result.ok:
        await _restore(old)
        return _msg(f"清除失败：{result.message}")
    return _msg("已清除分流，所有流量恢复直连")


async def _apply(
    old: Settings, link: str, targets: list[str], node: UpstreamNode
) -> RedirectResponse:
    values = {"upstream_link": link, "upstream_targets": "\n".join(targets)}
    if (
        values["upstream_link"] == old.upstream_link
        and values["upstream_targets"] == old.upstream_targets
    ):
        return _msg("设置未变化，未重启 Xray")
    await db.set_settings(values)
    result = await xray.apply(await db.get_settings_obj())
    if not result.ok:
        await _restore(old)
        return _msg(f"应用失败：{result.message}")

    problem = await upstream.probe_tcp(node.host, node.port)
    message = f"已生效：{len(targets)} 个地址经「{node.name}」出站，其余地址直连"
    if problem:
        message += (
            f"。但从本机连接上游 {node.host}:{node.port} 失败（{problem}），"
            "命中的流量会失败"
        )
    return _msg(message)


async def _restore(old: Settings) -> None:
    await db.set_settings(
        {"upstream_link": old.upstream_link, "upstream_targets": old.upstream_targets}
    )
