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
        global_on=s.upstream_global,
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
    if not targets and not old.upstream_global:
        return _msg("请至少填写一个分流地址，或先开启全局分流")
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
    await db.set_settings(
        {"upstream_link": "", "upstream_targets": "", "upstream_global": "0"}
    )
    result = await xray.apply(await db.get_settings_obj())
    if not result.ok:
        await _restore(old)
        return _msg(f"清除失败：{result.message}")
    return _msg("已清除分流，所有流量恢复直连")


@router.post("/routing/global")
async def routing_global(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    enable = str(form.get("enabled") or "") == "1"
    node = _current_node(old)
    if enable and node is None:
        return _msg("请先保存可用的上游 VPN 链接，再开启全局分流")
    if enable == old.upstream_global:
        return _msg("全局分流状态未变化")
    await db.set_settings({"upstream_global": _flag(enable)})
    result = await xray.apply(await db.get_settings_obj())
    if not result.ok:
        await _restore(old)
        return _msg(f"切换失败：{result.message}")
    if not enable:
        return _msg("已关闭全局分流，只有分流地址列表中的目标经上游出站")
    problem = await upstream.probe_tcp(node.host, node.port)
    message = f"已开启全局分流：所有流量经「{node.name}」出站"
    if problem:
        message += (
            f"。但从本机连接上游 {node.host}:{node.port} 失败（{problem}），"
            "所有流量都会不通，建议立即关闭"
        )
    return _msg(message)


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
    if old.upstream_global:
        message = f"已生效：所有流量经「{node.name}」出站（全局分流已开启，分流地址暂不生效）"
    else:
        message = f"已生效：{len(targets)} 个地址经「{node.name}」出站，其余地址直连"
    if problem:
        message += (
            f"。但从本机连接上游 {node.host}:{node.port} 失败（{problem}），"
            "命中的流量会失败"
        )
    return _msg(message)


def _flag(enabled: bool) -> str:
    return "1" if enabled else "0"


async def _restore(old: Settings) -> None:
    await db.set_settings(
        {
            "upstream_link": old.upstream_link,
            "upstream_targets": old.upstream_targets,
            "upstream_global": _flag(old.upstream_global),
        }
    )
