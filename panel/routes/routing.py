from __future__ import annotations

import json
import time
from dataclasses import dataclass
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from .. import store as db, upstream, xray
from ..models import Settings
from ..security import check_csrf, is_logged_in
from ..upstream import UpstreamError, UpstreamNode, normalize_targets, parse_vless_link
from ..web import render

router = APIRouter()

# 延迟是 VPS 到上游的 TCP 连接耗时，只在选择或保存时测一次；-1 表示连接失败。重启后清空。
_latency: dict[str, int] = {}


@dataclass(frozen=True)
class NodeView:
    name: str
    address: str
    port: str
    network: str
    tls: str
    selected: bool
    delay_text: str
    delay_class: str


def _msg(text: str) -> RedirectResponse:
    return RedirectResponse(f"/routing?msg={quote(text)}", status_code=303)


def _flag(enabled: bool) -> str:
    return "1" if enabled else "0"


def _links_json(links) -> str:
    return json.dumps(list(links), ensure_ascii=False)


def _parse_or_none(link: str) -> UpstreamNode | None:
    if not link:
        return None
    try:
        return parse_vless_link(link)
    except UpstreamError:
        return None


def _name(link: str) -> str:
    node = _parse_or_none(link)
    return node.name if node else "（无法解析）"


def _snapshot(s: Settings) -> dict[str, str]:
    return {
        "upstream_links": _links_json(s.upstream_links),
        "upstream_link": s.upstream_link,
        "upstream_targets": s.upstream_targets,
        "upstream_global": _flag(s.upstream_global),
        "upstream_enabled": _flag(s.upstream_enabled),
    }


def _index_of(form, links: tuple[str, ...]) -> int | None:
    try:
        index = int(str(form.get("index") or ""))
    except ValueError:
        return None
    return index if 0 <= index < len(links) else None


def _delay_view(link: str) -> tuple[str, str]:
    delay = _latency.get(link)
    if delay is None:
        return "—", "none"
    if delay < 0:
        return "-1", "fail"
    return str(delay), "ok"


def _node_views(s: Settings) -> list[NodeView]:
    views: list[NodeView] = []
    for link in s.upstream_links:
        delay_text, delay_class = _delay_view(link)
        selected = link == s.upstream_link
        node = _parse_or_none(link)
        if node is None:
            views.append(
                NodeView(
                    name="（无法解析）",
                    address="",
                    port="",
                    network="",
                    tls="",
                    selected=selected,
                    delay_text=delay_text,
                    delay_class=delay_class,
                )
            )
            continue
        views.append(
            NodeView(
                name=node.name,
                address=node.host,
                port=str(node.port),
                network=node.network,
                tls="" if node.security == "none" else node.security,
                selected=selected,
                delay_text=delay_text,
                delay_class=delay_class,
            )
        )
    return views


async def _probe_note(s: Settings) -> str:
    node = _parse_or_none(s.upstream_link)
    if node is None:
        return ""
    started = time.perf_counter()
    problem = await upstream.probe_tcp(node.host, node.port)
    elapsed = int((time.perf_counter() - started) * 1000)
    _latency[s.upstream_link] = -1 if problem else elapsed
    if problem is None:
        return ""
    if s.upstream_global:
        return (
            f"。但从本机连接上游 {node.host}:{node.port} 失败（{problem}），"
            "开启的全局分流会让所有流量不通，建议关闭"
        )
    return f"。但从本机连接上游 {node.host}:{node.port} 失败（{problem}），命中的流量会失败"


async def _commit(
    old: Settings,
    values: dict[str, str],
    message: str,
    *,
    restart: bool,
    probe: bool = False,
) -> RedirectResponse:
    await db.set_settings(values)
    note = ""
    if restart:
        result = await xray.apply(await db.get_settings_obj())
        if not result.ok:
            await db.set_settings(_snapshot(old))
            return _msg(f"应用失败，已恢复之前的设置：{result.message}")
        if probe:
            note = await _probe_note(await db.get_settings_obj())
    return _msg(message + note)


@router.get("/routing")
async def routing_page(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    s = await db.get_settings_obj()
    active = _parse_or_none(s.upstream_link)
    return render(
        request,
        "routing.html",
        nodes=_node_views(s),
        active_name=active.name if active else "",
        active_ready=active is not None,
        global_on=s.upstream_global,
        routing_on=s.upstream_enabled,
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
    try:
        targets = normalize_targets(str(form.get("targets") or ""))
    except UpstreamError as exc:
        return _msg(str(exc))
    if not targets and not old.upstream_global:
        return _msg("请至少填写一个分流地址，或先开启全局分流")
    values = {"upstream_targets": "\n".join(targets)}
    if values["upstream_targets"] == old.upstream_targets:
        return _msg("设置未变化，未重启 Xray")
    if not old.upstream_enabled:
        return await _commit(
            old, values, "分流地址已保存（分流已关闭，恢复分流后生效）", restart=False
        )
    if old.upstream_global:
        return await _commit(
            old, values, "分流地址已保存（全局分流开启中，暂不生效）", restart=False
        )
    if not old.upstream_link:
        return await _commit(old, values, "分流地址已保存，选择上游后生效", restart=False)
    return await _commit(
        old,
        values,
        f"已生效：{len(targets)} 个地址经当前上游出站，其余地址直连",
        restart=True,
    )


@router.post("/routing/add")
async def routing_add(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    seen = set(old.upstream_links)
    added: list[str] = []
    errors: list[str] = []
    duplicates = 0
    for number, raw in enumerate(str(form.get("links") or "").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            parse_vless_link(line)
        except UpstreamError as exc:
            errors.append(f"第 {number} 行：{exc}")
            continue
        if line in seen:
            duplicates += 1
            continue
        seen.add(line)
        added.append(line)
    if not added:
        if errors:
            return _msg("；".join(errors))
        if duplicates:
            return _msg("这些链接已经在列表中")
        return _msg("请粘贴至少一条 vless:// 链接")

    values = {"upstream_links": _links_json([*old.upstream_links, *added])}
    first = not old.upstream_link
    message = f"已添加 {len(added)} 条"
    if duplicates:
        message += f"，{duplicates} 条重复已忽略"
    if first:
        values["upstream_link"] = added[0]
        message += f"，已将「{_name(added[0])}」设为当前上游"
    if errors:
        message += "。未添加的行：" + "；".join(errors)
    restart = first and old.upstream_enabled
    return await _commit(old, values, message, restart=restart, probe=restart)


@router.post("/routing/select")
async def routing_select(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    index = _index_of(form, old.upstream_links)
    if index is None:
        return _msg("没有这条链接")
    link = old.upstream_links[index]
    if link == old.upstream_link:
        return _msg("这条链接已经是当前上游")
    message = f"已切换到「{_name(link)}」，分流和全局分流都改走它"
    if not old.upstream_enabled:
        message += "（分流已关闭，恢复分流后生效）"
    return await _commit(
        old,
        {"upstream_link": link},
        message,
        restart=old.upstream_enabled,
        probe=old.upstream_enabled,
    )


@router.post("/routing/delete")
async def routing_delete(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    index = _index_of(form, old.upstream_links)
    if index is None:
        return _msg("没有这条链接")
    link = old.upstream_links[index]
    name = _name(link)
    remaining = [
        item for position, item in enumerate(old.upstream_links) if position != index
    ]
    _latency.pop(link, None)
    if link != old.upstream_link:
        return await _commit(
            old,
            {"upstream_links": _links_json(remaining)},
            f"已删除「{name}」",
            restart=False,
        )
    if remaining:
        values = {
            "upstream_links": _links_json(remaining),
            "upstream_link": remaining[0],
        }
        return await _commit(
            old,
            values,
            f"已删除当前上游「{name}」，已切换到「{_name(remaining[0])}」",
            restart=True,
            probe=True,
        )
    values = {
        "upstream_links": "[]",
        "upstream_link": "",
        "upstream_targets": "",
        "upstream_global": "0",
        "upstream_enabled": "1",
    }
    return await _commit(
        old,
        values,
        "已删除最后一条链接，分流已清除，所有流量恢复直连",
        restart=True,
    )


@router.post("/routing/global")
async def routing_global(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    enable = str(form.get("enabled") or "") == "1"
    if enable and _parse_or_none(old.upstream_link) is None:
        return _msg("请先选择一条可用的上游链接，再开启全局分流")
    if enable == old.upstream_global:
        return _msg("全局分流状态未变化")
    if enable:
        message = "已开启全局分流：所有流量经当前上游出站"
    else:
        message = "已关闭全局分流，只有分流地址列表中的目标经上游出站"
    if not old.upstream_enabled:
        message += "（分流已关闭，恢复分流后生效）"
    restart = old.upstream_enabled
    return await _commit(
        old,
        {"upstream_global": _flag(enable)},
        message,
        restart=restart,
        probe=restart and enable,
    )


@router.post("/routing/enable")
async def routing_enable(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    enable = str(form.get("enabled") or "") == "1"
    if enable == old.upstream_enabled:
        return _msg("分流状态未变化")
    if enable and _parse_or_none(old.upstream_link) is None:
        return _msg("请先选择一条可用的上游链接，再开启分流")
    if enable:
        where = "所有流量经当前上游出站" if old.upstream_global else "勾选的地址经当前上游出站"
        message = f"已开启分流：{where}"
    else:
        message = "已关闭分流，所有流量直连"
    return await _commit(
        old,
        {"upstream_enabled": _flag(enable)},
        message,
        restart=True,
        probe=enable,
    )


@router.post("/routing/clear")
async def routing_clear(request: Request):
    if not is_logged_in(request):
        return RedirectResponse("/login", 303)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf") or "")):
        return _msg("CSRF 校验失败")

    old = await db.get_settings_obj()
    if not old.upstream_links and not old.upstream_targets and not old.upstream_global:
        return _msg("当前没有分流设置")
    _latency.clear()
    values = {
        "upstream_links": "[]",
        "upstream_link": "",
        "upstream_targets": "",
        "upstream_global": "0",
        "upstream_enabled": "1",
    }
    return await _commit(
        old,
        values,
        "已清除全部上游和分流地址，所有流量恢复直连",
        restart=bool(old.upstream_link),
    )
