from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
import threading
from datetime import datetime, timezone

from . import settings as cfg
from .xray import INBOUND_TAG

log = logging.getLogger("vpnd.usage")

SAMPLE_SECONDS = 30
TAIL_SECONDS = 2
MAX_CLIENTS = 100

_LINE_RE = re.compile(
    r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) from (.+?) accepted (.*)$"
)

_state_lock = threading.Lock()
_state: dict | None = None


def _int_or_none(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _load() -> dict:
    raw: dict = {}
    try:
        data = json.loads(cfg.USAGE_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            raw = data
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        raw = {}
    # Client records are memory-only; ignore any legacy copy on disk.
    traffic_raw = raw.get("traffic")
    traffic = traffic_raw if isinstance(traffic_raw, dict) else {}
    return {
        "clients": {},
        "traffic": {
            "up": int(traffic.get("up") or 0),
            "down": int(traffic.get("down") or 0),
            "raw_up": _int_or_none(traffic.get("raw_up")),
            "raw_down": _int_or_none(traffic.get("raw_down")),
            "sampled_at": str(traffic.get("sampled_at") or ""),
            "last_attempt_at": str(traffic.get("last_attempt_at") or ""),
            "last_error": str(traffic.get("last_error") or ""),
        },
        "log_offset": int(raw.get("log_offset") or 0),
        "log_inode": raw.get("log_inode"),
    }


def _get_state() -> dict:
    global _state
    if _state is None:
        _state = _load()
    return _state


def _save(state: dict) -> None:
    try:
        cfg.USAGE_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = cfg.USAGE_PATH.with_name(cfg.USAGE_PATH.name + ".tmp")
        persisted = {
            "traffic": state["traffic"],
            "log_offset": state.get("log_offset", 0),
            "log_inode": state.get("log_inode"),
        }
        payload = json.dumps(persisted, ensure_ascii=False, indent=2) + "\n"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, cfg.USAGE_PATH)
    except OSError as exc:
        log.warning("usage save failed: %s", exc)


def _strip_port(value: str) -> str:
    addr = value.strip()
    if addr.startswith(("tcp:", "udp:")):
        addr = addr[4:]
    if addr.startswith("["):
        end = addr.find("]")
        return addr[1:end] if end > 0 else ""
    host, sep, port = addr.rpartition(":")
    if sep and port.isdigit():
        return host
    return addr


def _parse_time(stamp: str) -> str:
    for fmt in ("%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S"):
        try:
            return (
                datetime.strptime(stamp, fmt)
                .astimezone(timezone.utc)
                .isoformat(timespec="seconds")
            )
        except ValueError:
            continue
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _record_line(state: dict, line: str) -> bool:
    match = _LINE_RE.match(line.strip())
    if not match:
        return False
    stamp, addrport, rest = match.groups()
    ip = _strip_port(addrport)
    if not ip:
        return False
    when = _parse_time(stamp)
    target = (rest.strip().split() or [""])[0]
    if target in (f"tcp:{cfg.XRAY_API_ADDR}", f"udp:{cfg.XRAY_API_ADDR}"):
        # The panel's own Stats API queries show up as inbound connections.
        return False
    clients = state["clients"]
    record = clients.get(ip)
    if record is None:
        clients[ip] = {
            "connections": 1,
            "first_seen": when,
            "last_seen": when,
        }
    else:
        record["connections"] = int(record.get("connections") or 0) + 1
        record["last_seen"] = when
        record.setdefault("first_seen", when)
    return True


def _prune(state: dict) -> None:
    clients = state["clients"]
    if len(clients) <= MAX_CLIENTS:
        return
    keep = sorted(
        clients.items(),
        key=lambda item: str(item[1].get("last_seen") or ""),
        reverse=True,
    )[:MAX_CLIENTS]
    state["clients"] = dict(keep)


def _tail(state: dict) -> bool:
    try:
        stat = cfg.XRAY_ACCESS_LOG.stat()
    except OSError:
        return False
    inode = f"{stat.st_dev}:{stat.st_ino}"
    offset = int(state.get("log_offset") or 0)
    if state.get("log_inode") != inode or stat.st_size < offset:
        offset = 0
        state["log_inode"] = inode
    if stat.st_size == offset:
        state["log_offset"] = offset
        return False
    try:
        with open(cfg.XRAY_ACCESS_LOG, "rb") as fh:
            fh.seek(offset)
            data = fh.read()
    except OSError:
        return False
    last_newline = data.rfind(b"\n")
    if last_newline < 0:
        return False
    complete = data[: last_newline + 1]
    state["log_offset"] = offset + len(complete)
    changed = False
    for line in complete.decode("utf-8", errors="replace").splitlines():
        if _record_line(state, line):
            changed = True
    if changed:
        _prune(state)
    if data.endswith(b"\n"):
        # Xray appends after truncation (O_APPEND); drop lines after parsing.
        try:
            os.truncate(cfg.XRAY_ACCESS_LOG, 0)
            state["log_offset"] = 0
        except OSError:
            pass
    return changed


def parse_statsquery(text: str, tag: str = INBOUND_TAG) -> tuple[int, int]:
    start = text.find("{")
    if start < 0:
        return 0, 0
    try:
        data = json.loads(text[start:])
    except json.JSONDecodeError:
        return 0, 0
    up = down = 0
    for item in data.get("stat") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        value = _int_or_none(item.get("value")) or 0
        if name == f"inbound>>>{tag}>>>traffic>>>uplink":
            up += value
        elif name == f"inbound>>>{tag}>>>traffic>>>downlink":
            down += value
    return up, down


def _statsquery() -> tuple[int, str]:
    proc = subprocess.run(
        [
            str(cfg.XRAY_BIN),
            "api",
            "statsquery",
            f"--server={cfg.XRAY_API_ADDR}",
            "-pattern",
            "inbound>>>",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _accumulate(traffic: dict, up: int, down: int, now: str) -> None:
    for total_key, raw_key, value in (
        ("up", "raw_up", up),
        ("down", "raw_down", down),
    ):
        raw = _int_or_none(traffic.get(raw_key))
        total = int(traffic.get(total_key) or 0)
        # raw counters reset when Xray restarts; treat a decrease as a new epoch.
        total += value if raw is None or value < raw else value - raw
        traffic[total_key] = total
        traffic[raw_key] = value
    traffic["sampled_at"] = now
    traffic["last_error"] = ""


def _drop_error_log() -> None:
    try:
        os.truncate(cfg.XRAY_ERROR_LOG, 0)
    except OSError:
        pass


def _poll(sample: bool) -> None:
    measured: tuple[int, int] | None = None
    error = ""
    if sample:
        try:
            code, output = _statsquery()
        except Exception as exc:
            error = str(exc)[:300]
        else:
            if code == 0:
                measured = parse_statsquery(output)
            else:
                error = (output.strip() or f"exit {code}")[-300:]
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _state_lock:
        state = _get_state()
        changed = _tail(state)
        if sample:
            traffic = state["traffic"]
            traffic["last_attempt_at"] = now
            if measured is None:
                traffic["last_error"] = error or "stats query failed"
            else:
                _accumulate(traffic, measured[0], measured[1], now)
            changed = True
        if changed:
            _save(state)
    if sample:
        _drop_error_log()


async def run_forever() -> None:
    await asyncio.to_thread(_poll, True)
    tick = 0
    while True:
        await asyncio.sleep(TAIL_SECONDS)
        tick += 1
        await asyncio.to_thread(_poll, tick % (SAMPLE_SECONDS // TAIL_SECONDS) == 0)


def snapshot() -> dict:
    with _state_lock:
        state = _get_state()
        clients = [
            {"ip": ip, **dict(record)} for ip, record in state["clients"].items()
        ]
        clients.sort(key=lambda item: str(item.get("last_seen") or ""), reverse=True)
        return {
            "clients": clients,
            "traffic": dict(state["traffic"]),
            "client_count": len(clients),
        }


async def clear_clients() -> None:
    def run() -> None:
        with _state_lock:
            state = _get_state()
            state["clients"] = {}
            _save(state)

    await asyncio.to_thread(run)


def human_bytes(value) -> str:
    number = float(_int_or_none(value) or 0)
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    for unit in units:
        if number < 1024 or unit == units[-1]:
            return f"{number:.0f} {unit}" if unit == "B" else f"{number:.1f} {unit}"
        number /= 1024
    return f"{number:.1f} PiB"
