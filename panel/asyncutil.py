from __future__ import annotations

import asyncio
import weakref
from typing import Any

_locks: "weakref.WeakKeyDictionary[Any, dict[str, asyncio.Lock]]" = (
    weakref.WeakKeyDictionary()
)


def get_lock(name: str) -> asyncio.Lock:
    """Return a lock scoped to the current event loop.

    asyncio primitives bind to the first loop that uses them, so a module-level
    lock breaks test loops and anything that runs more than one loop per process.
    """
    loop = asyncio.get_running_loop()
    per_loop = _locks.get(loop)
    if per_loop is None:
        per_loop = {}
        _locks[loop] = per_loop
    lock = per_loop.get(name)
    if lock is None:
        lock = asyncio.Lock()
        per_loop[name] = lock
    return lock
