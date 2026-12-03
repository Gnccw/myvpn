from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque

from argon2 import PasswordHasher

_hasher = PasswordHasher()

_LOGIN_WINDOW = 60.0
_LOGIN_MAX = 5
_LOCK_SECONDS = 60.0
_failures: dict[str, deque[float]] = defaultdict(deque)
_locked_until: dict[str, float] = {}


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    if not password_hash:
        return False
    try:
        return _hasher.verify(password_hash, password)
    except Exception:
        return False


def login_allowed(host: str) -> tuple[bool, int]:
    now = time.monotonic()
    until = _locked_until.get(host, 0.0)
    if until > now:
        return False, int(until - now) + 1
    return True, 0


def record_login_failure(host: str) -> None:
    now = time.monotonic()
    q = _failures[host]
    q.append(now)
    while q and now - q[0] > _LOGIN_WINDOW:
        q.popleft()
    if len(q) >= _LOGIN_MAX:
        _locked_until[host] = now + _LOCK_SECONDS
        q.clear()


def reset_login_failures(host: str) -> None:
    _failures.pop(host, None)
    _locked_until.pop(host, None)


def get_csrf(request) -> str:
    token = request.session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf"] = token
    return token


def check_csrf(request, token: str | None) -> bool:
    expected = request.session.get("csrf", "")
    if not token or not expected:
        return False
    if not token.isascii() or not expected.isascii():
        return False
    return secrets.compare_digest(expected, token)


def is_logged_in(request) -> bool:
    return bool(request.session.get("admin"))
