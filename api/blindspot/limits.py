"""Abuse protection: request body cap (ASGI), sliding-window rate limits, and a
concurrency cap for CPU/RAM-heavy operations (judge, AutoFix, ingestion, labs)."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from contextlib import contextmanager

from . import config


class RateLimited(Exception):
    def __init__(self, retry_after: int):
        super().__init__("too many requests")
        self.retry_after = retry_after


class Busy(Exception):
    pass


class _Window:
    def __init__(self):
        self.lock = threading.Lock()
        self.hits: dict[str, deque] = defaultdict(deque)
        self.last_prune = time.monotonic()

    def check(self, key: str, limit: int, window: float = 60.0) -> None:
        now = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                raise RateLimited(int(window - (now - q[0])) + 1)
            q.append(now)
            if now - self.last_prune > 300:  # keep memory bounded
                for k in [k for k, v in self.hits.items() if not v or now - v[-1] > window]:
                    del self.hits[k]
                self.last_prune = now

    def reset(self) -> None:
        with self.lock:
            self.hits.clear()


window = _Window()
_heavy_sem: list[threading.BoundedSemaphore | None] = [None]
_sem_lock = threading.Lock()


def _sem() -> threading.BoundedSemaphore:
    with _sem_lock:
        if _heavy_sem[0] is None:
            _heavy_sem[0] = threading.BoundedSemaphore(max(1, config.HEAVY_CONCURRENCY))
        return _heavy_sem[0]


def check_login(ip: str, tenant: str, username: str) -> None:
    window.check(f"login-ip:{ip}", config.LOGIN_RATE_PER_MIN)
    window.check(f"login-user:{tenant}:{username.lower()}", config.LOGIN_RATE_PER_MIN)


@contextmanager
def heavy(tenant_id: str, user: str):
    window.check(f"heavy:{tenant_id}:{user}", config.HEAVY_RATE_PER_MIN)
    s = _sem()
    if not s.acquire(timeout=60):
        raise Busy("server busy: too many heavy operations running, retry shortly")
    try:
        yield
    finally:
        s.release()


class BodyLimitMiddleware:
    """Rejects bodies over config.MAX_BODY_BYTES (declared or streamed) with 413."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = config.MAX_BODY_BYTES
        for k, v in scope.get("headers", []):
            if k == b"content-length" and v.isdigit() and int(v) > limit:
                return await _reply_413(send)
        seen = 0
        started = False

        async def capped_receive():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > limit:
                    raise _TooLarge()
            return msg

        async def tracking_send(msg):
            nonlocal started
            if msg["type"] == "http.response.start":
                started = True
            await send(msg)

        try:
            await self.app(scope, capped_receive, tracking_send)
        except _TooLarge:
            if not started:
                await _reply_413(send)


class _TooLarge(Exception):
    pass


async def _reply_413(send):
    body = b'{"error":"request body too large"}'
    await send({"type": "http.response.start", "status": 413,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
