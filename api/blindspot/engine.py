"""Client for the Go detection engine."""
from __future__ import annotations

import httpx

from . import config

CHUNK = 5000


class EngineError(RuntimeError):
    pass


def _client() -> httpx.Client:
    return httpx.Client(base_url=config.ENGINE_URL, timeout=120, trust_env=False)


def health() -> bool:
    try:
        with _client() as c:
            return c.get("/health").status_code == 200
    except httpx.HTTPError:
        return False


def wait_ready(timeout: float = 30.0) -> bool:
    """Block until the engine answers /health (startup ordering), or give up after timeout."""
    import time
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if health():
            return True
        time.sleep(0.3)
    return False


def evaluate(rules: list[tuple[str, dict]], events: list[dict]) -> dict[str, dict]:
    """Return {rule_id: {"matches": [event indexes], "eval_ns": int, "error": str}}."""
    out: dict[str, dict] = {rid: {"matches": [], "eval_ns": 0, "error": ""} for rid, _ in rules}
    if not rules:
        return out
    payload_rules = [{"id": rid, "rule": norm} for rid, norm in rules]
    try:
        with _client() as c:
            chunks = range(0, max(len(events), 1), CHUNK)
            for start in chunks:
                batch = events[start:start + CHUNK]
                r = c.post("/v1/evaluate", json={"rules": payload_rules, "events": batch})
                if r.status_code != 200:
                    raise EngineError(f"engine HTTP {r.status_code}: {r.text[:200]}")
                for res in r.json()["results"]:
                    o = out[res["id"]]
                    if res.get("error"):
                        o["error"] = res["error"]
                    o["matches"].extend(start + i for i in res["matches"])
                    o["eval_ns"] += res["eval_ns"]
    except httpx.HTTPError as e:
        raise EngineError(f"detection engine unreachable at {config.ENGINE_URL}: {e}") from e
    return out


def validate(normalized: dict) -> str | None:
    """Return None if valid, else the engine's error message."""
    try:
        with _client() as c:
            r = c.post("/v1/validate", json=normalized)
    except httpx.HTTPError as e:
        raise EngineError(f"detection engine unreachable at {config.ENGINE_URL}: {e}") from e
    data = r.json()
    return None if data.get("ok") else data.get("error", "invalid rule")
