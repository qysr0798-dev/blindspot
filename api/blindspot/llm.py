"""Provider-agnostic LLM access with a per-tenant monthly budget guard.

Supported providers: anthropic, openai (and any OpenAI-compatible endpoint:
Qwen, Kimi, GLM, Groq, Together, vLLM, LM Studio...), deepseek, mimo (Xiaomi),
ollama (local), gemini.
With provider "none" every caller falls back to deterministic logic, so the
platform is fully functional offline.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import time
from urllib.parse import urlsplit, urlunsplit

import httpx

from . import config, db

# rough USD per 1K tokens (input+output blended) for budget accounting
DEFAULT_RATE = {"anthropic": 0.006, "openai": 0.004, "gemini": 0.002, "ollama": 0.0, "deepseek": 0.001, "mimo": 0.002}
# OpenAI-compatible presets (default base URL, default model). Any other OpenAI-compatible
# provider (Qwen, Kimi, GLM, Groq, vLLM...) works through "openai" + its base_url.
PRESETS = {
    "deepseek": ("https://api.deepseek.com", "deepseek-flash"),
    "mimo": ("https://api.xiaomimimo.com/v1", "mimo-v2.5-pro"),
}
PROVIDERS = ["none", "anthropic", "openai", "deepseek", "mimo", "ollama", "gemini"]
DEFAULT_BASE = {"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com/v1",
                "deepseek": "https://api.deepseek.com", "mimo": "https://api.xiaomimimo.com/v1",
                "gemini": "https://generativelanguage.googleapis.com/v1beta", "ollama": "http://127.0.0.1:11434"}
# API keys are only ever sent to these hosts (plus BLINDSPOT_LLM_HOSTS).
ALLOWED_HOSTS = {
    "anthropic": {"api.anthropic.com"},
    "openai": {"api.openai.com", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "api.moonshot.ai",
               "api.moonshot.cn", "open.bigmodel.cn", "api.groq.com", "api.together.xyz", "openrouter.ai"},
    "deepseek": {"api.deepseek.com"},
    "mimo": {"api.xiaomimimo.com"},
    "gemini": {"generativelanguage.googleapis.com"},
    "ollama": set(),
}
_budget_lock = threading.Lock()


class LLMUnavailable(RuntimeError):
    pass


class UnsafeDestination(ValueError):
    pass


def _ip_allowed(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    if config.LLM_ALLOW_PRIVATE:
        return not a.is_multicast and not a.is_unspecified
    bad = (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified
           or (isinstance(a, ipaddress.IPv4Address) and a in ipaddress.ip_network("100.64.0.0/10")))
    return not bad


def check_destination(provider: str, base_url: str, resolve: bool = True) -> tuple[str, str]:
    """Validate an LLM endpoint. Returns (host, pinned_ip). Raises UnsafeDestination."""
    u = urlsplit(base_url)
    if u.scheme not in ("https", "http"):
        raise UnsafeDestination("base_url must be http(s)")
    if u.scheme == "http" and not config.LLM_ALLOW_PRIVATE:
        raise UnsafeDestination("base_url must use https (plain http only for on-prem with BLINDSPOT_LLM_ALLOW_PRIVATE=1)")
    if u.username or u.password or u.query or u.fragment:
        raise UnsafeDestination("base_url must not contain credentials, query or fragment")
    host = (u.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeDestination("base_url has no host")
    allowed = ALLOWED_HOSTS.get(provider, set()) | config.LLM_EXTRA_HOSTS
    if not config.LLM_ALLOW_PRIVATE and host not in allowed:
        raise UnsafeDestination(f"host {host} is not an allowed endpoint for {provider} "
                                "(ask the platform admin to add it to BLINDSPOT_LLM_HOSTS)")
    if not resolve:
        return host, ""
    try:
        infos = socket.getaddrinfo(host, u.port or (443 if u.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise UnsafeDestination(f"cannot resolve {host}: {e}") from e
    ips = sorted({i[4][0] for i in infos})
    if not ips or not all(_ip_allowed(ip) for ip in ips):
        raise UnsafeDestination(f"{host} resolves to a private, loopback or metadata address")
    return host, ips[0]


def _pinned_post(c: httpx.Client, provider: str, url: str, **kw) -> httpx.Response:
    """POST to the IP validated a moment ago (no second DNS lookup → no DNS rebinding).
    TLS still verifies the certificate against the real host name (SNI)."""
    u = urlsplit(url)
    host, ip = check_destination(provider, f"{u.scheme}://{u.netloc}")
    netloc_ip = (f"[{ip}]" if ":" in ip else ip) + (f":{u.port}" if u.port else "")
    pinned = urlunsplit((u.scheme, netloc_ip, u.path, u.query, ""))
    headers = dict(kw.pop("headers", {}) or {})
    headers["Host"] = u.netloc
    return c.post(pinned, headers=headers, extensions={"sni_hostname": host}, **kw)


def get_config(tenant_id: str, masked: bool = False) -> dict:
    cfg = db.get_setting(tenant_id, "llm", {"provider": "none", "model": "", "base_url": "", "api_key": ""})
    if masked:
        cfg = dict(cfg)
        k = cfg.get("api_key") or ""
        cfg["api_key"] = (k[:4] + "…" + k[-4:]) if len(k) > 10 else ("set" if k else "")
    return cfg


def set_config(tenant_id: str, provider: str, model: str = "", base_url: str = "", api_key: str | None = None) -> None:
    if provider not in PROVIDERS:
        raise ValueError(f"provider must be one of {PROVIDERS}")
    if provider == "ollama" and not config.LLM_ALLOW_PRIVATE:
        raise ValueError("ollama is a local endpoint: enable it with BLINDSPOT_LLM_ALLOW_PRIVATE=1 on the server")
    if provider != "none":
        check_destination(provider, base_url.strip().rstrip("/") or DEFAULT_BASE[provider], resolve=False)
    old = get_config(tenant_id)
    db.set_setting(tenant_id, "llm", {
        "provider": provider, "model": model.strip(), "base_url": base_url.strip().rstrip("/"),
        "api_key": old.get("api_key", "") if api_key is None else api_key.strip(),
    })


def budget_status(tenant_id: str) -> dict:
    with db.platform() as con:
        t = con.execute("SELECT monthly_budget_usd FROM tenants WHERE id=?", (tenant_id,)).fetchone()
    budget = float(t["monthly_budget_usd"]) if t else config.DEFAULT_MONTHLY_BUDGET_USD
    with db.tenant(tenant_id) as con:
        u = con.execute("SELECT * FROM usage WHERE month=?", (db.month_key(),)).fetchone()
    spent = float(u["llm_usd"]) if u else 0.0
    cap = round(budget * config.DEFAULT_LLM_SHARE, 2)
    return {"monthly_budget_usd": budget, "llm_cap_usd": cap, "llm_spent_usd": round(spent, 4),
            "llm_calls": int(u["llm_calls"]) if u else 0, "exhausted": spent >= cap}


def _cost(chars: int, provider: str) -> float:
    return (chars / 4 / 1000) * DEFAULT_RATE.get(provider, 0.005)


def _reserve(tenant_id: str, usd: float) -> None:
    """Atomically check the cap and reserve the worst-case cost (process lock + SQLite write lock)."""
    with _budget_lock:
        cap = budget_status(tenant_id)["llm_cap_usd"]
        with db.tenant(tenant_id) as con:
            con.execute("BEGIN IMMEDIATE")
            u = con.execute("SELECT llm_usd FROM usage WHERE month=?", (db.month_key(),)).fetchone()
            spent = float(u["llm_usd"]) if u else 0.0
            if spent + usd > cap:
                raise LLMUnavailable("monthly LLM budget exhausted")
            con.execute("INSERT INTO usage(month,llm_usd,llm_calls) VALUES(?,?,1) ON CONFLICT(month) DO UPDATE SET "
                        "llm_usd=llm_usd+excluded.llm_usd, llm_calls=llm_calls+1", (db.month_key(), usd))


def _settle(tenant_id: str, reserved: float, actual: float) -> None:
    with db.tenant(tenant_id) as con:
        con.execute("UPDATE usage SET llm_usd=MAX(0, llm_usd-?) WHERE month=?", (max(0.0, reserved - actual), db.month_key()))


def complete(tenant_id: str, system: str, prompt: str, max_tokens: int = 1200) -> str:
    cfg = get_config(tenant_id)
    p = cfg.get("provider", "none")
    if p == "none":
        raise LLMUnavailable("no LLM provider configured")
    model, key, base = cfg.get("model"), cfg.get("api_key"), cfg.get("base_url")
    base = (base or DEFAULT_BASE.get(p, "")).rstrip("/")
    try:
        check_destination(p, base, resolve=False)
    except UnsafeDestination as e:
        raise LLMUnavailable(f"LLM endpoint refused: {e}") from e
    reserved = _cost(len(system) + len(prompt) + max_tokens * 4, p)
    _reserve(tenant_id, reserved)
    text = ""
    try:
        with httpx.Client(timeout=90, follow_redirects=False, trust_env=False) as c:
            if p == "anthropic":
                r = _pinned_post(c, p, base + "/v1/messages",
                           headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                           json={"model": model or "claude-sonnet-5-5", "max_tokens": max_tokens, "system": system,
                                 "messages": [{"role": "user", "content": prompt}]})
                r.raise_for_status()
                text = "".join(b.get("text", "") for b in r.json().get("content", []))
            elif p == "openai" or p in PRESETS:
                dmodel = PRESETS.get(p, ("", "gpt-4o-mini"))[1]
                r = _pinned_post(c, p, base + "/chat/completions",
                           headers={"Authorization": f"Bearer {key}"},
                           json={"model": model or dmodel, "max_tokens": max_tokens,
                                 "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]})
                r.raise_for_status()
                text = r.json()["choices"][0]["message"]["content"]
            elif p == "ollama":
                r = _pinned_post(c, p, base + "/api/chat",
                           json={"model": model or "llama3.1", "stream": False,
                                 "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]})
                r.raise_for_status()
                text = r.json()["message"]["content"]
            elif p == "gemini":
                url = base + f"/models/{model or 'gemini-2.0-flash'}:generateContent"
                r = _pinned_post(c, p, url, headers={"x-goog-api-key": key},
                           json={"systemInstruction": {"parts": [{"text": system}]},
                                 "contents": [{"role": "user", "parts": [{"text": prompt}]}]})
                r.raise_for_status()
                text = "".join(pt.get("text", "") for pt in r.json()["candidates"][0]["content"]["parts"])
            else:
                raise LLMUnavailable(f"unknown provider {p}")
    except (httpx.HTTPError, KeyError, IndexError, ValueError) as e:
        _settle(tenant_id, reserved, 0.0)
        raise LLMUnavailable(f"LLM call failed: {e}") from e
    _settle(tenant_id, reserved, min(reserved, _cost(len(system) + len(prompt) + len(text), p)))
    return text
