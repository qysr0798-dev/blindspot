"""BLINDSPOT HTTP API and dashboard host."""
from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, attack, config, db, engine, labs, limits, llm, security, services, sigma, triage
from .security import AuthError, Principal

log = logging.getLogger("blindspot")
STATIC = Path(__file__).resolve().parent.parent / "static"


async def _validator_loop():
    while True:
        await asyncio.sleep(config.CV_INTERVAL_MIN * 60)
        for tid in await asyncio.to_thread(db.list_tenant_ids):
            try:
                await asyncio.to_thread(services.continuous_validation, tid)
            except Exception as e:  # keep the loop alive; record and continue
                log.exception("continuous validation failed for %s: %s", tid, e)


@asynccontextmanager
async def lifespan(app: FastAPI):
    config.ensure_dirs()
    if not await asyncio.to_thread(engine.wait_ready, 30.0):
        log.warning("detection engine not reachable at %s; /api/health will report it", config.ENGINE_URL)
    task = asyncio.create_task(_validator_loop()) if config.CV_INTERVAL_MIN > 0 else None
    yield
    if task:
        task.cancel()


app = FastAPI(title="BLINDSPOT Autonomous Core", version=__version__, lifespan=lifespan,
              docs_url="/api/docs", openapi_url="/api/openapi.json")


app.add_middleware(limits.BodyLimitMiddleware)


@app.exception_handler(limits.RateLimited)
async def _rl(_, e: limits.RateLimited):
    return JSONResponse({"error": "too many requests"}, status_code=429, headers={"Retry-After": str(e.retry_after)})


@app.exception_handler(limits.Busy)
async def _busy(_, e):
    return JSONResponse({"error": str(e)}, status_code=503, headers={"Retry-After": "10"})


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith("/api/docs"):
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
    return resp


@app.exception_handler(AuthError)
async def _auth(_, e: AuthError):
    return JSONResponse({"error": str(e)}, status_code=e.code)


@app.exception_handler(services.NotFound)
async def _nf(_, e):
    return JSONResponse({"error": str(e)}, status_code=404)


@app.exception_handler(services.Forbidden)
async def _fb(_, e):
    return JSONResponse({"error": str(e)}, status_code=403)


@app.exception_handler(sigma.SigmaError)
async def _sg(_, e):
    return JSONResponse({"error": str(e)}, status_code=422)


@app.exception_handler(ValueError)
async def _ve(_, e):
    return JSONResponse({"error": str(e)}, status_code=400)


@app.exception_handler(engine.EngineError)
async def _ee(_, e):
    return JSONResponse({"error": str(e)}, status_code=503)


# ---------------------------------------------------------------- auth deps

def principal(authorization: str | None = Header(default=None)) -> Principal:
    token = authorization[7:] if authorization and authorization.lower().startswith("bearer ") else None
    return security.resolve(token)


def need(perm: str):
    def dep(p: Principal = Depends(principal)) -> Principal:
        if not security.has_perm(p.role, perm):
            raise HTTPException(403, f"role '{p.role}' lacks permission '{perm}'")
        return p
    return dep


def heavy(perm: str):
    """Permission check + per-user rate limit for CPU/RAM-heavy endpoints."""
    def dep(p: Principal = Depends(need(perm))):
        limits.window.check(f"heavy:{p.tenant_id}:{p.username}", config.HEAVY_RATE_PER_MIN)
        sem = limits._sem()
        if not sem.acquire(timeout=60):
            raise limits.Busy("server busy: too many heavy operations running, retry shortly")
        try:
            yield p
        finally:
            sem.release()
    return dep


class LoginIn(BaseModel):
    tenant: str
    username: str
    password: str
    totp: str | None = None


class YamlIn(BaseModel):
    yaml: str = Field(max_length=3_000_000)


class StatusIn(BaseModel):
    status: str


class DecideIn(BaseModel):
    decision: str
    note: str = ""


class ReviewIn(BaseModel):
    disposition: str
    note: str = ""


class EventsIn(BaseModel):
    events: list[dict] = Field(max_length=100_000)


class SimIn(BaseModel):
    scenario: str = "apt-intrusion"
    benign: int = Field(300, ge=0, le=20000)


class LabIn(BaseModel):
    name: str
    day: int = Field(1, ge=1, le=365)
    split: str = "train"
    techniques: list[str] = []
    malicious: list[dict] = Field(max_length=100_000)
    benign: list[dict] = Field(default=[], max_length=100_000)


class LLMIn(BaseModel):
    provider: str
    model: str = ""
    base_url: str = ""
    api_key: str | None = None


class UserIn(BaseModel):
    username: str
    password: str
    role: str
    display_name: str = ""


class TotpIn(BaseModel):
    code: str


class TotpEnrollIn(BaseModel):
    password: str
    code: str | None = None  # current MFA code, required when MFA is already enabled


class TenantIn(BaseModel):
    id: str
    name: str
    sector: str = ""
    owner_username: str
    owner_password: str
    monthly_budget_usd: float = 300


def _me(p: Principal) -> dict:
    return {"username": p.username, "display_name": p.display_name, "role": p.role, "tenant": p.tenant_id,
            "permissions": sorted(security.ROLES[p.role])}


# ---------------------------------------------------------------- routes: auth

@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "engine": engine.health()}


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request):
    limits.check_login(request.client.host if request.client else "?", body.tenant.strip().lower(), body.username.strip())
    token, p = security.login(body.tenant.strip().lower(), body.username.strip(), body.password, body.totp)
    return {"token": token, "user": _me(p)}


@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.lower().startswith("bearer "):
        security.logout(authorization[7:])
    return {"ok": True}


@app.get("/api/auth/me")
def me(p: Principal = Depends(principal)):
    return _me(p)


@app.post("/api/auth/totp/enroll")
def totp_enroll(body: TotpEnrollIn, request: Request, p: Principal = Depends(principal)):
    """(Re-)enrolment needs the password, and the current code if MFA is already on:
    a stolen session alone cannot replace the second factor."""
    limits.check_login(request.client.host if request.client else "?", p.tenant_id, p.username)
    with db.platform() as con:
        u = con.execute("SELECT pw_hash, totp_secret, totp_enabled FROM users WHERE id=?", (p.user_id,)).fetchone()
    if not security.verify_password(body.password, u["pw_hash"]):
        security.audit(p.tenant_id, p.actor, "auth.mfa_enroll_denied", p.username, {"reason": "password"})
        raise HTTPException(401, "password required to (re-)enroll MFA")
    if u["totp_enabled"] and not security.verify_totp(u["totp_secret"], body.code or ""):
        security.audit(p.tenant_id, p.actor, "auth.mfa_enroll_denied", p.username, {"reason": "current code"})
        raise HTTPException(401, "current MFA code required to re-enroll")
    secret = security.new_totp_secret()
    with db.platform() as con:
        con.execute("UPDATE users SET totp_secret=?, totp_enabled=0 WHERE id=?", (secret, p.user_id))
    security.audit(p.tenant_id, p.actor, "auth.mfa_enroll_started", p.username, {})
    return {"secret": secret, "uri": security.totp_uri(secret, p.username, p.tenant_id)}


@app.post("/api/auth/totp/verify")
def totp_verify(body: TotpIn, p: Principal = Depends(principal)):
    with db.platform() as con:
        u = con.execute("SELECT totp_secret FROM users WHERE id=?", (p.user_id,)).fetchone()
        if not u["totp_secret"] or not security.verify_totp(u["totp_secret"], body.code):
            raise HTTPException(400, "invalid code")
        con.execute("UPDATE users SET totp_enabled=1 WHERE id=?", (p.user_id,))
    security.audit(p.tenant_id, p.actor, "auth.mfa_enabled", p.username, {})
    return {"ok": True}


# ---------------------------------------------------------------- routes: dashboard & catalog

@app.get("/api/dashboard")
def dashboard(p: Principal = Depends(need("view"))):
    return services.dashboard(p.tenant_id)


@app.get("/api/attack/catalog")
def catalog(p: Principal = Depends(need("view"))):
    return {"version": attack.CATALOG_VERSION, "techniques": attack.catalog_summary()}


@app.get("/api/notifications")
def notifications(p: Principal = Depends(need("view"))):
    with db.tenant(p.tenant_id) as con:
        return [dict(r) for r in con.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 50")]


# ---------------------------------------------------------------- routes: rules

@app.get("/api/rules")
def rules(p: Principal = Depends(need("view"))):
    return services.list_rules(p.tenant_id)


@app.post("/api/rules")
def add_rule(body: YamlIn, p: Principal = Depends(heavy("rules.write"))):
    r = services.add_rule(p.tenant_id, body.yaml, p.actor)
    services.judge_rule(p.tenant_id, r["id"], p.actor, use_llm=False)
    return services.get_rule(p.tenant_id, r["id"])


@app.post("/api/rules/lint")
def lint(body: YamlIn, p: Principal = Depends(heavy("view"))):
    from . import judge
    return judge.judge(None, body.yaml, use_llm=False)


@app.get("/api/rules/{rule_id}")
def get_rule(rule_id: str, p: Principal = Depends(need("view"))):
    return services.get_rule(p.tenant_id, rule_id)


@app.put("/api/rules/{rule_id}")
def update_rule(rule_id: str, body: YamlIn, p: Principal = Depends(heavy("rules.write"))):
    services.update_rule(p.tenant_id, rule_id, body.yaml, p.actor)
    services.judge_rule(p.tenant_id, rule_id, p.actor, use_llm=False)
    return services.get_rule(p.tenant_id, rule_id)


@app.post("/api/rules/{rule_id}/status")
def rule_status(rule_id: str, body: StatusIn, p: Principal = Depends(need("rules.write"))):
    services.set_rule_status(p.tenant_id, rule_id, body.status, p.actor)
    return {"ok": True}


@app.post("/api/rules/{rule_id}/judge")
def judge_rule(rule_id: str, p: Principal = Depends(heavy("rules.judge"))):
    return services.judge_rule(p.tenant_id, rule_id, p.actor)


@app.post("/api/rules/{rule_id}/fix")
def fix_rule(rule_id: str, p: Principal = Depends(heavy("fixes.propose"))):
    return services.propose_fix(p.tenant_id, rule_id, p.actor)


@app.get("/api/reports/{report_id}")
def report(report_id: int, p: Principal = Depends(need("view"))):
    with db.tenant(p.tenant_id) as con:
        r = con.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    if not r:
        raise services.NotFound("report not found")
    return {**dict(r), "report": db.loads(r["report"])}


@app.post("/api/validation/run")
def run_validation(p: Principal = Depends(heavy("rules.judge"))):
    return services.continuous_validation(p.tenant_id)


# ---------------------------------------------------------------- routes: approvals

@app.get("/api/approvals")
def approvals(status: str | None = None, p: Principal = Depends(need("view"))):
    return services.list_approvals(p.tenant_id, status)


@app.post("/api/approvals/{approval_id}/decide")
def decide(approval_id: int, body: DecideIn, p: Principal = Depends(need("approvals.decide"))):
    return services.decide(p.tenant_id, approval_id, body.decision, p, body.note)


# ---------------------------------------------------------------- routes: ingestion & alerts

@app.post("/api/ingest")
def ingest(body: EventsIn, p: Principal = Depends(heavy("ingest"))):
    return triage.ingest(p.tenant_id, body.events, p.actor, "api")


@app.post("/api/ingest/raw")
async def ingest_raw(request: Request, p: Principal = Depends(heavy("ingest"))):
    body = await request.body()
    text = body.decode("utf-8", errors="replace").strip()
    try:
        if text.startswith("["):
            events = json.loads(text)
        else:
            events = [json.loads(line) for line in text.splitlines() if line.strip()]
    except json.JSONDecodeError as e:
        raise HTTPException(400, f"expected a JSON array or NDJSON: {e}")
    return await asyncio.to_thread(triage.ingest, p.tenant_id, events, p.actor, "upload")


@app.post("/api/simulate")
def simulate(body: SimIn, p: Principal = Depends(heavy("ingest"))):
    events = attack.scenario(body.scenario, benign=body.benign)
    return triage.ingest(p.tenant_id, events, p.actor, f"simulation:{body.scenario}")


@app.get("/api/alerts")
def alerts(status: str | None = None, p: Principal = Depends(need("view"))):
    return services.list_alerts(p.tenant_id, status)


@app.get("/api/alerts/{alert_id}")
def alert(alert_id: int, p: Principal = Depends(need("view"))):
    return services.get_alert(p.tenant_id, alert_id)


@app.post("/api/alerts/{alert_id}/review")
def review(alert_id: int, body: ReviewIn, p: Principal = Depends(need("alerts.review"))):
    return services.review_alert(p.tenant_id, alert_id, body.disposition, p, body.note)


# ---------------------------------------------------------------- routes: labs

@app.get("/api/labs")
def labs_list(p: Principal = Depends(need("view"))):
    return labs.list_labs(p.tenant_id)


@app.get("/api/labs/progress")
def labs_progress(p: Principal = Depends(need("view"))):
    return labs.progress(p.tenant_id)


@app.post("/api/labs")
def labs_create(body: LabIn, p: Principal = Depends(heavy("ingest"))):
    return labs.create_lab(p.tenant_id, body.name, body.day, body.split, body.techniques, body.malicious, body.benign, p.actor)


@app.post("/api/labs/raw")
async def labs_raw(request: Request, name: str, technique: str, day: int = 1, split: str = "train", label: str = "malicious",
                   p: Principal = Depends(heavy("ingest"))):
    """Upload one lab file (JSON array, NDJSON, or evtx-JSON dump). label=malicious|mixed;
    in 'mixed' files each event carries "_label": "malicious" | "benign"."""
    body = (await request.body()).decode("utf-8", errors="replace").strip()
    try:
        if body.startswith("["):
            evs = json.loads(body)
        else:
            dec, i, evs = json.JSONDecoder(), 0, []
            while i < len(body):
                obj, i = dec.raw_decode(body, i)
                evs.append(obj)
                while i < len(body) and body[i].isspace():
                    i += 1
    except json.JSONDecodeError as e:
        raise HTTPException(400, f"expected JSON / NDJSON: {e}")
    if label == "mixed":
        mal, ben = [], []
        for e in evs:
            (mal if str(e.pop("_label", "malicious")) == "malicious" else ben).append(e)
    else:
        mal, ben = evs, []
    return await asyncio.to_thread(labs.create_lab, p.tenant_id, name, day, split, [technique], mal, ben, p.actor, "upload")


@app.get("/api/labs/{lab_id}")
def labs_get(lab_id: int, p: Principal = Depends(need("view"))):
    return labs.get_lab(p.tenant_id, lab_id)


@app.post("/api/labs/{lab_id}/solve")
def labs_solve(lab_id: int, p: Principal = Depends(heavy("rules.judge"))):
    return labs.solve(p.tenant_id, lab_id, p.actor)


@app.post("/api/labs/solve-all")
def labs_solve_all(p: Principal = Depends(heavy("rules.judge"))):
    return {"solved": len(labs.resolve_all(p.tenant_id, p.actor)), **labs.progress(p.tenant_id)}


# ---------------------------------------------------------------- routes: audit, settings, users

@app.get("/api/audit")
def audit(limit: int = 300, p: Principal = Depends(need("audit.read"))):
    with db.tenant(p.tenant_id) as con:
        rows = [dict(r) for r in con.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (min(limit, 2000),))]
    for r in rows:
        r["detail"] = db.loads(r["detail"], {})
    return rows


@app.get("/api/audit/verify")
def audit_verify(p: Principal = Depends(need("audit.read"))):
    return security.verify_audit(p.tenant_id)


@app.get("/api/settings")
def settings(p: Principal = Depends(need("view"))):
    return {"llm": llm.get_config(p.tenant_id, masked=True), "providers": llm.PROVIDERS,
            "budget": llm.budget_status(p.tenant_id),
            "allow_self_approval": bool(db.get_setting(p.tenant_id, "allow_self_approval", False)),
            "continuous_validation_minutes": config.CV_INTERVAL_MIN}


@app.put("/api/settings/llm")
def set_llm(body: LLMIn, p: Principal = Depends(need("settings.write"))):
    llm.set_config(p.tenant_id, body.provider, body.model, body.base_url, body.api_key)
    security.audit(p.tenant_id, p.actor, "settings.llm", body.provider, {"model": body.model, "base_url": body.base_url})
    return llm.get_config(p.tenant_id, masked=True)


@app.get("/api/users")
def users(p: Principal = Depends(need("users.write"))):
    with db.platform() as con:
        return [dict(r) for r in con.execute(
            "SELECT id,username,display_name,role,totp_enabled,disabled,created_at FROM users WHERE tenant_id=? ORDER BY id",
            (p.tenant_id,))]


@app.post("/api/users")
def add_user(body: UserIn, p: Principal = Depends(need("users.write"))):
    uid = security.create_user(p.tenant_id, body.username, body.password, body.role, body.display_name)
    security.audit(p.tenant_id, p.actor, "user.create", body.username, {"role": body.role})
    return {"id": uid}


@app.post("/api/platform/tenants")
def create_tenant(body: TenantIn, x_platform_key: str | None = Header(default=None)):
    if not config.PLATFORM_ADMIN_KEY or x_platform_key != config.PLATFORM_ADMIN_KEY:
        raise HTTPException(403, "platform key required")
    security.create_tenant(body.id, body.name, body.sector, body.monthly_budget_usd)
    security.create_user(body.id, body.owner_username, body.owner_password, "owner")
    return {"ok": True, "tenant": body.id}


# ---------------------------------------------------------------- static dashboard

if STATIC.exists():
    app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
