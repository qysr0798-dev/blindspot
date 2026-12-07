"""Authentication, MFA (TOTP), role-based access control and the tamper-evident audit log."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from dataclasses import dataclass
from urllib.parse import quote

from . import config, db

# ---------------------------------------------------------------- roles

ROLES: dict[str, set[str]] = {
    "owner": {"view", "rules.write", "rules.judge", "fixes.propose", "approvals.decide", "alerts.review",
              "ingest", "audit.read", "settings.write", "users.write"},
    "detection_engineer": {"view", "rules.write", "rules.judge", "fixes.propose", "ingest"},
    "soc_t2": {"view", "approvals.decide", "alerts.review", "ingest", "rules.judge"},
    "analyst": {"view"},
    "auditor": {"view", "audit.read"},
}


def has_perm(role: str, perm: str) -> bool:
    return perm in ROLES.get(role, set())


# ---------------------------------------------------------------- passwords

_ITER = 200_000


def hash_password(pw: str) -> str:
    if len(pw) < 10:
        raise ValueError("password must be at least 10 characters")
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, _ITER)
    return f"pbkdf2_sha256${_ITER}${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        algo, it, salt, dk = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        test = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(test.hex(), dk)
    except Exception:
        return False


# ---------------------------------------------------------------- TOTP (RFC 6238)

def new_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def totp_code(secret: str, t: float | None = None, step: int = 30) -> str:
    pad = "=" * (-len(secret) % 8)
    key = base64.b32decode(secret.upper() + pad)
    counter = int((t if t is not None else time.time()) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp(secret: str, code: str) -> bool:
    code = (code or "").strip()
    if not code.isdigit():
        return False
    now = time.time()
    return any(hmac.compare_digest(totp_code(secret, now + d * 30), code) for d in (-1, 0, 1))


def totp_uri(secret: str, username: str, tenant_id: str) -> str:
    label = quote(f"BLINDSPOT:{username}@{tenant_id}")
    return f"otpauth://totp/{label}?secret={secret}&issuer=BLINDSPOT"


# ---------------------------------------------------------------- sessions

@dataclass
class Principal:
    user_id: int
    tenant_id: str
    username: str
    role: str
    display_name: str

    @property
    def actor(self) -> str:
        return f"user:{self.username}"


class AuthError(Exception):
    def __init__(self, msg: str, code: int = 401):
        super().__init__(msg)
        self.code = code


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def login(tenant_id: str, username: str, password: str, totp: str | None = None) -> tuple[str, Principal]:
    try:
        db.check_tenant_id(tenant_id)
    except ValueError:
        raise AuthError("invalid credentials")
    with db.platform() as con:
        t = con.execute("SELECT * FROM tenants WHERE id=? AND disabled=0", (tenant_id,)).fetchone()
        u = con.execute("SELECT * FROM users WHERE tenant_id=? AND username=?", (tenant_id, username)).fetchone()
        if not t or not u or u["disabled"]:
            # same work factor whether or not the user exists
            verify_password(password, "pbkdf2_sha256$200000$00$00")
            raise AuthError("invalid credentials")
        if u["locked_until"] > time.time():
            raise AuthError("account temporarily locked", 423)
        ok = verify_password(password, u["pw_hash"])
        if ok and u["totp_enabled"]:
            if not totp:
                raise AuthError("mfa_required", 401)
            ok = verify_totp(u["totp_secret"], totp)
        if not ok:
            failed = u["failed_logins"] + 1
            locked = time.time() + config.LOCKOUT_MINUTES * 60 if failed >= config.MAX_FAILED_LOGINS else 0
            con.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
                        (0 if locked else failed, locked, u["id"]))
            con.commit()
            audit(tenant_id, f"user:{username}", "auth.login_failed", username, {"locked": bool(locked)})
            raise AuthError("invalid credentials")
        con.execute("UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?", (u["id"],))
        token = secrets.token_urlsafe(32)
        con.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",
                    (_token_hash(token), u["id"], tenant_id, time.time(), time.time() + config.SESSION_HOURS * 3600))
        con.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
    p = Principal(u["id"], tenant_id, u["username"], u["role"], u["display_name"] or u["username"])
    audit(tenant_id, p.actor, "auth.login", username, {})
    return token, p


def resolve(token: str | None) -> Principal:
    if not token:
        raise AuthError("not authenticated")
    with db.platform() as con:
        s = con.execute("SELECT * FROM sessions WHERE token_hash=?", (_token_hash(token),)).fetchone()
        if not s or s["expires_at"] < time.time():
            raise AuthError("session expired")
        u = con.execute("SELECT * FROM users WHERE id=?", (s["user_id"],)).fetchone()
        t = con.execute("SELECT disabled FROM tenants WHERE id=?", (s["tenant_id"],)).fetchone()
    if not u or u["disabled"] or not t or t["disabled"]:
        raise AuthError("account disabled")
    return Principal(u["id"], u["tenant_id"], u["username"], u["role"], u["display_name"] or u["username"])


def logout(token: str) -> None:
    with db.platform() as con:
        con.execute("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))


def create_tenant(tenant_id: str, name: str, sector: str = "", budget: float = config.DEFAULT_MONTHLY_BUDGET_USD) -> None:
    db.check_tenant_id(tenant_id)
    with db.platform() as con:
        con.execute("INSERT INTO tenants(id,name,sector,created_at,monthly_budget_usd) VALUES(?,?,?,?,?)",
                    (tenant_id, name, sector, time.time(), budget))
    with db.tenant(tenant_id):
        pass
    audit(tenant_id, "platform", "tenant.create", tenant_id, {"name": name, "sector": sector})


def create_user(tenant_id: str, username: str, password: str, role: str, display_name: str = "") -> int:
    if role not in ROLES:
        raise ValueError(f"unknown role {role}")
    if not username or len(username) > 64 or not username.replace("_", "").replace(".", "").replace("-", "").isalnum():
        raise ValueError("invalid username")
    with db.platform() as con:
        cur = con.execute(
            "INSERT INTO users(tenant_id,username,display_name,role,pw_hash,created_at) VALUES(?,?,?,?,?,?)",
            (tenant_id, username, display_name or username, role, hash_password(password), time.time()))
        return int(cur.lastrowid)


# ---------------------------------------------------------------- audit (keyed hash chain)
#
# Each entry is chained with HMAC-SHA256 under a server secret that is NOT stored in the
# tenant database (env BLINDSPOT_AUDIT_KEY, else <data>/keys/audit.key, mode 600). Someone who
# can edit the database but not read the key cannot rebuild a valid chain. Chain heads are also
# anchored in the platform database; ship anchors to external WORM storage / a SIEM for the
# strongest guarantee (an attacker holding both the key and every copy could still rewrite).

GENESIS = "0" * 64
_audit_key: list[bytes | None] = [None]


def audit_key() -> bytes:
    if _audit_key[0] is None:
        env = os.environ.get("BLINDSPOT_AUDIT_KEY", "")
        if env:
            _audit_key[0] = hashlib.sha256(env.encode()).digest()
        else:
            kdir = config.DATA_DIR / "keys"
            kdir.mkdir(parents=True, exist_ok=True)
            kf = kdir / "audit.key"
            if not kf.exists():
                fd = os.open(str(kf), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(os.urandom(32))
            _audit_key[0] = kf.read_bytes()
    return _audit_key[0]


def _chain_hash(prev: str, ts: float, actor: str, action: str, target: str | None, detail: str, alg: str = "hmac-sha256") -> str:
    material = "|".join([prev, repr(ts), actor, action, target or "", detail]).encode()
    if alg == "sha256":  # legacy v1.2 rows (unkeyed)
        return hashlib.sha256(material).hexdigest()
    return hmac.new(audit_key(), material, hashlib.sha256).hexdigest()


def audit(tenant_id: str, actor: str, action: str, target: str | None, detail: dict) -> None:
    det = db.dumps(detail)
    with db.tenant(tenant_id) as con:
        con.execute("BEGIN IMMEDIATE")
        last = con.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else GENESIS
        ts = time.time()
        h = _chain_hash(prev, ts, actor, action, target, det)
        con.execute("INSERT INTO audit(ts,actor,action,target,detail,prev_hash,hash,alg) VALUES(?,?,?,?,?,?,?,?)",
                    (ts, actor, action, target, det, prev, h, "hmac-sha256"))


def verify_audit(tenant_id: str, anchor: bool = True) -> dict:
    prev = GENESIS
    n = legacy = 0
    by_seq: dict[int, str] = {}
    with db.tenant(tenant_id) as con:
        for r in con.execute("SELECT * FROM audit ORDER BY seq"):
            n += 1
            alg = r["alg"] if "alg" in r.keys() else "sha256"
            legacy += alg == "sha256"
            if r["prev_hash"] != prev or _chain_hash(prev, r["ts"], r["actor"], r["action"], r["target"], r["detail"], alg) != r["hash"]:
                return {"ok": False, "entries": n, "broken_at": r["seq"], "reason": "entry altered or chain rebuilt"}
            prev = r["hash"]
            by_seq[r["seq"]] = r["hash"]
    with db.platform() as con:
        anchors = list(con.execute("SELECT seq, head FROM audit_anchors WHERE tenant_id=? ORDER BY seq", (tenant_id,)))
        for a in anchors:
            if by_seq.get(a["seq"]) != a["head"]:
                return {"ok": False, "entries": n, "broken_at": a["seq"], "reason": "does not match an earlier anchored head"}
        if anchor and n and (not anchors or anchors[-1]["seq"] != max(by_seq)):
            con.execute("INSERT INTO audit_anchors(tenant_id,seq,head,ts) VALUES(?,?,?,?)", (tenant_id, max(by_seq), prev, time.time()))
    return {"ok": True, "entries": n, "head": prev, "legacy_unkeyed_entries": legacy, "anchors": len(anchors) + (1 if anchor and n else 0)}
