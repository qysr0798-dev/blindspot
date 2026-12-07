"""Business operations: rules, reports, approvals, continuous validation, dashboard."""
from __future__ import annotations

import time

from . import attack, config, db, fixer, judge, llm, security, sigma


class NotFound(Exception):
    pass


class Forbidden(Exception):
    pass


# ---------------------------------------------------------------- rules

def _rule_row_values(pr: sigma.ParsedRule) -> dict:
    return {"title": pr.title, "normalized": db.dumps(pr.normalized), "techniques": db.dumps(pr.techniques),
            "level": pr.level, "category": pr.category}


def add_rule(tenant_id: str, yaml_text: str, actor: str, status: str = "active") -> dict:
    pr = sigma.parse(yaml_text)
    raw = sigma.ensure_id(pr.raw)
    if raw is not pr.raw:
        yaml_text = sigma.dump(raw)
        pr = sigma.parse(yaml_text)
    from . import engine
    err = engine.validate(pr.normalized)
    if err:
        raise sigma.SigmaError(err)
    now = time.time()
    with db.tenant(tenant_id) as con:
        if con.execute("SELECT 1 FROM rules WHERE id=?", (pr.rule_id,)).fetchone():
            raise sigma.SigmaError(f"a rule with id {pr.rule_id} already exists; update it instead")
        v = _rule_row_values(pr)
        con.execute("INSERT INTO rules(id,title,yaml,normalized,techniques,level,category,status,version,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,1,?,?)", (pr.rule_id, v["title"], yaml_text, v["normalized"], v["techniques"],
                                                     v["level"], v["category"], status, now, now))
        con.execute("INSERT INTO rule_versions VALUES(?,?,?,?,?,?)", (pr.rule_id, 1, yaml_text, now, actor, "created"))
    security.audit(tenant_id, actor, "rule.create", pr.rule_id, {"title": pr.title})
    return get_rule(tenant_id, pr.rule_id)


def update_rule(tenant_id: str, rule_id: str, yaml_text: str, actor: str, note: str = "edited") -> dict:
    pr = sigma.parse(yaml_text)
    if pr.rule_id != rule_id:
        raw = dict(pr.raw)
        raw["id"] = rule_id
        yaml_text = sigma.dump(raw)
        pr = sigma.parse(yaml_text)
    from . import engine
    err = engine.validate(pr.normalized)
    if err:
        raise sigma.SigmaError(err)
    with db.tenant(tenant_id) as con:
        cur = con.execute("SELECT version FROM rules WHERE id=?", (rule_id,)).fetchone()
        if not cur:
            raise NotFound("rule not found")
        ver = cur["version"] + 1
        v = _rule_row_values(pr)
        con.execute("UPDATE rules SET title=?,yaml=?,normalized=?,techniques=?,level=?,category=?,version=?,updated_at=? WHERE id=?",
                    (v["title"], yaml_text, v["normalized"], v["techniques"], v["level"], v["category"], ver, time.time(), rule_id))
        con.execute("INSERT INTO rule_versions VALUES(?,?,?,?,?,?)", (rule_id, ver, yaml_text, time.time(), actor, note))
    security.audit(tenant_id, actor, "rule.update", rule_id, {"version": ver, "note": note})
    return get_rule(tenant_id, rule_id)


def set_rule_status(tenant_id: str, rule_id: str, status: str, actor: str) -> None:
    if status not in ("active", "draft", "disabled"):
        raise ValueError("status must be active, draft or disabled")
    with db.tenant(tenant_id) as con:
        if con.execute("UPDATE rules SET status=?, updated_at=? WHERE id=?", (status, time.time(), rule_id)).rowcount == 0:
            raise NotFound("rule not found")
    security.audit(tenant_id, actor, "rule.status", rule_id, {"status": status})


def list_rules(tenant_id: str) -> list[dict]:
    with db.tenant(tenant_id) as con:
        rows = [dict(r) for r in con.execute(
            "SELECT r.id,r.title,r.level,r.category,r.status,r.version,r.techniques,r.updated_at,"
            "(SELECT overall FROM reports p WHERE p.rule_id=r.id ORDER BY p.id DESC LIMIT 1) AS overall,"
            "(SELECT verdict FROM reports p WHERE p.rule_id=r.id ORDER BY p.id DESC LIMIT 1) AS verdict "
            "FROM rules r ORDER BY r.title")]
    for r in rows:
        r["techniques"] = db.loads(r["techniques"], [])
    return rows


def get_rule(tenant_id: str, rule_id: str) -> dict:
    with db.tenant(tenant_id) as con:
        r = con.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
        if not r:
            raise NotFound("rule not found")
        out = dict(r)
        out["techniques"] = db.loads(out["techniques"], [])
        out.pop("normalized")
        out["versions"] = [dict(x) for x in con.execute(
            "SELECT version,created_at,author,note FROM rule_versions WHERE rule_id=? ORDER BY version DESC", (rule_id,))]
        rep = con.execute("SELECT * FROM reports WHERE rule_id=? ORDER BY id DESC LIMIT 1", (rule_id,)).fetchone()
        out["latest_report"] = ({**dict(rep), "report": db.loads(rep["report"])} if rep else None)
        out["history"] = [dict(x) for x in con.execute(
            "SELECT id,created_at,overall,verdict,trigger,rule_version FROM reports WHERE rule_id=? ORDER BY id DESC LIMIT 30",
            (rule_id,))]
    return out


def judge_rule(tenant_id: str, rule_id: str, actor: str, trigger: str = "manual", use_llm: bool = True) -> dict:
    with db.tenant(tenant_id) as con:
        r = con.execute("SELECT yaml, version FROM rules WHERE id=?", (rule_id,)).fetchone()
    if not r:
        raise NotFound("rule not found")
    rep = judge.judge(tenant_id, r["yaml"], use_llm=use_llm)
    with db.tenant(tenant_id) as con:
        cur = con.execute("INSERT INTO reports(rule_id,rule_version,created_at,overall,verdict,trigger,report) VALUES(?,?,?,?,?,?,?)",
                          (rule_id, r["version"], time.time(), rep["overall"], rep["verdict"], trigger, db.dumps(rep)))
        rep_id = cur.lastrowid
    security.audit(tenant_id, actor, "rule.judge", rule_id, {"report": rep_id, "overall": rep["overall"],
                                                             "verdict": rep["verdict"], "trigger": trigger})
    return {"id": rep_id, **rep}


def propose_fix(tenant_id: str, rule_id: str, actor: str) -> dict:
    with db.tenant(tenant_id) as con:
        r = con.execute("SELECT yaml, version, title FROM rules WHERE id=?", (rule_id,)).fetchone()
        pending = con.execute("SELECT id FROM approvals WHERE kind='rule_fix' AND ref=? AND status='pending'", (rule_id,)).fetchone()
    if not r:
        raise NotFound("rule not found")
    if pending:
        raise ValueError(f"a fix proposal for this rule is already pending (approval #{pending['id']})")
    prop = fixer.propose(tenant_id, r["yaml"])
    if not prop["improved"]:
        security.audit(tenant_id, "agent:autofix", "rule.fix_none", rule_id, {"requested_by": actor})
        return {"approval_id": None, **{k: v for k, v in prop.items() if k != "after_report"}}
    payload = {k: v for k, v in prop.items() if k != "after_report"}
    payload["rule_version"] = r["version"]
    with db.tenant(tenant_id) as con:
        cur = con.execute("INSERT INTO approvals(kind,ref,title,payload,requested_by,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
                          ("rule_fix", rule_id, f"AutoFix: {r['title']}", db.dumps(payload), actor, "agent:autofix", time.time()))
        aid = cur.lastrowid
    security.audit(tenant_id, "agent:autofix", "rule.fix_proposed", rule_id,
                   {"approval": aid, "requested_by": actor, "before": prop["before"]["overall"], "after": prop["after"]["overall"]})
    return {"approval_id": aid, **payload}


# ---------------------------------------------------------------- approvals (human in the loop)

def list_approvals(tenant_id: str, status: str | None = None) -> list[dict]:
    q = "SELECT * FROM approvals" + (" WHERE status=?" if status else "") + " ORDER BY id DESC LIMIT 200"
    with db.tenant(tenant_id) as con:
        rows = [dict(r) for r in con.execute(q, (status,) if status else ())]
    for r in rows:
        r["payload"] = db.loads(r["payload"], {})
    return rows


def decide(tenant_id: str, approval_id: int, decision: str, p: security.Principal, note: str = "") -> dict:
    if decision not in ("approve", "reject"):
        raise ValueError("decision must be approve or reject")
    allow_self = bool(db.get_setting(tenant_id, "allow_self_approval", False))
    with db.tenant(tenant_id) as con:
        a = con.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
    if not a:
        raise NotFound("approval not found")
    if a["status"] != "pending":
        raise ValueError(f"already {a['status']}")
    if a["requested_by"] == p.actor and not allow_self:
        raise Forbidden("four-eyes rule: you cannot approve a change you requested")
    payload = db.loads(a["payload"], {})
    result: dict = {}
    if decision == "approve" and a["kind"] == "rule_fix":
        with db.tenant(tenant_id) as con:
            cur = con.execute("SELECT version FROM rules WHERE id=?", (a["ref"],)).fetchone()
        if not cur:
            raise NotFound("rule no longer exists")
        if cur["version"] != payload.get("rule_version"):
            raise ValueError("the rule changed after this proposal was made; request a new AutoFix")
        update_rule(tenant_id, a["ref"], payload["proposed_yaml"], p.actor, note=f"AutoFix approved (#{approval_id})")
        result["report"] = judge_rule(tenant_id, a["ref"], p.actor, trigger="fix", use_llm=False)["overall"]
    if decision == "approve" and a["kind"] == "response_action":
        # The platform never executes actions itself (AUTONOMOUS_ACTIONS_ENABLED is False):
        # approval authorizes a human operator / SOAR to carry them out.
        assert config.AUTONOMOUS_ACTIONS_ENABLED is False
        result["execution"] = "authorized_for_operator"
    with db.tenant(tenant_id) as con:
        con.execute("UPDATE approvals SET status=?, decided_by=?, decided_at=?, note=? WHERE id=?",
                    ("approved" if decision == "approve" else "rejected", p.actor, time.time(), note[:2000], approval_id))
    security.audit(tenant_id, p.actor, f"approval.{decision}", str(approval_id), {"kind": a["kind"], "ref": a["ref"], "note": note[:500]})
    return {"id": approval_id, "status": "approved" if decision == "approve" else "rejected", **result}


# ---------------------------------------------------------------- alerts

def list_alerts(tenant_id: str, status: str | None = None, limit: int = 300) -> list[dict]:
    q = ("SELECT id,rule_id,rule_title,created_at,host,user,technique,tactic,score,severity,verdict,confidence,status,disposition,"
         "reviewed_by FROM alerts" + (" WHERE status=?" if status else "") + " ORDER BY score DESC, id DESC LIMIT ?")
    with db.tenant(tenant_id) as con:
        return [dict(r) for r in con.execute(q, ((status, limit) if status else (limit,)))]


def get_alert(tenant_id: str, alert_id: int) -> dict:
    with db.tenant(tenant_id) as con:
        a = con.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not a:
        raise NotFound("alert not found")
    out = dict(a)
    out["triage"] = db.loads(out["triage"])
    return out


def review_alert(tenant_id: str, alert_id: int, disposition: str, p: security.Principal, note: str = "") -> dict:
    if disposition not in ("true_positive", "false_positive", "benign"):
        raise ValueError("disposition must be true_positive, false_positive or benign")
    with db.tenant(tenant_id) as con:
        a = con.execute("SELECT rule_id, rule_title FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if not a:
            raise NotFound("alert not found")
        con.execute("UPDATE alerts SET status='closed', disposition=?, reviewed_by=? WHERE id=?", (disposition, p.actor, alert_id))
        if disposition == "false_positive":
            con.execute("INSERT INTO notifications(ts,kind,message,ref) VALUES(?,?,?,?)",
                        (time.time(), "tuning", f"False positive confirmed on '{a['rule_title']}' — run AutoFix to tune it.", a["rule_id"]))
    security.audit(tenant_id, p.actor, "alert.review", str(alert_id), {"disposition": disposition, "note": note[:500]})
    return {"id": alert_id, "status": "closed", "disposition": disposition}


# ---------------------------------------------------------------- continuous validation

def continuous_validation(tenant_id: str) -> dict:
    with db.tenant(tenant_id) as con:
        rules = [dict(r) for r in con.execute("SELECT id, title FROM rules WHERE status='active'")]
    regressions = []
    for r in rules:
        with db.tenant(tenant_id) as con:
            prev = con.execute("SELECT overall, verdict FROM reports WHERE rule_id=? ORDER BY id DESC LIMIT 1", (r["id"],)).fetchone()
        rep = judge_rule(tenant_id, r["id"], "agent:validator", trigger="continuous", use_llm=False)
        if prev and (rep["overall"] < prev["overall"] - 5 or (prev["verdict"] != "broken" and rep["verdict"] == "broken")):
            regressions.append({"rule": r["title"], "from": prev["overall"], "to": rep["overall"]})
            with db.tenant(tenant_id) as con:
                con.execute("INSERT INTO notifications(ts,kind,message,ref) VALUES(?,?,?,?)",
                            (time.time(), "regression", f"'{r['title']}' dropped from {prev['overall']} to {rep['overall']}.", r["id"]))
    db.set_setting(tenant_id, "last_validation", {"at": time.time(), "rules": len(rules), "regressions": len(regressions)})
    return {"rules": len(rules), "regressions": regressions}


# ---------------------------------------------------------------- dashboard

def dashboard(tenant_id: str) -> dict:
    rules = list_rules(tenant_id)
    judged = [r for r in rules if r["overall"] is not None]
    cov: dict[str, dict] = {}
    for t in attack.CATALOG.values():
        cov[t.id] = {"id": t.id, "name": t.name, "tactic": t.tactic, "criticality": t.criticality, "best": None, "rules": 0}
    for w in attack.WATCHLIST:
        cov.setdefault(w["id"], {**w, "best": None, "rules": 0})
    for r in rules:
        if r["status"] != "active":
            continue
        for t in r["techniques"]:
            c = cov.setdefault(t, {"id": t, "name": t, "tactic": "other", "criticality": 3, "best": None, "rules": 0})
            c["rules"] += 1
            if r["overall"] is not None and (c["best"] is None or r["overall"] > c["best"]):
                c["best"] = r["overall"]
    with db.tenant(tenant_id) as con:
        alerts = {r["severity"]: r["n"] for r in con.execute(
            "SELECT severity, COUNT(*) n FROM alerts WHERE status='awaiting_review' GROUP BY severity")}
        totals = dict(con.execute("SELECT COUNT(*) total, SUM(verdict='escalate') escalated, SUM(status='closed') reviewed, "
                                  "SUM(disposition='true_positive') tp, SUM(disposition IN ('false_positive','benign')) fp "
                                  "FROM alerts").fetchone())
        pending = con.execute("SELECT COUNT(*) n FROM approvals WHERE status='pending'").fetchone()["n"]
        usage = con.execute("SELECT * FROM usage WHERE month=?", (db.month_key(),)).fetchone()
        notes = [dict(r) for r in con.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 10")]
        events = con.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
    verdicts = {v: sum(1 for r in judged if r["verdict"] == v) for v in ("strong", "acceptable", "weak", "unverified", "broken")}
    return {
        "rules": {"total": len(rules), "active": sum(r["status"] == "active" for r in rules), "judged": len(judged),
                  "avg_score": round(sum(r["overall"] for r in judged) / len(judged), 1) if judged else None, "verdicts": verdicts},
        "coverage": sorted(cov.values(), key=lambda c: (attack.TACTIC_ORDER.index(c["tactic"]) if c["tactic"] in attack.TACTIC_ORDER else 99, c["id"])),
        "alerts_open": alerts, "alerts_totals": {k: (v or 0) for k, v in totals.items()},
        "approvals_pending": pending, "events_stored": events,
        "usage": {"month": db.month_key(), "events": usage["events"] if usage else 0,
                  "gb": round((usage["bytes"] if usage else 0) / 1e9, 4), **llm.budget_status(tenant_id)},
        "notifications": notes, "last_validation": db.get_setting(tenant_id, "last_validation"),
        "catalog": {"version": attack.CATALOG_VERSION, "techniques": len(attack.CATALOG)},
        "autonomous_actions": config.AUTONOMOUS_ACTIONS_ENABLED,
    }
