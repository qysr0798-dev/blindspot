"""Autonomous SOC Tier-1: ingestion, detection, and multi-agent alert triage.

Pipeline per ingested batch:
  DetectionAgent   — runs every active rule in the Go engine
  EnrichmentAgent  — asset criticality, privileged identity, IOC extraction
  CorrelationAgent — groups activity per host, kill-chain progression
  ContextAgent     — rule reliability from its latest Judge report
  SeverityAgent    — explainable 0-100 risk score
  DecisionAgent    — verdict, confidence, recommended response actions
  NarrativeAgent   — Arabic + English summary (LLM-enhanced when configured)

Response actions are only ever *proposed* into the approval queue. Nothing is
executed by the platform (see config.AUTONOMOUS_ACTIONS_ENABLED).
"""
from __future__ import annotations

import re
import secrets
import time
from collections import defaultdict

from . import attack, config, db, engine, events as evmod, llm, security

LEVEL_BASE = {"informational": 10, "low": 25, "medium": 45, "high": 65, "critical": 80}
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s\"']+", re.I)
PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"',]+\.(?:exe|dll|ps1|hta|dmp|bat|vbs|js)", re.I)


def asset_criticality(host: str) -> tuple[int, str]:
    h = (host or "").lower()
    if h.startswith("dc-"):
        return 5, "domain controller"
    if h.startswith(("core-", "hss-")):
        return 5, "telecom core network element"
    if h.startswith(("srv-", "oss-")):
        return 4, "server"
    if h.startswith("ws-"):
        return 2, "workstation"
    return 3, "unclassified asset"


def is_privileged(user: str) -> bool:
    u = (user or "").lower()
    return u in {"root", "nt authority\\system"} or any(x in u for x in ("admin", "adm_", "-adm", "da_"))


def extract_iocs(ev: dict) -> dict:
    text = " ".join(str(ev.get(k, "")) for k in ("CommandLine", "Details", "TargetObject"))
    return {"ips": sorted(set(IP_RE.findall(text))), "urls": sorted(set(URL_RE.findall(text))),
            "files": sorted(set(PATH_RE.findall(text)))[:10]}


def _host(ev: dict) -> str:
    return str(ev.get("Computer") or ev.get("host") or ev.get("hostname") or "unknown")


def _user(ev: dict) -> str:
    return str(ev.get("User") or ev.get("user") or ev.get("SubjectUserName") or "")


def _record_usage(tenant_id: str, n: int, nbytes: int) -> None:
    with db.tenant(tenant_id) as con:
        con.execute("INSERT INTO usage(month,events,bytes) VALUES(?,?,?) ON CONFLICT(month) DO UPDATE SET "
                    "events=events+excluded.events, bytes=bytes+excluded.bytes", (db.month_key(), n, nbytes))


def _rule_context(con, rule_id: str) -> dict:
    r = con.execute("SELECT verdict, overall, report FROM reports WHERE rule_id=? ORDER BY id DESC LIMIT 1",
                    (rule_id,)).fetchone()
    if not r:
        return {"verdict": "unjudged", "overall": None, "fp": 0}
    rep = db.loads(r["report"], {})
    fp = rep.get("agents", {}).get("noise", {}).get("metrics", {}).get("false_positives", 0)
    return {"verdict": r["verdict"], "overall": r["overall"], "fp": fp}


def _actions(tactics: set[str], host: str, user: str, iocs: dict, crit: int) -> list[dict]:
    acts = []
    if crit >= 4 or tactics & {"credential_access", "execution", "command_and_control"}:
        acts.append({"action": "isolate_host", "target": host, "risk": "high",
                     "why": "Contain the host while the investigation runs."})
    if "credential_access" in tactics and user:
        acts.append({"action": "reset_credentials", "target": user, "risk": "medium",
                     "why": "Credentials may have been dumped from memory."})
    if tactics & {"persistence"}:
        acts.append({"action": "remove_persistence", "target": host, "risk": "medium",
                     "why": "Remove the autostart entry / scheduled task / account created."})
    if "defense_evasion" in tactics:
        acts.append({"action": "preserve_evidence", "target": host, "risk": "low",
                     "why": "Collect remaining logs and memory before further tampering."})
    for ip in iocs["ips"][:5]:
        if not ip.startswith(("10.", "192.168.", "172.16.", "127.")):
            acts.append({"action": "block_ip", "target": ip, "risk": "low", "why": "External address used by the attacker."})
    for u in iocs["urls"][:3]:
        acts.append({"action": "block_url", "target": u, "risk": "low", "why": "Payload download location."})
    if "discovery" in tactics and user:
        acts.append({"action": "monitor_user", "target": user, "risk": "low", "why": "Account is enumerating the domain."})
    seen, out = set(), []
    for a in acts:
        k = (a["action"], a["target"])
        if k not in seen:
            seen.add(k)
            out.append(a)
    return out


def ingest(tenant_id: str, events: list, actor: str, source: str = "api") -> dict:
    if not isinstance(events, list) or not all(isinstance(e, dict) for e in events):
        raise ValueError("events must be a list of JSON objects")
    if not events:
        raise ValueError("no events")
    if len(events) > config.MAX_EVENTS_PER_BATCH:
        raise ValueError(f"at most {config.MAX_EVENTS_PER_BATCH} events per batch")
    events = [evmod.normalize_event(e) for e in events]
    batch = time.strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(3)
    payloads = [db.dumps(e) for e in events]
    _record_usage(tenant_id, len(events), sum(len(p) for p in payloads))
    with db.tenant(tenant_id) as con:
        first = None
        for e, p in zip(events, payloads):
            cur = con.execute("INSERT INTO events(batch_id,received_at,host,user,data) VALUES(?,?,?,?,?)",
                              (batch, time.time(), _host(e), _user(e), p))
            first = first or cur.lastrowid
        rules = [dict(r) for r in con.execute("SELECT * FROM rules WHERE status='active'")]
        ctx = {r["id"]: _rule_context(con, r["id"]) for r in rules}
    security.audit(tenant_id, actor, "ingest.batch", batch, {"events": len(events), "source": source, "rules": len(rules)})

    # DetectionAgent
    results = engine.evaluate([(r["id"], db.loads(r["normalized"])) for r in rules], events) if rules else {}
    raw_alerts = []
    dedupe: dict[tuple, dict] = {}
    for r in rules:
        res = results.get(r["id"], {})
        if res.get("error"):
            continue
        techs = db.loads(r["techniques"], [])
        for i in res.get("matches", []):
            ev = events[i]
            key = (r["id"], _host(ev), str(ev.get("CommandLine") or ev.get("TargetObject") or ev.get("SourceImage")))
            if key in dedupe:
                dedupe[key]["count"] += 1
                continue
            tid = techs[0] if techs else ""
            tech = attack.CATALOG.get(tid)
            a = {"rule": r, "event": ev, "event_id": first + i, "technique": tid,
                 "tactic": tech.tactic if tech else "", "tech_crit": tech.criticality if tech else 3, "count": 1}
            dedupe[key] = a
            raw_alerts.append(a)

    # CorrelationAgent: activity per host (this batch + recent stored alerts)
    by_host: dict[str, list[dict]] = defaultdict(list)
    for a in raw_alerts:
        by_host[_host(a["event"])].append(a)
    prior: dict[str, set] = defaultdict(set)
    with db.tenant(tenant_id) as con:
        for row in con.execute("SELECT host, technique, tactic FROM alerts WHERE created_at > ?", (time.time() - 7 * 86400,)):
            prior[row["host"]].add((row["technique"], row["tactic"]))

    created = []
    for host, alerts in by_host.items():
        techs = {(a["technique"], a["tactic"]) for a in alerts} | prior[host]
        tactics = {t for _, t in techs if t}
        chain = [t for t in attack.TACTIC_ORDER if t in tactics]
        crit, role = asset_criticality(host)
        cluster_llm = None
        for a in alerts:
            r, ev = a["rule"], a["event"]
            user = _user(ev)
            iocs = extract_iocs(ev)
            c = ctx[r["id"]]
            priv = is_privileged(user)
            # SeverityAgent
            factors = [("rule level " + (r["level"] or "medium"), LEVEL_BASE.get(r["level"] or "medium", 45)),
                       (f"technique criticality {a['tech_crit']}/5", a["tech_crit"] * 3),
                       (f"asset: {role}", (crit - 2) * 4)]
            if priv:
                factors.append(("privileged identity", 8))
            if len(techs) > 1:
                factors.append((f"{len(techs)} techniques on this host (kill chain: {' → '.join(chain)})",
                                min(20, 6 * (len(techs) - 1))))
            if c["fp"]:
                factors.append((f"rule produced {c['fp']} FP(s) in validation", -min(20, c["fp"] * 4)))
            if c["verdict"] == "weak":
                factors.append(("rule judged weak", -5))
            score = max(0, min(100, sum(v for _, v in factors)))
            sev = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 40 else "low"
            # DecisionAgent
            conf = 0.6 + (0.12 if c["verdict"] == "strong" else 0) + (0.15 if len(techs) > 1 else 0) - min(0.3, c["fp"] * 0.05)
            conf = round(max(0.1, min(0.99, conf)), 2)
            if score >= 60 or (len(techs) > 1 and score >= 45):
                verdict = "escalate"
            elif score >= 35:
                verdict = "monitor"
            else:
                verdict = "likely_benign"
            # low-confidence escalations from FP-prone rules go to watch, not containment
            if verdict == "escalate" and conf < 0.4 and score < 80:
                verdict = "monitor"
            actions = _actions({a["tactic"]} | tactics, host, user, iocs, crit) if verdict == "escalate" else []
            tname = attack.CATALOG[a["technique"]].name if a["technique"] in attack.CATALOG else r["title"]
            narrative = {
                "en": (f"{r['title']} fired on {host} ({role}) for {user or 'unknown user'}. "
                       f"Technique {a['technique'] or 'n/a'} ({tname}). Risk {score}/100 ({sev}). "
                       + (f"Correlated activity on this host: {' → '.join(chain)}. " if len(techs) > 1 else "")
                       + {"escalate": "Escalated to Tier-2 with proposed containment.",
                          "monitor": "Kept under watch; no action proposed.",
                          "likely_benign": "Likely benign; awaiting Tier-2 confirmation."}[verdict]),
                "ar": (f"القاعدة «{r['title']}» اشتغلت على الجهاز {host} ({role}) للمستخدم {user or 'غير معروف'}. "
                       f"التقنية {a['technique'] or '—'}. درجة الخطورة {score}/100. "
                       + (f"نشاط مترابط على نفس الجهاز: {' ← '.join(chain)}. " if len(techs) > 1 else "")
                       + {"escalate": "تم التصعيد إلى T2 مع اقتراح إجراءات احتواء بانتظار الموافقة.",
                          "monitor": "تحت المراقبة، بدون إجراءات مقترحة.",
                          "likely_benign": "على الأغلب سليم، بانتظار تأكيد T2."}[verdict]),
            }
            # NarrativeAgent (LLM, once per host cluster, only for escalations)
            if verdict == "escalate" and cluster_llm is None:
                try:
                    cluster_llm = llm.complete(
                        tenant_id, "You are a SOC Tier-1 analyst. Write a 3-sentence incident summary, then the same in Arabic.",
                        f"Host {host} ({role}). Alerts: " + "; ".join(f"{x['rule']['title']} [{x['technique']}]" for x in alerts)
                        + f". User {user}. IOCs {iocs}.", 400)
                except llm.LLMUnavailable:
                    cluster_llm = ""
            triage = {"agents": {
                "enrichment": {"host": host, "asset_role": role, "asset_criticality": crit, "user": user,
                               "privileged": priv, "iocs": iocs, "occurrences": a["count"]},
                "correlation": {"techniques_on_host": sorted(t for t, _ in techs if t), "kill_chain": chain},
                "context": c,
                "severity": {"score": score, "factors": [{"factor": f, "points": p} for f, p in factors]},
                "decision": {"verdict": verdict, "confidence": conf, "proposed_actions": actions,
                             "autonomous_execution": config.AUTONOMOUS_ACTIONS_ENABLED},
            }, "narrative": narrative, "llm_summary": cluster_llm or "", "event": ev}
            with db.tenant(tenant_id) as con:
                cur = con.execute(
                    "INSERT INTO alerts(rule_id,rule_title,event_id,batch_id,created_at,host,user,technique,tactic,score,severity,"
                    "verdict,confidence,triage) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (r["id"], r["title"], a["event_id"], batch, time.time(), host, user, a["technique"], a["tactic"],
                     score, sev, verdict, conf, db.dumps(triage)))
                alert_id = cur.lastrowid
                if actions:
                    con.execute(
                        "INSERT INTO approvals(kind,ref,title,payload,requested_by,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
                        ("response_action", str(alert_id), f"Contain {host}: {r['title']}",
                         db.dumps({"alert_id": alert_id, "host": host, "actions": actions, "score": score}),
                         "agent:t1", "agent:t1-decision", time.time()))
            created.append({"id": alert_id, "severity": sev, "verdict": verdict})
    if created:
        security.audit(tenant_id, "agent:t1", "triage.batch", batch,
                       {"alerts": len(created), "escalated": sum(c["verdict"] == "escalate" for c in created)})
    return {"batch_id": batch, "events": len(events), "rules_evaluated": len(rules), "alerts": len(created),
            "escalated": sum(c["verdict"] == "escalate" for c in created),
            "by_severity": {s: sum(c["severity"] == s for c in created) for s in ("critical", "high", "medium", "low")}}
