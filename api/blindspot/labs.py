"""Labs: real, labeled lab telemetry that the platform solves and learns from.

A lab = events recorded while running an attack in a lab (Atomic Red Team, CTF range,
red-team exercise), labeled malicious, optionally with benign events from the same hosts.

  solve  — every active rule runs on the lab: what was caught, what was missed, what was noisy.
  train  — labs in the 'train' split join the tenant's corpus: the Judge scores rules on them,
           and AutoFix must keep them detected, may learn indicators from their misses, and is
           blocked from any change that fires on their benign events or on other techniques.
  test   — labs in the 'test' split are never shown to AutoFix: they measure honest progress.
"""
from __future__ import annotations

import time

from . import attack, config, db, engine, events as evmod, security

SPLITS = ("train", "test")


def _brief(ev: dict) -> dict:
    keys = ["Computer", "User", "Image", "CommandLine", "ParentImage", "TargetObject", "Details", "ScriptBlockText",
            "TargetImage", "GrantedAccess", "QueryName", "DestinationIp", "TargetFilename"]
    return {k: (str(ev[k])[:300]) for k in keys if k in ev}


def create_lab(tenant_id: str, name: str, day: int, split: str, techniques: list[str],
               malicious: list[dict], benign: list[dict], actor: str, source: str = "upload") -> dict:
    if split not in SPLITS:
        raise ValueError("split must be train or test")
    if not name or len(name) > 200:
        raise ValueError("lab name required (≤ 200 chars)")
    if not (1 <= int(day) <= 365):
        raise ValueError("day must be 1..365")
    techs = sorted({t.strip().upper() for t in techniques if t and t.strip()})
    if not malicious:
        raise ValueError("a lab needs at least one malicious event")
    if len(malicious) + len(benign) > config.MAX_LAB_EVENTS:
        raise ValueError(f"at most {config.MAX_LAB_EVENTS} events per lab")
    if not all(isinstance(e, dict) for e in malicious + benign):
        raise ValueError("events must be JSON objects")
    with db.tenant(tenant_id) as con:
        cur = con.execute("INSERT INTO labs(name,day,split,source,techniques,created_at,created_by) VALUES(?,?,?,?,?,?,?)",
                          (name, int(day), split, source, db.dumps(techs), time.time(), actor))
        lab_id = cur.lastrowid
        for label, evs in (("malicious", malicious), ("benign", benign)):
            for raw in evs:
                raw = dict(raw)
                # an event may carry its own technique(s); otherwise it belongs to all of the lab's techniques
                own = raw.pop("_techniques", None) or raw.pop("_technique", None)
                ev_techs = sorted({str(t).strip().upper() for t in ([own] if isinstance(own, str) else own or []) if t}) or techs
                ev = evmod.normalize_event(raw)
                cat, prod = evmod.infer_logsource(ev)
                con.execute("INSERT INTO lab_events(lab_id,label,technique,category,product,data) VALUES(?,?,?,?,?,?)",
                            (lab_id, label, db.dumps(ev_techs) if label == "malicious" else None, cat, prod, db.dumps(ev)))
    security.audit(tenant_id, actor, "lab.create", str(lab_id),
                   {"name": name, "day": day, "split": split, "malicious": len(malicious), "benign": len(benign)})
    res = solve(tenant_id, lab_id, actor, store=True)
    return {"id": lab_id, **res}


def _lab_events(con, lab_id: int) -> list[dict]:
    return [{**dict(r), "data": db.loads(r["data"])} for r in
            con.execute("SELECT * FROM lab_events WHERE lab_id=? ORDER BY id", (lab_id,))]


def solve(tenant_id: str, lab_id: int, actor: str, store: bool = True) -> dict:
    with db.tenant(tenant_id) as con:
        lab = con.execute("SELECT * FROM labs WHERE id=?", (lab_id,)).fetchone()
        if not lab:
            raise ValueError("lab not found")
        evs = _lab_events(con, lab_id)
        rules = [dict(r) for r in con.execute("SELECT id,title,normalized FROM rules WHERE status='active'")]
    data = [e["data"] for e in evs]
    res = engine.evaluate([(r["id"], db.loads(r["normalized"])) for r in rules], data) if rules and data else {}
    caught_by: dict[int, list[str]] = {}
    for r in rules:
        for i in res.get(r["id"], {}).get("matches", []):
            caught_by.setdefault(i, []).append(r["title"])
    mal = [i for i, e in enumerate(evs) if e["label"] == "malicious"]
    ben = [i for i, e in enumerate(evs) if e["label"] == "benign"]
    detected = [i for i in mal if i in caught_by]
    fps = [i for i in ben if i in caught_by]
    fp_by_rule: dict[str, int] = {}
    for i in fps:
        for t in caught_by[i]:
            fp_by_rule[t] = fp_by_rule.get(t, 0) + 1
    out = {
        "lab": lab["name"], "day": lab["day"], "split": lab["split"], "techniques": db.loads(lab["techniques"], []),
        "malicious": len(mal), "detected": len(detected),
        "detection_pct": round(100 * len(detected) / max(len(mal), 1), 1),
        "benign": len(ben), "false_positives": len(fps), "fp_by_rule": fp_by_rule,
        "caught_by": sorted({t for i in detected for t in caught_by[i]}),
        "missed": [_brief(evs[i]["data"]) for i in mal if i not in caught_by][:25],
        "solved_at": time.time(),
    }
    if store:
        with db.tenant(tenant_id) as con:
            prev = db.loads(con.execute("SELECT results FROM labs WHERE id=?", (lab_id,)).fetchone()["results"], None)
            first = (prev or {}).get("first") or {"detection_pct": out["detection_pct"], "false_positives": out["false_positives"],
                                                    "at": out["solved_at"]}
            con.execute("UPDATE labs SET results=? WHERE id=?", (db.dumps({**out, "first": first}), lab_id))
        security.audit(tenant_id, actor, "lab.solve", str(lab_id),
                       {"detection_pct": out["detection_pct"], "false_positives": out["false_positives"]})
        out["first"] = first
    return out


def list_labs(tenant_id: str) -> list[dict]:
    with db.tenant(tenant_id) as con:
        rows = [dict(r) for r in con.execute(
            "SELECT l.*, (SELECT COUNT(*) FROM lab_events e WHERE e.lab_id=l.id AND e.label='malicious') mal, "
            "(SELECT COUNT(*) FROM lab_events e WHERE e.lab_id=l.id AND e.label='benign') ben FROM labs l ORDER BY day, id")]
    for r in rows:
        r["techniques"] = db.loads(r["techniques"], [])
        r["results"] = db.loads(r["results"], None)
    return rows


def get_lab(tenant_id: str, lab_id: int) -> dict:
    with db.tenant(tenant_id) as con:
        lab = con.execute("SELECT * FROM labs WHERE id=?", (lab_id,)).fetchone()
        if not lab:
            raise ValueError("lab not found")
    out = dict(lab)
    out["techniques"] = db.loads(out["techniques"], [])
    out["results"] = db.loads(out["results"], None)
    return out


def resolve_all(tenant_id: str, actor: str) -> list[dict]:
    with db.tenant(tenant_id) as con:
        ids = [r["id"] for r in con.execute("SELECT id FROM labs ORDER BY day, id")]
    return [solve(tenant_id, i, actor) for i in ids]


def progress(tenant_id: str) -> dict:
    """Per day: detection on that day's labs when imported (first) and now, split by train/test."""
    labs = list_labs(tenant_id)
    days: dict[int, dict] = {}
    for l in labs:
        r = l["results"] or {}
        d = days.setdefault(l["day"], {"day": l["day"], "labs": 0, "train": [0, 0, 0], "test": [0, 0, 0]})
        d["labs"] += 1
        acc = d[l["split"]]
        acc[0] += r.get("malicious", 0)
        acc[1] += round(r.get("malicious", 0) * (r.get("first") or {}).get("detection_pct", 0) / 100)
        acc[2] += r.get("detected", 0)
    rows = []
    for d in sorted(days.values(), key=lambda x: x["day"]):
        row = {"day": d["day"], "labs": d["labs"]}
        for sp in SPLITS:
            tot, first, now = d[sp]
            row[f"{sp}_events"] = tot
            row[f"{sp}_first_pct"] = round(100 * first / tot, 1) if tot else None
            row[f"{sp}_now_pct"] = round(100 * now / tot, 1) if tot else None
        rows.append(row)
    tot = {sp: [sum((l["results"] or {}).get("malicious", 0) for l in labs if l["split"] == sp),
                sum((l["results"] or {}).get("detected", 0) for l in labs if l["split"] == sp)] for sp in SPLITS}
    return {"days": rows, "overall": {sp: {"events": t[0], "detected": t[1],
                                           "pct": round(100 * t[1] / t[0], 1) if t[0] else None} for sp, t in tot.items()}}


def event_techniques(value: str | None) -> list[str]:
    if not value:
        return []
    if value.startswith("["):
        return db.loads(value, [])
    return [value]  # v1.2 rows stored a single technique


def training_corpus(tenant_id: str | None) -> dict:
    """Train-split lab events for the Judge/AutoFix: malicious (with ALL their techniques) and benign."""
    if not tenant_id:
        return {"mal": [], "ben": []}
    with db.tenant(tenant_id) as con:
        rows = list(con.execute(
            "SELECT e.*, l.name lab FROM lab_events e JOIN labs l ON l.id=e.lab_id WHERE l.split='train' ORDER BY e.id"))
    mal, ben = [], []
    for r in rows:
        ev = db.loads(r["data"])
        techs = event_techniques(r["technique"])
        if r["label"] == "malicious" and techs:
            v = attack.Variant(name=f"lab: {r['lab']} #{r['id']}", kind="lab", category=r["category"] or "",
                               event=ev, hints=[], product=r["product"] or "")
            mal.append((ev, v, techs))
        elif r["label"] == "benign":
            ben.append((ev, r["category"] or "", r["product"] or ""))
    return {"mal": mal, "ben": ben}
