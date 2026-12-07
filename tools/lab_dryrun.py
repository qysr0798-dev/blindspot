"""10-day lab dry run on REAL attack telemetry (SigmaHQ regression samples).

Samples of the demo rules' techniques become labs spread over 10 days, split 60/40 into
train (AutoFix may learn from them) and test (never shown to AutoFix). Each day:
import the day's labs -> AutoFix every rule that missed a train lab -> a different user
(Tier-2) approves -> re-solve all labs. Reports detection on train and held-out test labs,
plus cross-fires (a rule firing on a test lab of a technique it is not tagged with).

Usage: python tools/lab_dryrun.py /path/to/sigma [out.json]
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from blindspot import config, db, labs, security, seed, services  # noqa: E402
from holdout_eval import load  # noqa: E402

DAYS = 10


def main(root: Path, out: Path | None):
    config.DATA_DIR = Path(tempfile.mkdtemp(prefix="bs-dryrun-"))
    config.CV_INTERVAL_MIN = 0
    db.reset_cache()
    seed.seed(judge=True)
    T = seed.DEMO_TENANT
    eng = security.Principal(0, T, "engineer", "detection_engineer", "Engineer")
    t2 = security.Principal(0, T, "t2", "soc_t2", "Tier-2")
    rules = services.list_rules(T)
    from blindspot import engine, sigma
    originals = {r["id"]: sigma.parse(services.get_rule(T, r["id"])["yaml"]).normalized for r in rules}
    rule_techs = {t for r in rules for t in r["techniques"]}
    rule_cats = {r["category"] for r in rules}
    _, samples = load(root)
    pool = []
    for s in samples:
        techs = sorted(s["techniques"] & rule_techs)
        if techs and s["category"] in rule_cats and s["product"] == "windows":
            h = int(hashlib.sha256(s["rule_id"].encode()).hexdigest(), 16)
            pool.append({**s, "tech": techs[0], "split": "train" if h % 10 < 6 else "test", "day": 1 + (h // 10) % DAYS})
    pool.sort(key=lambda s: (s["day"], s["rule_id"]))
    history = []
    for day in range(1, DAYS + 1):
        todays = [s for s in pool if s["day"] == day]
        for s in todays:
            labs.create_lab(T, s["title"][:120], day, s["split"], [s["tech"]], s["events"], [], eng.actor, "sigmahq-regression")
        # AutoFix rules whose techniques missed a train lab today
        missed_techs = set()
        for l in labs.list_labs(T):
            r = l["results"] or {}
            if l["split"] == "train" and r.get("detected", 0) < r.get("malicious", 0):
                missed_techs |= set(l["techniques"])
        fixes = 0
        for r in services.list_rules(T):
            if not (set(r["techniques"]) & missed_techs):
                continue
            try:
                prop = services.propose_fix(T, r["id"], eng.actor)
            except ValueError:
                continue
            if prop.get("approval_id"):
                services.decide(T, prop["approval_id"], "approve", t2, "dry run")
                fixes += 1
        labs.resolve_all(T, eng.actor)
        prog = labs.progress(T)["overall"]
        # cross-fires on held-out labs: rules firing on a technique they are not tagged with
        titles = {r["title"]: set(r["techniques"]) for r in services.list_rules(T)}
        cross = 0
        for l in labs.list_labs(T):
            if l["split"] != "test":
                continue
            res = labs.solve(T, l["id"], eng.actor, store=False)
            cross += sum(1 for t in res["caught_by"] if not (titles.get(t, set()) & set(l["techniques"])))
        history.append({"day": day, "labs_today": len(todays), "fixes_approved": fixes,
                        "train_pct": prog["train"]["pct"], "train_events": prog["train"]["events"],
                        "test_pct": prog["test"]["pct"], "test_events": prog["test"]["events"], "test_cross_fires": cross})
        print(history[-1])
    # control: the same held-out labs against the ORIGINAL rules (no learning), with exactly the
    # labs' own unit of measure: every malicious event of every test lab
    tev = [e for s in pool if s["split"] == "test" for e in s["events"]]
    res0 = engine.evaluate(list(originals.items()), tev)
    hit0 = {i for r in res0.values() for i in r["matches"]}
    control = {"test_events": len(tev), "detected_original_rules": len(hit0),
               "pct": round(100 * len(hit0) / max(len(tev), 1), 1)}
    print("control (no learning):", control)
    rules_after = [{"title": r["title"], "version": r["version"], "overall": r["overall"], "verdict": r["verdict"]}
                   for r in services.list_rules(T)]
    res = {"labs": len(pool), "train": sum(s["split"] == "train" for s in pool), "test": sum(s["split"] == "test" for s in pool),
           "days": history, "control_no_learning": control, "rules_after": rules_after, "data_dir": str(config.DATA_DIR)}
    if out:
        out.write_text(json.dumps(res, indent=1, ensure_ascii=False))
    print(json.dumps(rules_after, ensure_ascii=False))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None)
