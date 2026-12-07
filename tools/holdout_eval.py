"""Hold-out evaluation on REAL attack telemetry that AutoFix never sees.

AutoFix learns only from the synthetic catalog. This script checks its fixes against the
SigmaHQ regression samples (real events recorded in attack labs):

A. The 11 BLINDSPOT demo rules, before and after AutoFix:
   real positives = samples of SigmaHQ rules tagged with the same technique (same logsource);
   cross-fires    = samples of other techniques in the same logsource it wrongly fires on.
B. Official SigmaHQ rules mapped to the catalog techniques: Judge score, AutoFix gain, and
   whether the fixed rule still detects its own real regression sample (no real-world regression).

Usage: python tools/holdout_eval.py /path/to/sigma [out.json]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from blindspot import attack, engine, events, fixer, judge, seed, sigma  # noqa: E402
from sigma_realworld import RULE_DIRS, read_json_events  # noqa: E402


def load(root: Path):
    rules = {}
    for d in RULE_DIRS:
        for f in (root / d).rglob("*.yml"):
            try:
                pr = sigma.parse(f.read_text(encoding="utf-8", errors="replace"))
                rules[pr.rule_id] = (f, pr)
            except sigma.SigmaError:
                pass
    samples = []
    for info in (root / "regression_data" / "rules").rglob("info.yml"):
        meta = yaml.safe_load(info.read_text())
        rid = (meta.get("rule_metadata") or [{}])[0].get("id")
        ev_path, js = info.parent / f"{rid}.evtx", info.parent / f"{rid}.json"
        if rid in rules and (ev_path.exists() or js.exists()):
            pr = rules[rid][1]
            evs = (events.read_evtx(str(ev_path)) if ev_path.exists() else
                   [events.normalize_event(e) for e in read_json_events(js.read_text(encoding="utf-8", errors="replace"))])
            samples.append({"rule_id": rid, "title": pr.title, "techniques": set(pr.techniques),
                            "category": pr.category, "product": str(pr.logsource.get("product") or ""), "events": evs})
    return rules, samples


def hits(normalized: dict, evs: list[dict]) -> set[int]:
    return set(engine.evaluate([("r", normalized)], evs)["r"]["matches"]) if evs else set()


def sample_hits(normalized: dict, samples: list[dict]) -> int:
    """Number of samples with at least one matching event (ALL events of each sample are evaluated)."""
    evs, owner = [], []
    for i, s in enumerate(samples):
        for e in s["events"]:
            evs.append(e)
            owner.append(i)
    return len({owner[m] for m in hits(normalized, evs)})


def eval_on_real(pr: sigma.ParsedRule, samples: list[dict]) -> dict:
    same = [s for s in samples if s["category"] == pr.category]
    pos = [s for s in same if s["techniques"] & set(pr.techniques)]
    neg = [s for s in same if not (s["techniques"] & set(pr.techniques))]
    return {"real_positive_samples": len(pos), "detected": sample_hits(pr.normalized, pos),
            "other_technique_samples": len(neg), "cross_fires": sample_hits(pr.normalized, neg)}


def main(root: Path, out: Path | None):
    rules, samples = load(root)
    part_a = []
    for y in seed.RULES:
        before = sigma.parse(y)
        prop = fixer.propose(None, y, use_llm=False)
        after = sigma.parse(prop["proposed_yaml"])
        part_a.append({"rule": before.title, "techniques": before.techniques,
                       "synthetic_before": prop["before"]["overall"], "synthetic_after": prop["after"]["overall"],
                       "real_before": eval_on_real(before, samples), "real_after": eval_on_real(after, samples)})

    part_b = []
    cat_techs = set(attack.CATALOG)
    for s in samples:
        if not (s["techniques"] & cat_techs):
            continue
        f, pr = rules[s["rule_id"]]
        text = f.read_text(encoding="utf-8", errors="replace")
        rep = judge.judge(None, text, use_llm=False)
        if rep["verdict"] in ("broken", "unverified") or rep["agents"]["detection"]["status"] in ("untested", "unverified"):
            continue
        prop = fixer.propose(None, text, use_llm=False)
        fixed = sigma.parse(prop["proposed_yaml"])
        same = [x for x in samples if x["category"] == pr.category and x["rule_id"] != s["rule_id"]]
        part_b.append({
            "rule": pr.title, "techniques": sorted(s["techniques"] & cat_techs),
            "judge_before": rep["overall"], "verdict_before": rep["verdict"], "evasion_before": rep["summary"]["evasion"],
            "judge_after": prop["after"]["overall"], "verdict_after": prop["after"]["verdict"], "evasion_after": prop["after"]["evasion"],
            "real_sample_detected_before": bool(hits(pr.normalized, s["events"])),
            "real_sample_detected_after": bool(hits(fixed.normalized, s["events"])),
            "cross_fires_before": sample_hits(pr.normalized, same), "cross_fires_after": sample_hits(fixed.normalized, same),
            "changes": prop["changes"],
        })
    res = {"samples": len(samples), "demo_rules": part_a, "sigmahq_rules": part_b}
    text = json.dumps(res, indent=1, ensure_ascii=False)
    if out:
        out.write_text(text)
    for a in part_a:
        print(a["rule"], a["synthetic_before"], "->", a["synthetic_after"], "| real", a["real_before"], "->", a["real_after"])
    print("--- SigmaHQ")
    for b in part_b:
        print(b["rule"][:50], b["judge_before"], b["verdict_before"], b["evasion_before"], "->", b["judge_after"], b["evasion_after"],
              "| own sample", b["real_sample_detected_before"], b["real_sample_detected_after"],
              "| cross", b["cross_fires_before"], b["cross_fires_after"])


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None)
