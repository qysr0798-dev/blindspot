"""Judge: multi-agent, multi-dimensional evaluation of a detection rule.

Agents (each scores 0-100 and reports pass / warn / fail / untested):
  syntax       — the rule parses and compiles in the engine
  detection    — catches the textbook (baseline) form of each mapped technique
  evasion      — catches real-world evasion variants
  noise        — false positives on a realistic benign corpus with FP traps
  performance  — engine cost per event and expensive constructs
  quality      — metadata hygiene (id, description, level, tags, falsepositives...)
  coverage     — ATT&CK mapping and telemetry gaps
  llm_review   — optional qualitative review by the configured LLM (never blocks)
Consensus: weighted score; any 'fail' caps the verdict.
"""
from __future__ import annotations

import time

from . import attack, engine, labs, llm, sigma

WEIGHTS = {"detection": 0.30, "evasion": 0.25, "noise": 0.22, "specificity": 0.08, "quality": 0.07, "performance": 0.04,
           "coverage": 0.04, "labs": 0.20}
LEVELS = {"informational", "low", "medium", "high", "critical"}
KEY_FIELDS = ["Computer", "User", "Image", "CommandLine", "ParentImage", "TargetObject", "Details", "SourceImage",
              "TargetImage", "GrantedAccess", "OriginalFileName"]


def _brief(ev: dict) -> dict:
    return {k: ev[k] for k in KEY_FIELDS if k in ev}


def _status(score: float, warn: float, fail: float) -> str:
    return "pass" if score >= warn else ("warn" if score >= fail else "fail")


def _in_scope(pr: sigma.ParsedRule, category: str, product: str) -> bool:
    cat = pr.category
    prod = str(pr.logsource.get("product") or "")
    return (not cat or cat == category) and (not prod or prod == product)


def broken_report(error: str) -> dict:
    return {"verdict": "broken", "overall": 0.0, "created_at": time.time(), "catalog": attack.CATALOG_VERSION,
            "agents": {"syntax": {"score": 0, "status": "fail", "findings": [error], "metrics": {}}},
            "missed": [], "false_positives": [], "techniques": [], "summary": {"error": error}}


def evaluate(pr: sigma.ParsedRule, tenant_id: str | None = None) -> dict:
    """Run the rule over the synthetic corpus. Returns raw results used by the judge and fixer.

    Scope: a technique (e.g. T1059.001) covers many behaviors. The catalog tests one behavior
    per technique; a rule that catches none of that behavior's variants targets a different
    behavior, so the technique is marked out of scope instead of failed (and AutoFix will not
    widen the rule toward it). Specificity: hits on other techniques' attack variants measure
    scope bleed — a rule that starts catching unrelated attacks has drifted from its purpose."""
    techs = [t for t in pr.techniques if t in attack.CATALOG]
    lab = labs.training_corpus(tenant_id)
    mine = set(pr.techniques)
    lab_mine, lab_other = [], []
    for ev, v, ts in lab["mal"]:
        inter = [t for t in ts if t in mine]
        (lab_mine if inter else lab_other).append((ev, v, inter[0] if inter else ts[0]))
    mal_all = attack.variant_corpus(techs) + lab_mine
    mal = [(e, v, t) for e, v, t in mal_all if _in_scope(pr, v.category, v.product)]
    cross = [(e, v, t) for e, v, t in mal_all if not _in_scope(pr, v.category, v.product) and v.kind != "lab"]
    others = [(e, v, t) for e, v, t in attack.variant_corpus([t for t in attack.CATALOG if t not in techs])
              + lab_other if _in_scope(pr, v.category, v.product)]
    ben = [(e, c, p) for e, c, p in attack.benign_corpus() + lab["ben"] if _in_scope(pr, c, p)]
    events = [e for e, _, _ in mal] + [e for e, _, _ in others] + [e for e, _, _ in ben]
    res = engine.evaluate([("r", pr.normalized)], events)["r"]
    hits = set(res["matches"])
    n_mal, n_oth = len(mal), len(others)
    mal_hit = [i in hits for i in range(n_mal)]
    hit_techs = {t for (e, v, t), h in zip(mal, mal_hit) if h}
    catalog_in_scope = sum(1 for _, v, _ in mal if v.kind != "lab")
    out_of_scope = sorted({t for _, v, t in mal if v.kind != "lab"} - hit_techs)
    keep = [i for i, (_, v, t) in enumerate(mal) if v.kind == "lab" or t not in out_of_scope]
    bleed = sorted({f"{t} — {v.name}" for i, (e, v, t) in enumerate(others) if (n_mal + i) in hits})
    return {
        "techs": techs, "mal": [mal[i] for i in keep], "mal_hit": [mal_hit[i] for i in keep],
        "cross": cross, "ben": ben, "error": res["error"], "out_of_scope": out_of_scope, "bleed": bleed,
        "catalog_in_scope": catalog_in_scope,
        "ben_hit": [(n_mal + n_oth + i) in hits for i in range(len(ben))],
        "eval_ns": res["eval_ns"], "n_events": len(events),
    }


def judge(tenant_id: str | None, yaml_text: str, use_llm: bool = True) -> dict:
    try:
        pr = sigma.parse(yaml_text)
    except sigma.SigmaError as e:
        return broken_report(str(e))
    err = engine.validate(pr.normalized)
    if err:
        return broken_report(err)
    r = evaluate(pr, tenant_id)
    if r["error"]:
        return broken_report(r["error"])
    return build_report(tenant_id, pr, r, yaml_text, use_llm)


def build_report(tenant_id: str | None, pr: sigma.ParsedRule, r: dict, yaml_text: str, use_llm: bool) -> dict:
    agents: dict[str, dict] = {"syntax": {"score": 100, "status": "pass", "findings": ["Rule parses and compiles."], "metrics": {}}}

    # per-variant outcome (dedupe repeated baseline instances by name)
    seen: dict[tuple, dict] = {}
    for (ev, v, tid), hit in zip(r["mal"], r["mal_hit"]):
        k = (tid, v.name)
        if k in seen:
            seen[k]["detected"] = seen[k]["detected"] and hit
            continue
        seen[k] = {"technique": tid, "variant": v.name, "kind": v.kind, "detected": hit, "event": _brief(ev),
                   "hints": [list(h) for h in v.hints]}
    variants = list(seen.values())
    base = [x for x in variants if x["kind"] == "baseline"]
    eva = [x for x in variants if x["kind"] == "evasion"]
    labv = [x for x in variants if x["kind"] == "lab"]

    # detection
    if base:
        rate = sum(x["detected"] for x in base) / len(base)
        sc = round(rate * 100, 1)
        agents["detection"] = {"score": sc, "status": "pass" if rate == 1 else "fail", "metrics": {
            "baseline_detected": sum(x["detected"] for x in base), "baseline_total": len(base)},
            "findings": [f"Missed baseline: {x['technique']} — {x['variant']}" for x in base if not x["detected"]]
            or ["Catches the textbook form of every mapped technique."]}
    else:
        if not r["techs"]:
            state, why = "no_technique", "No ATT&CK technique of this rule is in the synthetic catalog."
        elif r["catalog_in_scope"] == 0:
            state, why = "no_telemetry", ("The catalog has no attack variants for this rule's log source "
                                          f"({pr.category or 'none'}): telemetry mismatch, not a rule failure.")
        else:
            state, why = "no_match", (f"Matched none of the catalog's {r['catalog_in_scope']} attack variants for "
                                      f"{', '.join(r['out_of_scope'])} ({'; '.join(attack.CATALOG[t].name for t in r['out_of_scope'])}). "
                                      "Either the rule is broken or it targets another behavior: add a lab with its attack telemetry to verify it.")
        agents["detection"] = {"score": None, "status": "unverified", "metrics": {"state": state}, "findings": [why]}
    # evasion
    if eva:
        rate = sum(x["detected"] for x in eva) / len(eva)
        sc = round(rate * 100, 1)
        agents["evasion"] = {"score": sc, "status": _status(sc, 75, 40), "metrics": {
            "evasions_detected": sum(x["detected"] for x in eva), "evasions_total": len(eva)},
            "findings": [f"Evaded by: {x['technique']} — {x['variant']}" for x in eva if not x["detected"]]
            or ["Resists every known evasion variant in the catalog."]}
    else:
        agents["evasion"] = {"score": None, "status": "untested", "metrics": {}, "findings": ["No evasion variants available."]}
    # labs (real telemetry from the tenant's training labs)
    if labv:
        rate = sum(x["detected"] for x in labv) / len(labv)
        lsc = round(rate * 100, 1)
        agents["labs"] = {"score": lsc, "status": _status(lsc, 80, 50),
                          "metrics": {"lab_events_detected": sum(x["detected"] for x in labv), "lab_events": len(labv)},
                          "findings": [f"Missed real lab event: {x['variant']} — {str(x['event'].get('CommandLine') or x['event'].get('ScriptBlockText') or x['event'].get('TargetObject') or '')[:120]}"
                                       for x in labv if not x["detected"]][:6] or ["Detects every real lab event for its techniques."]}
    else:
        agents["labs"] = {"score": None, "status": "untested", "metrics": {},
                          "findings": ["No training-lab telemetry for this rule's techniques yet."]}
    # noise
    fps = [(ev, c) for (ev, c, p), hit in zip(r["ben"], r["ben_hit"]) if hit]
    nb = max(len(r["ben"]), 1)
    fp_rate = len(fps) / nb
    nsc = max(0.0, round(100 - len(fps) * 12, 1))
    uniq_fp: dict[str, dict] = {}
    for ev, _ in fps:
        b = _brief(ev)
        key = b.get("CommandLine") or b.get("TargetObject") or b.get("SourceImage") or str(b)
        uniq_fp.setdefault(key, b)
    agents["noise"] = {"score": nsc, "status": "pass" if not fps else ("warn" if fp_rate <= 0.02 else "fail"),
                       "metrics": {"false_positives": len(fps), "benign_events": len(r["ben"]),
                                   "fp_rate_pct": round(fp_rate * 100, 2), "distinct_fp_patterns": len(uniq_fp)},
                       "findings": [f"False positive on: {k[:140]}" for k in list(uniq_fp)[:6]]
                       or ["No false positives on the benign corpus (incl. vendor/admin traps)."]}
    # specificity (scope bleed into other techniques' attacks)
    bl = r["bleed"]
    ssc = max(0.0, 100.0 - 20 * len(bl))
    agents["specificity"] = {"score": ssc, "status": "pass" if not bl else ("warn" if len(bl) <= 2 else "fail"),
                             "metrics": {"other_technique_variants_matched": len(bl)},
                             "findings": [f"Also fires on another technique's attack: {b}" for b in bl[:6]]
                             or ["Stays on its own behavior: no hits on other techniques' attacks."]}
    # performance
    ns = r["eval_ns"] / max(r["n_events"], 1)
    regex = sum(1 for s in pr.normalized["selections"].values() for g in s.get("groups", []) for f in g if "re" in f["mods"])
    lead_wild = sum(1 for s in pr.normalized["selections"].values() for g in s.get("groups", []) for f in g
                    for v in f["values"] if isinstance(v, str) and v.startswith("*"))
    keywords = sum(1 for s in pr.normalized["selections"].values() if s.get("keywords"))
    # Score from rule constructs (deterministic, reproducible); wall time only penalizes pathological cases.
    psc = 100.0 - regex * 5 - lead_wild * 3 - keywords * 10 - (15 if ns > 50_000 else 0)
    psc = round(max(30.0, min(100.0, psc)), 1)
    pf = []
    if regex:
        pf.append(f"{regex} regex value(s): prefer contains/startswith/endswith where possible.")
    if lead_wild:
        pf.append(f"{lead_wild} leading wildcard(s): use the |endswith / |contains modifiers.")
    if keywords:
        pf.append("Keyword (full-text) search is expensive on SIEM backends; prefer field matches.")
    agents["performance"] = {"score": psc, "status": _status(psc, 70, 40), "metrics": {"ns_per_event": round(ns)},
                             "findings": pf or ["Efficient field-based matching."]}
    # quality
    checks = {
        "has a UUID id": sigma.is_uuid(pr.rule_id),
        "description of 20+ characters": len(pr.description) >= 20,
        "valid level": pr.level in LEVELS,
        "status set": bool(pr.raw.get("status")),
        "author set": bool(pr.author),
        "ATT&CK technique tag": bool(pr.techniques),
        "ATT&CK tactic tag": bool(pr.tactics),
        "falsepositives documented": bool(pr.falsepositives),
        "logsource product": bool(pr.logsource.get("product")),
        "logsource category or service": bool(pr.logsource.get("category") or pr.logsource.get("service")),
    }
    qsc = round(100 * sum(checks.values()) / len(checks), 1)
    agents["quality"] = {"score": qsc, "status": _status(qsc, 70, 40), "metrics": {"checks_passed": sum(checks.values()),
                                                                                  "checks_total": len(checks)},
                         "findings": [f"Missing: {k}" for k, ok in checks.items() if not ok] or ["Metadata complete."]}
    # coverage
    unknown = [t for t in pr.techniques if t not in attack.CATALOG]
    cross = sorted({f"{t} — {v.name} ({v.category})" for _, v, t in r["cross"]})
    if not pr.techniques:
        csc, cst, cf = 0.0, "fail", ["No ATT&CK technique tags: coverage cannot be measured."]
    else:
        csc = 100.0 if not unknown else round(100 * (1 - len(unknown) / len(pr.techniques)), 1)
        cst = _status(csc, 70, 40)
        cf = [f"Technique {t} not yet in the synthetic catalog ({attack.CATALOG_VERSION})." for t in unknown]
        cf += [f"Needs a companion rule on other telemetry: {c}" for c in cross]
        cf = cf or ["Fully mapped and testable."]
    agents["coverage"] = {"score": csc, "status": cst, "findings": cf,
                          "metrics": {"techniques": pr.techniques, "tactics": pr.tactics, "telemetry_gaps": len(cross)}}

    # consensus
    usable = {k: w for k, w in WEIGHTS.items() if agents[k]["score"] is not None}
    tw = sum(usable.values())
    overall = round(sum(agents[k]["score"] * w for k, w in usable.items()) / tw, 1) if tw else 0.0
    fails = [k for k in WEIGHTS if agents[k]["status"] == "fail"]
    # Evidence gate: a good score needs proof the rule detects an attack (catalog baseline or a lab event).
    lab_hits = sum(x["detected"] for x in labv)
    evidence = bool(base) or lab_hits > 0
    if labv and lab_hits == 0 and not base:
        fails.append("labs")
    if fails:
        verdict = "weak"
    elif not evidence:
        verdict = "unverified"
    elif overall >= 85 and base:
        verdict = "strong"
    elif overall >= 65:
        verdict = "acceptable"
    else:
        verdict = "weak"
    if not evidence:
        overall = min(overall, 49.0)

    report = {
        "verdict": verdict, "overall": overall, "created_at": time.time(), "catalog": attack.CATALOG_VERSION,
        "title": pr.title, "level": pr.level, "techniques": pr.techniques, "tactics": pr.tactics,
        "agents": agents, "variants": variants,
        "missed": [x for x in variants if not x["detected"]],
        "false_positives": list(uniq_fp.values())[:20],
        "out_of_scope": r["out_of_scope"],
        "evidence": {"catalog": agents["detection"]["metrics"].get("state", "measured"), "lab_hits": lab_hits,
                     "detected_any": evidence},
        "summary": {"failing_agents": fails, "bleed": len(bl), "baseline": f"{sum(x['detected'] for x in base)}/{len(base)}",
                    "evasion": f"{sum(x['detected'] for x in eva)}/{len(eva)}", "false_positives": len(fps),
                    "labs": f"{sum(x['detected'] for x in labv)}/{len(labv)}"},
    }
    if use_llm and tenant_id:
        report["agents"]["llm_review"] = llm_review(tenant_id, yaml_text, report)
    return report


def llm_review(tenant_id: str, yaml_text: str, report: dict) -> dict:
    prompt = (
        "Review this Sigma detection rule as a senior detection engineer. Metrics from automated testing:\n"
        f"baseline {report['summary']['baseline']}, evasion {report['summary']['evasion']}, "
        f"false positives {report['summary']['false_positives']}.\nMissed variants: "
        + "; ".join(f"{m['variant']}" for m in report["missed"][:10])
        + f"\n\nRULE:\n{yaml_text[:6000]}\n\nGive at most 5 short, concrete improvement points."
    )
    try:
        text = llm.complete(tenant_id, "You are a precise detection engineering reviewer. Be brief.", prompt, 600)
        return {"score": None, "status": "info", "findings": [text.strip()[:3000]], "metrics": {}}
    except llm.LLMUnavailable as e:
        return {"score": None, "status": "skipped", "findings": [str(e)], "metrics": {}}
