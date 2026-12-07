"""Real-world validation against the official SigmaHQ repository.

1. Compatibility: every SigmaHQ rule is parsed and compiled by the BLINDSPOT engine.
2. Detection fidelity: every rule that ships a SigmaHQ regression sample (real events
   recorded in an attack range) must produce EXACTLY the match_count its info.yml expects,
   on the full .evtx sample (all events, read with python-evtx), like SigmaHQ's CI.
   Outcomes: exact / under (missed matches) / over (extra matches) / no_expected_count.
3. Co-detections: all compatible rules run over all real samples (how noisy is the
   rule set on attack telemetry it was not written for).

Usage:  python tools/sigma_realworld.py /path/to/sigma [out.json]
Needs the Go engine running (ENGINE_URL).
"""
from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
from blindspot import engine, events, sigma  # noqa: E402

RULE_DIRS = ["rules", "rules-emerging-threats", "rules-threat-hunting"]


def classify(expected: int | None, got: int) -> str:
    """Strict outcome: a regression test passes only when the match count is exactly the expected one."""
    if expected is None:
        return "no_expected_count_matched" if got >= 1 else "no_expected_count_missed"
    return "exact" if got == expected else ("under" if got < expected else "over")


def read_json_events(text: str) -> list:
    """A JSON array, one object, NDJSON, or several pretty-printed objects back to back."""
    dec, i, out = json.JSONDecoder(), 0, []
    text = text.strip()
    while i < len(text):
        obj, j = dec.raw_decode(text, i)
        out.extend(obj if isinstance(obj, list) else [obj])
        i = j
        while i < len(text) and text[i].isspace():
            i += 1
    return out


def load_rules(root: Path):
    out, parse_fail = [], []
    for d in RULE_DIRS:
        for f in sorted((root / d).rglob("*.yml")):
            text = f.read_text(encoding="utf-8", errors="replace")
            try:
                pr = sigma.parse(text)
            except sigma.SigmaError as e:
                parse_fail.append({"file": str(f.relative_to(root)), "error": str(e)})
                continue
            out.append((f, pr))
    return out, parse_fail


def main(root: Path, out_path: Path | None):
    rules, parse_fail = load_rules(root)
    # compile everything in batches (no events → only compile errors come back)
    compiled, compile_fail = {}, []
    for i in range(0, len(rules), 400):
        chunk = rules[i:i + 400]
        res = engine.evaluate([(str(k + i), pr.normalized) for k, (_, pr) in enumerate(chunk)], [])
        for k, (f, pr) in enumerate(chunk):
            r = res[str(k + i)]
            if r["error"]:
                compile_fail.append({"file": str(f.relative_to(root)), "error": r["error"]})
            else:
                compiled[pr.rule_id or str(f)] = (f, pr)
    total = len(rules) + len(parse_fail)

    # regression samples (full .evtx, strict match counts)
    import yaml
    samples = []
    for info in sorted((root / "regression_data" / "rules").rglob("info.yml")):
        meta = yaml.safe_load(info.read_text())
        rid = (meta.get("rule_metadata") or [{}])[0].get("id")
        tests = meta.get("regression_tests_info") or []
        if not rid or not tests:
            continue
        t0 = tests[0]
        evtx_path = info.parent / f"{rid}.evtx"
        js = info.parent / f"{rid}.json"
        if evtx_path.exists():
            evs, src = events.read_evtx(str(evtx_path)), "evtx"
        elif js.exists():
            evs, src = [events.normalize_event(e) for e in read_json_events(js.read_text(encoding="utf-8", errors="replace"))], "json"
        else:
            continue
        samples.append({"rule_id": rid, "events": evs, "expected": t0.get("match_count"), "source": src,
                        "dir": str(info.parent.relative_to(root))})

    outcome = collections.Counter()
    details = []
    not_compatible = []
    for s in samples:
        if s["rule_id"] not in compiled:
            not_compatible.append(s["dir"])
            continue
        f, pr = compiled[s["rule_id"]]
        got = len(engine.evaluate([("r", pr.normalized)], s["events"])["r"]["matches"])
        exp = s["expected"]
        o = classify(exp, got)
        outcome[o] += 1
        if o not in ("exact", "no_expected_count_matched"):
            details.append({"rule": pr.title, "file": str(f.relative_to(root)), "expected": exp, "got": got,
                            "events": len(s["events"]), "source": s["source"]})
    with_count = outcome["exact"] + outcome["under"] + outcome["over"]
    fidelity = {"tested": sum(outcome.values()), "with_expected_count": with_count, "outcomes": dict(outcome),
                "exact_pct_of_counted": round(100 * outcome["exact"] / max(with_count, 1), 2),
                "sources": dict(collections.Counter(s["source"] for s in samples)),
                "mismatches": details, "not_compatible": not_compatible}

    # co-detections: every compiled rule over every real sample event
    all_events, owner = [], []
    for s in samples:
        for e in s["events"]:
            all_events.append(e)
            owner.append(s["rule_id"])
    items = list(compiled.items())
    fires = collections.Counter()
    per_event = collections.Counter()
    for i in range(0, len(items), 400):
        chunk = items[i:i + 400]
        res = engine.evaluate([(rid, pr.normalized) for rid, (_, pr) in chunk], all_events)
        for rid, (_, pr) in chunk:
            for m in res[rid]["matches"]:
                if owner[m] != rid:
                    fires[pr.title] += 1
                    per_event[m] += 1
    ns = sum(res[rid]["eval_ns"] for rid, _ in chunk) if items else 0

    by_product = collections.Counter(str(pr.logsource.get("product") or "other") for _, pr in compiled.values())
    report = {
        "sigma_rules_total": total,
        "parsed": len(rules), "parse_failures": len(parse_fail),
        "compiled": len(compiled), "compile_failures": len(compile_fail),
        "compatibility_pct": round(100 * len(compiled) / max(total, 1), 2),
        "compiled_by_product": dict(by_product.most_common(12)),
        "regression": {"samples": len(samples), **fidelity},
        "codetections": {"events": len(all_events), "events_with_other_rules_firing": len(per_event),
                         "top_cofiring_rules": fires.most_common(15)},
        "parse_failure_examples": parse_fail[:15], "compile_failure_examples": compile_fail[:25],
    }
    text = json.dumps(report, indent=1, ensure_ascii=False)
    if out_path:
        out_path.write_text(text)
    print(json.dumps({k: v for k, v in report.items() if k not in ("parse_failure_examples", "compile_failure_examples")},
                     ensure_ascii=False)[:3000])


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None)
