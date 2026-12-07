"""Guard ablation on the range telemetry, with Wilson intervals and McNemar tests.

The tenant's Linux rules (seeded demo rules + 18 SigmaHQ rules, as first uploaded) are repaired once by AutoFix against the range tenant's TRAIN labs,
under the full guard set and with each guard removed in turn. Every configuration is scored on
the same recorded events: malicious events detected (train / hidden test) and benign events
alerted on (false positives). A detection is a malicious event matched by at least one rule.

Usage: BLINDSPOT_DATA=range/.data python tools/ablation_range.py telecom-demo out.json
"""
from __future__ import annotations

import json
import math
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "api"))
from blindspot import config, engine, fixer, sigma  # noqa: E402

RULES = sorted((ROOT / "range/rules/sigmahq").glob("*.yml"))


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * (c - h), 1), round(100 * (c + h), 1))


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from the discordant pairs b (only A) and c (only B)."""
    n, k = b + c, min(b, c)
    if n == 0:
        return 1.0
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return round(min(1.0, 2 * p), 4)


def load_events(tenant: str):
    con = sqlite3.connect(config.DATA_DIR / "tenants" / f"{tenant}.db")
    rows = con.execute("SELECT l.split, e.label, e.technique, e.data FROM lab_events e JOIN labs l ON l.id=e.lab_id ORDER BY e.id")
    return [{"split": s, "label": lb, "technique": t, "event": json.loads(d)} for s, lb, t, d in rows]


def matched(rule_yamls: list[str], evs: list[dict]) -> set[int]:
    rules = [(f"r{i}", sigma.parse(y).normalized) for i, y in enumerate(rule_yamls)]
    res = engine.evaluate(rules, evs)
    return set().union(*[set(v["matches"]) for v in res.values()]) if res else set()


def score(rule_yamls, data):
    out, sets = {}, {}
    for split in ("train", "test"):
        for label in ("malicious", "benign"):
            sub = [d["event"] for d in data if d["split"] == split and d["label"] == label]
            idx = [i for i, d in enumerate(data) if d["split"] == split and d["label"] == label]
            m = matched(rule_yamls, sub)
            sets[(split, label)] = {idx[j] for j in m}
            out[f"{split}_{label}"] = {"hit": len(m), "n": len(sub)}
    for split in ("train", "test"):
        k, n = out[f"{split}_malicious"]["hit"], out[f"{split}_malicious"]["n"]
        out[f"{split}_detection_pct"] = round(100 * k / n, 1)
        out[f"{split}_wilson95"] = wilson(k, n)
    out["false_positives"] = out["train_benign"]["hit"] + out["test_benign"]["hit"]
    return out, sets


def ioc_tokens(yamls_after, yamls_before) -> int:
    def toks(y):
        return {t for t in fixer.TOKEN_SPLIT.split(y) if t and fixer.is_ioc(t)}
    return sum(len(toks(a) - toks(b)) for a, b in zip(yamls_after, yamls_before))


def repair(tenant, linux):
    out, changes = [], 0
    for y in linux:
        p = fixer.propose(tenant, y, use_llm=False)
        out.append(p["proposed_yaml"] if p["improved"] else y)
        changes += len(p["changes"])
    return out, changes


def main(tenant: str, out_path: Path):
    data = load_events(tenant)
    # every Linux rule the tenant started with (seeded demo rules + SigmaHQ set), as first
    # uploaded (version 1); the two gap-fill rules written later by hand are excluded
    gap = {sigma.parse(f.read_text()).title for f in (ROOT / "range/rules/gapfill").glob("*.yml")}
    con = sqlite3.connect(config.DATA_DIR / "tenants" / f"{tenant}.db")
    linux = []
    for (y,) in con.execute("SELECT yaml FROM rule_versions WHERE version=1 ORDER BY rule_id"):
        pr = sigma.parse(y)
        if str(pr.logsource.get("product") or "").lower() == "linux" and pr.title not in gap:
            linux.append(y)
    print(len(linux), "linux rules", flush=True)

    orig_better, orig_ioc, orig_noise = fixer._better, fixer.is_ioc, fixer.t_noise_filter

    def no_score_guard(new, old):
        return (new.det >= old.det and new.lab >= old.lab and new.fp <= old.fp and new.bleed <= old.bleed
                and set(new.res["out_of_scope"]) <= set(old.res["out_of_scope"]) and new.key() > old.key())

    def no_noise_guards(new, old):
        return (new.det >= old.det and new.lab >= old.lab and new.overall >= old.overall and new.key() > old.key())

    def only_monotone_key(new, old):
        return new.key() > old.key()

    configs = {
        "full": {},
        "no_score_guard (S'>=S)": {"_better": no_score_guard},
        "no_noise_and_scope_guards (F,B,O)": {"_better": no_noise_guards},
        "no_ioc_filter": {"is_ioc": lambda t: False},
        "no_guards (lexicographic gain only)": {"_better": only_monotone_key, "is_ioc": lambda t: False},
        "synthetic_only (no range labs)": {"tenant": None},
    }
    base, base_sets = score(linux, data)
    results = {"original": {**base, "changes": 0, "new_ioc_tokens": 0}}
    sets = {"original": base_sets}
    for name, cfg in configs.items():
        fixer._better = cfg.get("_better", orig_better)
        fixer.is_ioc = cfg.get("is_ioc", orig_ioc)
        try:
            fixed, n = repair(cfg.get("tenant", tenant), linux)
        finally:
            fixer._better, fixer.is_ioc, fixer.t_noise_filter = orig_better, orig_ioc, orig_noise
        s, st = score(fixed, data)
        results[name] = {**s, "changes": n, "new_ioc_tokens": ioc_tokens(fixed, linux)}
        sets[name] = st
        print(name, s["train_detection_pct"], s["test_detection_pct"], "FP", s["false_positives"], "ioc", results[name]["new_ioc_tokens"], flush=True)

    # paired McNemar on the hidden-test malicious events: original vs full AutoFix
    a, b = sets["original"][("test", "malicious")], sets["full"][("test", "malicious")]
    results["mcnemar_test_original_vs_full"] = {"only_original": len(a - b), "only_full": len(b - a),
                                                "p_value": mcnemar_exact(len(a - b), len(b - a))}
    out_path.write_text(json.dumps(results, indent=1))
    print(json.dumps(results["mcnemar_test_original_vs_full"]))


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]))
