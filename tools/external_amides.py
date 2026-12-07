"""External validation of AutoFix on the AMIDES benchmark (Fraunhofer FKIE, GPL-3.0).

AMIDES ships 288 SigmaHQ process_creation rules, real attack events that match them
(recorded in the SOCBED testbed), a handful of published evasions, and benign SOCBED
command lines. None of this data is used by BLINDSPOT during repair, so it is a fully
external, out-of-distribution check of three things:

  1. non-regression : does the repaired rule still fire on every real match event?
  2. noise          : does the repair add alerts on benign SOCBED command lines?
  3. evasion        : does the repair catch AMIDES' published evasions?
  plus cross-fires  : matches on other rules' attack events.

The AMIDES rule files are converted (Lucene) filters; each carries the original Sigma id,
so the original Sigma YAML is taken from the SigmaHQ release AMIDES was built on (0.19.1,
Feb 2021). All 288 ids resolve.

Usage: python tools/external_amides.py /path/to/amides/data /path/to/sigma-0.19.1 out.json
"""
from __future__ import annotations

import json
import shlex
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))
from blindspot import engine, fixer, judge, sigma  # noqa: E402

PC = "sigma/{}/windows/process_creation"


def get(d, path):
    for p in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def ecs_to_sysmon(d: dict) -> dict:
    """Winlogbeat/ECS process-start document -> Sysmon EventID 1 field names used by Sigma."""
    out = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational"}
    out.update({k: v for k, v in (get(d, "winlog.event_data") or {}).items() if isinstance(v, (str, int))})
    m = {"Image": "process.executable", "CommandLine": "process.command_line",
         "ParentImage": "process.parent.executable", "ParentCommandLine": "process.parent.command_line",
         "CurrentDirectory": "process.working_directory", "ProcessId": "process.pid"}
    for k, p in m.items():
        v = get(d, p)
        if v is not None:
            out[k] = v
    dom, name = get(d, "user.domain"), get(d, "user.name")
    if name:
        out["User"] = f"{dom}\\{name}" if dom else name
    return out


def benign_event(line: str) -> dict:
    cmd = json.loads(line)
    try:
        first = shlex.split(cmd, posix=False)[0].strip('"')
    except ValueError:
        first = cmd.split(" ")[0].strip('"')
    return {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Image": first, "CommandLine": cmd}


def hits(normalized, evs):
    return set(engine.evaluate([("r", normalized)], evs)["r"]["matches"]) if evs else set()


def sigma_by_id(sigma_root: Path) -> dict:
    import yaml
    ids = {}
    for f in (sigma_root / "rules").rglob("*.yml"):
        try:
            for d in yaml.safe_load_all(f.read_text(encoding="utf-8", errors="replace")):
                if isinstance(d, dict) and d.get("id"):
                    ids[d["id"]] = f
        except Exception:  # noqa: BLE001
            pass
    return ids


def amides_id(f: Path):
    import yaml
    for d in yaml.safe_load_all(f.read_text()):
        if isinstance(d, dict) and (d.get("pre_detector") or {}).get("id"):
            return d["pre_detector"]["id"]


def main(root: Path, sigma_root: Path, out: Path):
    import os
    if os.environ.get("ABLATE") == "noguards":  # ablation: accept any lexicographic gain
        fixer._better = lambda new, old: new.key() > old.key()
        fixer.is_ioc = lambda t: False
    originals = sigma_by_id(sigma_root)
    rules_dir, ev_dir = root / PC.format("rules"), root / PC.format("events")
    benign = [benign_event(l) for l in (root / "socbed/process_creation/all").read_text().splitlines() if l.strip()]
    data = {}
    for d in sorted(ev_dir.iterdir()):
        if not d.is_dir():
            continue
        m = [ecs_to_sysmon(json.loads(f.read_text())) for f in sorted(d.glob("*_Match_*.json"))]
        e = [ecs_to_sysmon(json.loads(f.read_text())) for f in sorted(d.glob("*_Evasion_*.json"))]
        data[d.name] = (m, e)
    # pool of every rule's attack events, with owner, for cross-fire counting
    pool, owner = [], []
    for name, (m, _) in data.items():
        pool += m
        owner += [name] * len(m)

    rows, t0 = [], time.time()
    files = sorted(rules_dir.glob("*.yml"))
    for i, f in enumerate(files):
        name = f.stem
        src = originals.get(amides_id(f))
        row = {"rule": name, "sigma_file": str(src.relative_to(sigma_root)) if src else None}
        if not src:
            row["error"] = "original sigma rule not found"
            rows.append(row)
            continue
        text = src.read_text(encoding="utf-8", errors="replace")
        try:
            before = sigma.parse(text)
        except sigma.SigmaError as ex:
            row["error"] = f"parse: {ex}"
            rows.append(row)
            continue
        m, ev = data.get(name, ([], []))
        try:
            rep = judge.judge(None, text, use_llm=False)
            prop = fixer.propose(None, text, use_llm=False)
            after = sigma.parse(prop["proposed_yaml"])
        except Exception as ex:  # noqa: BLE001
            row["error"] = f"{type(ex).__name__}: {ex}"
            rows.append(row)
            continue
        changed = prop["proposed_yaml"].strip() != text.strip()

        def measure(pr):
            ph = hits(pr.normalized, pool)
            return {"matches": len(hits(pr.normalized, m)), "evasions": len(hits(pr.normalized, ev)),
                    "benign_fp": len(hits(pr.normalized, benign)),
                    "cross_fires": sum(1 for j in ph if owner[j] != name)}
        row.update({"title": before.title, "n_matches": len(m), "n_evasions": len(ev),
                    "judge_before": rep["overall"], "verdict_before": rep["verdict"],
                    "judge_after": prop["after"]["overall"], "verdict_after": prop["after"]["verdict"],
                    "changed": changed, "changes": prop.get("changes", []),
                    "before": measure(before), "after": measure(after) if changed else None})
        if not changed:
            row["after"] = row["before"]
        rows.append(row)
        if i % 20 == 0:
            print(f"{i}/{len(files)} {time.time()-t0:.0f}s", flush=True)

    ok = [r for r in rows if "error" not in r]
    ch = [r for r in ok if r["changed"]]
    S = lambda rs, k, side: sum(r[side][k] for r in rs)  # noqa: E731
    summary = {
        "rules": len(rows), "evaluated": len(ok), "errors": len(rows) - len(ok),
        "benign_events": len(benign), "match_events": len(pool),
        "evasion_events": sum(len(e) for _, e in data.values()),
        "changed_by_autofix": len(ch),
        "with_match_data": sum(1 for r in ok if r["n_matches"]),
        "match_hits_before": S(ok, "matches", "before"), "match_hits_after": S(ok, "matches", "after"),
        "match_events_of_evaluated": sum(r["n_matches"] for r in ok),
        "rules_losing_matches": [r["rule"] for r in ok if r["after"]["matches"] < r["before"]["matches"]],
        "evasions_before": S(ok, "evasions", "before"), "evasions_after": S(ok, "evasions", "after"),
        "benign_fp_before": S(ok, "benign_fp", "before"), "benign_fp_after": S(ok, "benign_fp", "after"),
        "rules_with_new_fp": [r["rule"] for r in ok if r["after"]["benign_fp"] > r["before"]["benign_fp"]],
        "cross_fires_before": S(ok, "cross_fires", "before"), "cross_fires_after": S(ok, "cross_fires", "after"),
        "judge_mean_before": round(sum(r["judge_before"] for r in ok) / max(1, len(ok)), 1),
        "judge_mean_after": round(sum(r["judge_after"] for r in ok) / max(1, len(ok)), 1),
        "seconds": round(time.time() - t0),
    }
    out.write_text(json.dumps({"summary": summary, "rules": rows}, indent=1, ensure_ascii=False, default=str))
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
