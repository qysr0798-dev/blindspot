#!/usr/bin/env python3
"""BLINDSPOT range: a local cyber range that BLINDSPOT practises on.

Two isolated containers (target core-mme-02 and attacker kali-red) run real attacks; a
kernel-level sensor (strace) records every program started; the events become labs
(train / hidden test) and live alerts in BLINDSPOT; BLINDSPOT measures, triages, proposes
fixes (with your LLM if you configure one), and YOU approve every change as Tier-2.

  python3 range/range.py check
  python3 range/range.py llm --provider deepseek --key sk-...      (optional; any provider BLINDSPOT supports)
  python3 range/range.py rules                                      (import the SigmaHQ Linux rule set)
  python3 range/range.py rules --set gapfill                        (after the 10 days: rules written for the blind spots)
  python3 range/range.py day 1          (one day of the curriculum; days 1..10)
  python3 range/range.py all            (days 1..10 in a row)
  python3 range/range.py report         (HTML + JSON report of the whole run)

Options: --url http://127.0.0.1:8000  --password ...  --approve ask|all|none
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scenarios as S  # noqa: E402
import sensor  # noqa: E402

TENANT = "telecom-demo"
HOST = "core-mme-02"
OUT = HERE / ".runs"
COMPOSE = ["docker", "compose", "-f", str(HERE / "docker-compose.yml")]
TRACE = "strace -f -qq -tt -s 4096 -e trace=execve,clone,clone3,fork,vfork -o /tmp/bs.trace bash -s"


# ----------------------------------------------------------------------------- API client
class API:
    def __init__(self, url: str, password: str):
        self.url, self.password, self.tokens = url.rstrip("/"), password, {}

    def _req(self, method: str, path: str, user: str, body=None, raw: str | None = None, timeout=600, soft=False):
        if user not in self.tokens:
            self.tokens[user] = self._login(user)
        data, headers = None, {"Authorization": f"Bearer {self.tokens[user]}"}
        if raw is not None:
            data, headers["Content-Type"] = raw.encode(), "text/plain"
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            if e.code == 429:
                time.sleep(2)
                return self._req(method, path, user, body, raw, timeout, soft)
            if soft and e.code in (400, 409):
                print(f"    ({e.read()[:160].decode(errors='replace')})")
                return None
            raise SystemExit(f"API {method} {path} -> {e.code}: {e.read()[:300].decode(errors='replace')}")

    def _login(self, user: str) -> str:
        body = json.dumps({"tenant": TENANT, "username": user, "password": self.password}).encode()
        req = urllib.request.Request(self.url + "/api/auth/login", data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read())["token"]
        except urllib.error.URLError as e:
            raise SystemExit(f"cannot sign in as {user} at {self.url}: {e}. Is BLINDSPOT running (range/start.sh)?")

    def get(self, path, user="engineer"):
        return self._req("GET", path, user)

    def post(self, path, body=None, user="engineer", raw=None, soft=False):
        return self._req("POST", path, user, body if body is not None else ({} if raw is None else None), raw, soft=soft)

    def put(self, path, body, user="muhammad"):
        return self._req("PUT", path, user, body)


# ----------------------------------------------------------------------------- lab machines
def sh(args: list[str], stdin: str | None = None, timeout=60) -> str:
    r = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
    return r.stdout


def in_target(cmd: str, user="root", timeout=60, stdin=None) -> str:
    return sh(COMPOSE + ["exec", "-T", "-u", user, "target", "bash", "-c", cmd], stdin=stdin, timeout=timeout)


def run_traced(script: str, user="root") -> list[dict]:
    """Run `script` in the target under the sensor; return its process-creation events."""
    in_target("rm -f /tmp/bs.trace", user="root")
    in_target(f"timeout -s KILL 25 {TRACE}", user=user, timeout=60, stdin=script + "\n")
    trace = in_target("cat /tmp/bs.trace; rm -f /tmp/bs.trace", user="root")
    return sensor.parse(trace, host=HOST, user=user, day=sensor.today())


def label(events: list[dict], key: str | None, technique: str) -> list[dict]:
    out = []
    for e in events:
        if e.pop("_root", False):
            continue  # the tracer's own `bash -s`
        if key and re.search(key, e["CommandLine"]):
            out.append({**e, "_label": "malicious", "_technique": technique})
    return out


def run_variant(tech: str, v: dict) -> list[dict]:
    if v.get("setup"):
        in_target(v["setup"])
    evs = label(run_traced(v["cmd"], v.get("user", "root")), v.get("key"), tech)
    in_target("pkill -9 -f 4444 2>/dev/null; rm -f /tmp/f; true")  # any shell still open after the run
    if v.get("cleanup"):
        in_target(v["cleanup"] + " 2>/dev/null || true")
    return evs


def run_spray(v: dict) -> list[dict]:
    since = in_target("date -u +%Y-%m-%dT%H:%M:%S").strip()
    for u in v["users"]:
        sh(COMPOSE + ["exec", "-T", "attacker", "sh", "-c",
                      f"sshpass -p {shlex.quote(v['password'])} ssh -o StrictHostKeyChecking=no -o ConnectTimeout=4 "
                      f"-o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 {u}@10.66.0.10 true 2>/dev/null"],
           timeout=30)
    time.sleep(1)
    log = in_target("cat /var/log/auth.log")
    evs = sensor.auth_events(log, host=HOST, since=since)
    out = []
    for e in evs:
        bad = re.search(r"Failed password|authentication failure|Invalid user", e["message"])
        if bad:
            out.append({**e, "_label": "malicious", "_technique": "T1110.003"})
        elif "Accepted password" in e["message"]:
            out.append({**e, "_label": "malicious", "_technique": "T1078"})  # the sprayed password worked
    return out


def benign() -> list[dict]:
    evs = run_traced("\n".join(S.BENIGN), user="noc")
    return [{**e, "_label": "benign"} for e in evs if not e.pop("_root", False)]


# ----------------------------------------------------------------------------- one day
_PRODUCT: dict[str, str] = {}


def product_of(api: API, rule_id: str) -> str:
    if rule_id not in _PRODUCT:
        y = api.get(f"/api/rules/{urllib.parse.quote(rule_id)}").get("yaml", "")
        m = re.search(r"product:\s*([\w-]+)", y)
        _PRODUCT[rule_id] = m.group(1).lower() if m else ""
    return _PRODUCT[rule_id]


def responsible_rules(api: API, rules: list[dict], tech: str) -> list[dict]:
    """Active Linux rules mapped to the technique (or its parent technique)."""
    parent = tech.split(".")[0]
    mapped = [r for r in rules if r.get("status") == "active" and
              any(t == tech or (t == parent and "." not in t) for t in r.get("techniques", []))]
    return [r for r in mapped if product_of(api, r["id"]) in ("linux", "")]


def upload_lab(api: API, name: str, tech: str, day: int, split: str, events: list[dict]) -> dict | None:
    if not any(e.get("_label") == "malicious" for e in events):
        print(f"    ! {name}: the sensor saw no program for this attack (built-in only); nothing to upload")
        return None
    q = urllib.parse.urlencode({"name": name, "technique": tech, "day": day, "split": split, "label": "mixed"})
    nd = "\n".join(json.dumps(e) for e in events)
    res = api.post(f"/api/labs/raw?{q}", raw=nd)
    print(f"    {split:5}  {res['detected']}/{res['malicious']} detected  ({res['detection_pct']}%)"
          f"   false positives {res['false_positives']}" + (f"   caught by: {', '.join(res['caught_by'][:3])}" if res['caught_by'] else ""))
    return res


def approve_pending(api: API, mode: str) -> int:
    pend = [a for a in api.get("/api/approvals?status=pending", user="t2") if a.get("kind") == "rule_fix"]
    done = 0
    for a in pend:
        p = a.get("payload") or {}
        print(f"\n  ── approval #{a['id']}: {a.get('title') or p.get('rule_title', '')}")
        b, f = p.get("before") or {}, p.get("after") or {}
        if b or f:
            print(f"     score {b.get('overall', '?')} ({b.get('verdict', '?')})  →  {f.get('overall', '?')} ({f.get('verdict', '?')})")
        for c in (p.get("changes") or [])[:8]:
            print(f"     • {c}")
        if mode == "none":
            continue
        ans = "y" if mode == "all" else input("     approve as Tier-2? [y/N/d=show diff] ").strip().lower()
        if ans == "d":
            print(p.get("diff", "")[:4000])
            ans = input("     approve? [y/N] ").strip().lower()
        if ans == "y":
            api.post(f"/api/approvals/{a['id']}/decide", {"decision": "approve", "note": "range: approved by the human Tier-2"}, user="t2")
            done += 1
            print("     approved")
        else:
            api.post(f"/api/approvals/{a['id']}/decide", {"decision": "reject", "note": "range: rejected by the human Tier-2"}, user="t2")
            print("     rejected")
    return done


def run_day(api: API, day: int, approve: str) -> dict:
    print(f"\n════════ Day {day} ════════")
    OUT.mkdir(exist_ok=True)
    rec = {"day": day, "labs": [], "alerts": 0, "fixes_proposed": [], "approved": 0, "blind": []}
    techs = S.CURRICULUM.get(day, [])
    ben = benign() if techs else []
    live: list[dict] = list(ben)
    for tech in techs:
        if tech == "chain":
            print("  full intrusion chain on core-mme-02 (test only, never trained on)")
            evs: list[dict] = []
            for t, v in S.CHAIN:
                evs += run_spray(v["spray"]) if "spray" in v else run_variant(t, v)
            res = upload_lab(api, f"D{day} Intrusion chain on {HOST}", "T1059.004", day, "test", evs + ben)
            rec["labs"].append({"technique": "chain", "split": "test", **(res or {})})
            live += evs
            continue
        meta = S.TECHNIQUES[tech]
        print(f"  {tech}  {meta['name']}")
        by_split: dict[str, list] = {"train": [], "test": []}
        for i, v in enumerate(meta["variants"], start=1):
            evs = run_spray(v) if meta.get("spray") else run_variant(tech, v)
            by_split[S.split_of(i)] += evs
        for split in ("train", "test"):
            res = upload_lab(api, f"D{day} {tech} {meta['name']} ({split})", tech, day, split, by_split[split] + ben)
            if res:
                rec["labs"].append({"technique": tech, "split": split, **res})
            live += by_split[split]
    # live feed: the same events reach the Tier-1 agents as alerts
    if live:
        clean = [{k: v for k, v in e.items() if not k.startswith("_")} for e in live]
        r = api.post("/api/ingest", {"events": clean})
        rec["alerts"] = r.get("alerts", 0)
        print(f"\n  live feed: {r.get('events', len(clean))} events → {r.get('alerts', 0)} alerts, {r.get('escalated', 0)} escalated to Tier-2")
    # learn: AutoFix every rule responsible for a technique whose TRAIN lab had misses
    rules = api.get("/api/rules")
    for lab in rec["labs"]:
        if lab.get("split") != "train" or lab.get("technique") == "chain":
            continue
        tech = lab["technique"]
        owners = responsible_rules(api, rules, tech)
        if not owners:
            rec["blind"].append(tech)
            print(f"  BLIND SPOT {tech}: no active Linux rule is mapped to this technique (write or import one)")
            continue
        if lab["detected"] >= lab["malicious"]:
            continue
        for r in owners:
            res = api.post(f"/api/rules/{urllib.parse.quote(r['id'])}/fix", soft=True)
            if res is None:
                continue
            kept = bool(res.get("approval_id"))
            rec["fixes_proposed"].append({"rule": r["title"], "proposed": kept, "changes": res.get("changes", []),
                                          "before": (res.get("before") or {}).get("overall"), "after": (res.get("after") or {}).get("overall")})
            print(f"  AutoFix  {r['title'][:60]:60}  {'proposal sent to Tier-2' if kept else 'no proven improvement'}")
    rec["approved"] = approve_pending(api, approve)
    prog = api.post("/api/labs/solve-all", {}, user="engineer")
    rec["progress"] = prog
    tr, te = prog.get("overall", {}).get("train", {}), prog.get("overall", {}).get("test", {})
    print(f"\n  all labs re-solved   train {tr.get('pct', '?')}%   hidden test {te.get('pct', '?')}%")
    (OUT / f"day{day:02d}.json").write_text(json.dumps(rec, indent=2, ensure_ascii=False))
    return rec


# ----------------------------------------------------------------------------- report
def report(api: API) -> Path:
    labs = api.get("/api/labs")
    prog = api.get("/api/labs/progress")
    rules = api.get("/api/rules")
    dash = api.get("/api/dashboard")
    days = [json.loads(p.read_text()) for p in sorted(OUT.glob("day*.json"))]
    rows = []
    for lab in sorted(labs, key=lambda x: (x.get("day", 0), x.get("split", ""), x.get("name", ""))):
        r = lab.get("results") or {}
        first = (r.get("first") or {}).get("detection_pct", "")
        rows.append((lab.get("day"), lab.get("name"), lab.get("split"), first, r.get("detection_pct", ""), r.get("false_positives", "")))
    data = {"generated": time.strftime("%Y-%m-%d %H:%M"), "progress": prog, "labs": rows,
            "rules": [(r["title"], r.get("verdict"), r.get("overall"), r.get("version")) for r in rules],
            "days": days, "dashboard": {k: dash.get(k) for k in ("mean_score", "blind_spots", "alerts_open") if k in dash}}
    (OUT / "report.json").write_text(json.dumps(data, indent=2, ensure_ascii=False))
    td = lambda v: f"<td>{v}</td>"  # noqa: E731
    html = ["<!doctype html><meta charset=utf-8><title>BLINDSPOT range report</title>",
            "<style>body{font:15px/1.5 system-ui;margin:32px;max-width:1000px}table{border-collapse:collapse;width:100%}"
            "td,th{border-bottom:1px solid #ccc;padding:6px 8px;text-align:left}th{background:#eef}</style>",
            f"<h1>BLINDSPOT range report</h1><p>{data['generated']} · host {HOST}</p>",
            f"<p><b>Train</b> {prog['overall']['train']['pct']}% · <b>Hidden test</b> {prog['overall']['test']['pct']}%</p>",
            "<h2>Labs (first solve → now)</h2><table><tr><th>Day</th><th>Lab</th><th>Split</th><th>First %</th><th>Now %</th><th>FP</th></tr>"]
    html += ["<tr>" + "".join(td(x) for x in r) + "</tr>" for r in rows]
    html += ["</table><h2>Rules</h2><table><tr><th>Rule</th><th>Verdict</th><th>Score</th><th>Version</th></tr>"]
    html += ["<tr>" + "".join(td(x) for x in r) + "</tr>" for r in data["rules"]]
    blind = sorted({b for d in days for b in d.get("blind", [])})
    html += ["</table>", f"<h2>Blind spots found</h2><p>{', '.join(blind) or 'none'}</p>"]
    p = OUT / "report.html"
    p.write_text("\n".join(html))
    return p


# ----------------------------------------------------------------------------- commands
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["check", "llm", "rules", "day", "all", "report"])
    ap.add_argument("n", nargs="?", type=int)
    ap.add_argument("--url", default=os.environ.get("BS_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--password", default=os.environ.get("BS_PASSWORD", "BlindspotLab1!"))
    ap.add_argument("--approve", choices=["ask", "all", "none"], default="ask",
                    help="ask: you decide each fix (default) · all: you approve everything this run · none: leave them pending")
    ap.add_argument("--provider"), ap.add_argument("--key"), ap.add_argument("--model", default="")
    ap.add_argument("--base-url", default="")
    ap.add_argument("--set", default="sigmahq", help="rule folder under range/rules to import (sigmahq, gapfill, or your own)")
    a = ap.parse_args()
    api = API(a.url, a.password)

    if a.cmd == "check":
        print("BLINDSPOT:", api.get("/api/auth/me").get("display_name"))
        print(sh(COMPOSE + ["ps", "--format", "{{.Service}}  {{.Status}}"]).strip() or "lab machines are not running: docker compose up -d")
        print("target sees:", in_target("hostname; whoami").split())
    elif a.cmd == "llm":
        prov = a.provider or os.environ.get("BS_LLM_PROVIDER")
        key = a.key or os.environ.get("BS_LLM_KEY")
        if not prov:
            raise SystemExit("give --provider (deepseek, mimo, openai, anthropic, gemini, ollama) and --key")
        r = api.put("/api/settings/llm", {"provider": prov, "model": a.model, "base_url": a.base_url, "api_key": key})
        print("LLM set:", r)
    elif a.cmd == "rules":
        have = {r["title"] for r in api.get("/api/rules")}
        for f in sorted((HERE / "rules" / a.set).glob("*.yml")):
            text = f.read_text()
            title = re.search(r"^title:\s*(.+)$", text, re.M).group(1).strip()
            if title in have:
                continue
            r = api.post("/api/rules", {"yaml": text})
            rep = r.get("report") or {}
            print(f"  + {title[:60]:60} {rep.get('verdict', r.get('verdict', '')) or ''}")
        print("rule set ready:", len(api.get("/api/rules")), "rules")
        if a.set != "sigmahq":
            prog = api.post("/api/labs/solve-all", {}, user="engineer")["overall"]
            print(f"all labs re-solved   train {prog['train']['pct']}%   hidden test {prog['test']['pct']}%")
    elif a.cmd == "day":
        if not a.n or a.n not in S.CURRICULUM:
            raise SystemExit("day 1..10")
        run_day(api, a.n, a.approve)
    elif a.cmd == "all":
        for d in S.CURRICULUM:
            run_day(api, d, a.approve)
        print("\nreport:", report(api))
    elif a.cmd == "report":
        print("report:", report(api))


if __name__ == "__main__":
    main()
