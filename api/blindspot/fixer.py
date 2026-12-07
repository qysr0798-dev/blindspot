"""AutoFix: proposes a better version of a rule, proven better by re-running the Judge.

Every candidate change is tested against the same corpus; a change is kept only
if it does not lose baseline detection and does not add false positives. The
result is a *proposal* that a human must approve — nothing is applied here.
"""
from __future__ import annotations

import copy
import difflib
import re
import uuid

import yaml

from . import attack, judge, llm, sigma

PATH_FIELDS = {"Image", "ParentImage", "SourceImage", "TargetImage"}
FILTER_FIELDS = ["ParentImage", "SourceImage", "Image"]
FILTER_NAME = "filter_bs_auto"


def _basename(p: str) -> tuple[str, str]:
    sep = "\\" if "\\" in p else "/"
    return sep, re.split(r"[\\/]", p)[-1]


def _split_key(k: str) -> tuple[str, list[str]]:
    parts = str(k).split("|")
    return parts[0], [m for m in parts[1:] if m]


def _key(field: str, mods: list[str]) -> str:
    return "|".join([field, *mods])


def _as_list(v) -> list:
    return v if isinstance(v, list) else [v]


def _positive_groups(det: dict) -> list[tuple[str, int | None, dict]]:
    """(selection name, group index or None, mapping) for selections not used under 'not'."""
    cond = det.get("condition")
    cond = " or ".join(cond) if isinstance(cond, list) else str(cond)
    neg = sigma.condition_negated_names(cond)
    out = []
    for name, val in det.items():
        if name in sigma.RESERVED or name in neg:
            continue
        if isinstance(val, dict):
            out.append((name, None, val))
        elif isinstance(val, list) and val and all(isinstance(x, dict) for x in val):
            out.extend((name, i, g) for i, g in enumerate(val))
    return out


class _Run:
    def __init__(self, raw: dict, tenant_id: str | None = None):
        self.raw = raw
        self.tenant_id = tenant_id
        self.yaml = sigma.dump(raw)
        self.pr = sigma.parse(self.yaml)
        self.res = judge.evaluate(self.pr, tenant_id)
        if self.res["error"]:
            raise sigma.SigmaError(self.res["error"])
        self.report = judge.build_report(None, self.pr, self.res, self.yaml, use_llm=False)
        s = self.report["agents"]
        self.lab = s["labs"]["metrics"].get("lab_events_detected", 0)
        self.det = s["detection"]["metrics"].get("baseline_detected", 0)
        self.eva = s["evasion"]["metrics"].get("evasions_detected", 0)
        self.fp = s["noise"]["metrics"]["false_positives"]
        self.bleed = len(self.res["bleed"])
        self.overall = self.report["overall"]

    def key(self):
        return (self.det, self.lab, self.eva, -self.fp, -self.bleed, self.overall)


def _better(new: _Run, old: _Run) -> bool:
    """Never lose baseline detection, never add false positives, never widen into other attacks,
    never lower the Judge's overall score (a lab gain bought with specificity or quality is refused)."""
    return (new.det >= old.det and new.lab >= old.lab and new.fp <= old.fp and new.bleed <= old.bleed
            and set(new.res["out_of_scope"]) <= set(old.res["out_of_scope"])
            and new.overall >= old.overall and new.key() > old.key())


def _try(raw: dict, tenant_id: str | None) -> _Run | None:
    """Evaluate a candidate for exactly one tenant. The tenant is always passed explicitly:
    there is no module-level state, so concurrent AutoFix runs cannot see each other's data."""
    try:
        return _Run(raw, tenant_id)
    except Exception:
        return None


TOKEN_SPLIT = re.compile(r"[\s\"',;|&()<>=]+")
# Indicators of compromise are not behaviour: an IP, a host:port, a URL, a hash or an encoded blob
# changes with every intrusion, so a rule that learns one only remembers the lab it came from.
IOC = re.compile(r"(\d{1,3}\.){3}\d{1,3}|\[?[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,}\]?|https?://|^[0-9a-f]{16,}$|^[A-Za-z0-9+/]{20,}={0,2}$",
                 re.I)


def is_ioc(token: str) -> bool:
    return bool(IOC.search(token))


def learned_hints(det: dict, event: dict, benign_texts: dict[str, str]) -> list[tuple[str, str]]:
    """Candidate indicators learned from a missed real lab event: for each field the rule's
    positive selections already test, the event's value (file name for paths, distinctive
    tokens for command lines). Every candidate is still proven by the guards before use."""
    out: list[tuple[str, str]] = []
    for name, idx, g in _positive_groups(det):
        for k in g:
            f, mods = _split_key(k)
            if "all" in mods or "re" in mods or not isinstance(event.get(f), str):
                continue
            v = event[f]
            if mods == ["endswith"] and (f in PATH_FIELDS or re.search(r"[\\/]", v)):
                sep, b = _basename(v)
                if b:
                    out.append((k, sep + b))
            elif not mods and not is_ioc(v):
                out.append((k, v))
            elif "contains" in mods:
                toks = [t for t in TOKEN_SPLIT.split(v) if 4 <= len(t) <= 60 and not t.isdigit() and not is_ioc(t)]
                toks = [t for t in toks if t.lower() not in benign_texts.get(f, "")]
                toks.sort(key=lambda t: (not t.startswith(("-", "/")), -len(t)))
                out += [(k, t) for t in toks[:4]]
    seen, uniq = set(), []
    for h in out:
        if h not in seen:
            seen.add(h)
            uniq.append(h)
    return uniq[:8]


# ---------------------------------------------------------------- transformations

def t_drop_cased(det: dict) -> tuple[dict, str] | None:
    d = copy.deepcopy(det)
    changed = False
    for name, idx, g in _positive_groups(d):
        for k in list(g):
            f, mods = _split_key(k)
            if "cased" in mods:
                g[_key(f, [m for m in mods if m != "cased"])] = g.pop(k)
                changed = True
    return (d, "Removed case-sensitive matching (|cased): Windows command lines are case-insensitive.") if changed else None


def t_generalize_paths(det: dict) -> tuple[dict, str] | None:
    d = copy.deepcopy(det)
    changed = []
    for name, idx, g in _positive_groups(d):
        for k in list(g):
            f, mods = _split_key(k)
            if f not in PATH_FIELDS or (mods and mods != ["endswith"]):
                continue
            vals = _as_list(g[k])
            new_vals = []
            touched = False
            for v in vals:
                if isinstance(v, str) and len(re.findall(r"[\\/]", v)) >= 1 and not (mods and re.fullmatch(r"[\\/][^\\/]+", v)):
                    sep, b = _basename(v)
                    new_vals.append(sep + b)
                    touched = True
                elif not mods and isinstance(v, str) and re.search(r"\.(exe|dll|com)$", v, re.I):
                    new_vals.append("\\" + v)
                    touched = True
                else:
                    new_vals.append(v)
            if touched:
                del g[k]
                nk = _key(f, ["endswith"])
                merged = _as_list(g.get(nk, [])) + new_vals
                g[nk] = list(dict.fromkeys(merged))
                changed.append(f)
    if not changed:
        return None
    return d, f"Matched {', '.join(sorted(set(changed)))} by file name (|endswith) instead of full path, so copies in other folders (SysWOW64, PowerShell 7...) are caught."


def t_windash(det: dict) -> tuple[dict, str] | None:
    d = copy.deepcopy(det)
    changed = False
    for name, idx, g in _positive_groups(d):
        for k in list(g):
            f, mods = _split_key(k)
            if f != "CommandLine" or "windash" in mods or "re" in mods or not mods:
                continue
            vals = _as_list(g[k])
            if any(isinstance(v, str) and v[:1] in "-/" for v in vals):
                nv = [("-" + v[1:]) if isinstance(v, str) and v.startswith("/") else v for v in vals]
                del g[k]
                g[_key(f, mods + ["windash"])] = list(dict.fromkeys(nv))
                changed = True
    return (d, "Added |windash so '-flag' also matches '/flag' and Unicode dash variants.") if changed else None


def t_hint_append(det: dict, hint: tuple[str, str]) -> tuple[dict, str] | None:
    hf, hm = _split_key(hint[0])
    want = set(hm) - {"windash", "cased"}
    d = copy.deepcopy(det)
    for name, idx, g in _positive_groups(d):
        for k in list(g):
            f, mods = _split_key(k)
            if f != hf or "all" in mods or (set(mods) - {"windash", "cased"}) != want:
                continue
            vals = _as_list(g[k])
            if any(isinstance(v, str) and v.lower() == hint[1].lower() for v in vals):
                return None
            g[k] = vals + [hint[1]]
            return d, f"Added '{hint[1]}' to {k} in selection '{name}'."
    return None


def t_alt_group(det: dict, hint: tuple[str, str], event: dict) -> tuple[dict, str] | None:
    """Add an alternative group to a selection to cover a variant on a different binary / renamed binary."""
    hf, hm = _split_key(hint[0])
    d = copy.deepcopy(det)
    groups = _positive_groups(d)
    if not groups:
        return None
    name, idx, g = groups[0]
    alt = copy.deepcopy(g)
    img_keys = [k for k in alt if _split_key(k)[0] == "Image"]
    if hf == "OriginalFileName":
        if not img_keys:
            return None
        for k in img_keys:
            del alt[k]
        alt["OriginalFileName"] = hint[1]
        desc = f"Added an alternative match on OriginalFileName '{hint[1]}' to catch a renamed binary."
    else:
        if "Image" in event:
            for k in img_keys:
                del alt[k]
            sep, b = _basename(event["Image"])
            alt["Image|endswith"] = sep + b
        replaced = False
        for k in list(alt):
            if _split_key(k)[0] == hf and k != "Image|endswith":
                del alt[k]
                replaced = True
        alt[hint[0]] = hint[1]
        if not replaced and not img_keys:
            return None
        desc = f"Added an alternative group ({', '.join(f'{k}: {v}' for k, v in alt.items())}) for a variant using another tool."
    val = d[name]
    d[name] = [val, alt] if isinstance(val, dict) else val + [alt]
    return d, desc


def t_noise_filter(det: dict, run: _Run) -> tuple[dict, str] | None:
    fps = [ev for (ev, c, p), hit in zip(run.res["ben"], run.res["ben_hit"]) if hit]
    if not fps:
        return None
    mal_vals = {f: set() for f in FILTER_FIELDS}
    for ev, _, _ in run.res["mal"] + run.res["cross"]:
        for f in FILTER_FIELDS:
            if isinstance(ev.get(f), str):
                mal_vals[f].add(_basename(ev[f])[1].lower())
    # Never exclude a process the rule itself selects on: that silently deletes true positives
    # (found on the external AMIDES benchmark: net.exe excluded from a net.exe discovery rule).
    selected: set[str] = set()

    def _strings(x):
        if isinstance(x, str):
            yield x
        elif isinstance(x, dict):
            for v in x.values():
                yield from _strings(v)
        elif isinstance(x, list):
            for v in x:
                yield from _strings(v)
    for name, block in det.items():
        if name == "condition" or name == FILTER_NAME or str(name).lower().startswith("filter"):
            continue
        selected |= {_basename(v)[1].lower() for v in _strings(block)}
    best = None
    for f in FILTER_FIELDS:
        counts: dict[str, int] = {}
        for ev in fps:
            v = ev.get(f)
            if isinstance(v, str):
                b = _basename(v)[1]
                if (b.lower() not in mal_vals[f] and b.lower() not in selected
                        and b.lower() not in {"cmd.exe", "explorer.exe", "bash", "powershell.exe"}):
                    counts[b] = counts.get(b, 0) + 1
        for b, n in counts.items():
            if best is None or n > best[2]:
                best = (f, b, n, _basename(next(ev[f] for ev in fps if isinstance(ev.get(f), str)
                                                and _basename(ev[f])[1] == b))[0])
    if not best:
        return None
    f, b, n, sep = best
    d = copy.deepcopy(det)
    flt = d.get(FILTER_NAME)
    entry = {f"{f}|endswith": sep + b}
    if flt is None:
        d[FILTER_NAME] = [entry]
        cond = d["condition"]
        cond = " or ".join(f"({c})" for c in cond) if isinstance(cond, list) else cond
        d["condition"] = f"({cond}) and not {FILTER_NAME}"
    else:
        d[FILTER_NAME] = _as_list(flt) + [entry]
    return d, f"Excluded known-legitimate {f} '{b}' ({n} false positive(s) on the benign corpus). Review: this trusts the process name."


def _fix_metadata(raw: dict, pr: sigma.ParsedRule) -> tuple[dict, list[str]]:
    r = copy.deepcopy(raw)
    ch = []
    if not sigma.is_uuid(pr.rule_id):
        r["id"] = str(uuid.uuid4())
        ch.append("Assigned a UUID id.")
    if not r.get("status"):
        r["status"] = "test"
        ch.append("Set status: test.")
    names = [attack.CATALOG[t].name for t in pr.techniques if t in attack.CATALOG]
    if len(pr.description) < 20:
        r["description"] = f"Detects {', '.join(names) or pr.title}. Hardened and validated by BLINDSPOT against baseline, evasion and benign corpora."
        ch.append("Wrote a description.")
    if not pr.author:
        r["author"] = "BLINDSPOT AutoFix"
        ch.append("Set author.")
    tags = list(r.get("tags") or [])
    for t in pr.techniques:
        if t in attack.CATALOG:
            tt = "attack." + attack.CATALOG[t].tactic
            if tt not in [str(x).lower() for x in tags]:
                tags.insert(0, tt)
                ch.append(f"Added tactic tag {tt}.")
    if tags != list(r.get("tags") or []):
        r["tags"] = list(dict.fromkeys(tags))
    if not pr.falsepositives:
        r["falsepositives"] = ["Legitimate administrative or vendor activity — confirm before suppressing"]
        ch.append("Documented falsepositives.")
    if r.get("level") not in judge.LEVELS:
        r["level"] = "medium"
        ch.append("Set a valid level.")
    return r, ch


def _llm_candidate(tenant_id: str, run: _Run) -> dict | None:
    missed = run.report["missed"][:8]
    prompt = ("Improve this Sigma rule. It misses these malicious events:\n"
              + "\n".join(f"- {m['variant']}: {m['event']}" for m in missed)
              + "\nand fires on these benign events:\n"
              + "\n".join(f"- {e}" for e in run.report["false_positives"][:6])
              + f"\n\nRULE:\n{run.yaml}\nReturn ONLY the complete improved Sigma YAML, no prose, no code fences.")
    try:
        text = llm.complete(tenant_id, "You are an expert Sigma detection engineer. Output valid Sigma YAML only.", prompt, 1500)
    except llm.LLMUnavailable:
        return None
    text = re.sub(r"^```(?:ya?ml)?|```$", "", text.strip(), flags=re.M).strip()
    try:
        raw = yaml.safe_load(text)
        sigma.parse(text)
        return raw if isinstance(raw, dict) else None
    except Exception:
        return None


def propose(tenant_id: str | None, yaml_text: str, use_llm: bool = True) -> dict:
    pr = sigma.parse(yaml_text)
    start = _Run(pr.raw, tenant_id)
    best = start
    changes: list[str] = []

    def accept(cand: tuple[dict, str] | None, allow_fp_then_filter: bool = False) -> bool:
        nonlocal best
        if not cand:
            return False
        det, desc = cand
        run = _try(sigma.with_detection(best.raw, det), tenant_id)
        if run is None:
            return False
        extra = []
        if allow_fp_then_filter and run.fp > best.fp and run.eva > best.eva and run.bleed <= best.bleed:
            for _ in range(5):
                f = t_noise_filter(run.raw["detection"], run)
                if not f:
                    break
                nxt = _try(sigma.with_detection(run.raw, f[0]), tenant_id)
                if nxt is None or nxt.det < run.det or nxt.eva < run.eva or nxt.fp >= run.fp:
                    break
                run = nxt
                extra.append(f[1])
        if _better(run, best):
            best = run
            changes.append(desc)
            changes.extend(extra)
            return True
        return False

    for t in (t_drop_cased, t_generalize_paths, t_windash):
        accept(t(best.raw["detection"]))
    # evasion knowledge base hints
    for _ in range(2):
        for m in list(best.report["missed"]):
            for h in m["hints"]:
                hint = (h[0], h[1])
                if not accept(t_hint_append(best.raw["detection"], hint), allow_fp_then_filter=True):
                    accept(t_alt_group(best.raw["detection"], hint, m["event"]), allow_fp_then_filter=True)
    # learn from missed real lab events (train split only)
    lab_missed = [m for m in best.report["missed"] if m["kind"] == "lab"]
    if lab_missed:
        btexts: dict[str, str] = {}
        for ev, _, _ in best.res["ben"]:
            for f, v in ev.items():
                if isinstance(v, str):
                    btexts[f] = btexts.get(f, "") + "\n" + v.lower()
        for m in lab_missed[:20]:
            full = next((ev for ev, v, t in best.res["mal"] if v.name == m["variant"]), None)
            if not full:
                continue
            for hint in learned_hints(best.raw["detection"], full, btexts):
                if accept(t_hint_append(best.raw["detection"], hint), allow_fp_then_filter=True):
                    break
    # remaining noise
    for _ in range(6):
        if not accept(t_noise_filter(best.raw["detection"], best)):
            break
    # metadata hygiene
    raw2, meta_changes = _fix_metadata(best.raw, best.pr)
    if meta_changes:
        run = _try(raw2, tenant_id)
        if run and run.det >= best.det and run.fp <= best.fp and run.eva >= best.eva and run.bleed <= best.bleed:
            best = run
            changes.extend(meta_changes)
    # optional LLM rewrite, accepted only if measurably better
    if use_llm and tenant_id:
        cand = _llm_candidate(tenant_id, best)
        if cand:
            run = _try(cand, tenant_id)
            if run and _better(run, best):
                best = run
                changes.append("Applied an LLM-proposed rewrite (validated against the full corpus).")

    proposed = best.yaml
    diff = "".join(difflib.unified_diff(start.yaml.splitlines(True), proposed.splitlines(True), "current", "proposed"))
    return {
        "improved": best is not start,
        "changes": changes,
        "original_yaml": start.yaml,
        "proposed_yaml": proposed,
        "diff": diff,
        "before": {"overall": start.overall, "verdict": start.report["verdict"], **start.report["summary"]},
        "after": {"overall": best.overall, "verdict": best.report["verdict"], **best.report["summary"]},
        "remaining_gaps": [f"{m['technique']} — {m['variant']}" for m in best.report["missed"]],
        "after_report": best.report,
    }
