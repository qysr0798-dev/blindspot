"""Sigma rule parsing and normalization into the engine's JSON form."""
from __future__ import annotations

import copy
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

import yaml

TECH_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
TACTIC_TAGS = {
    "attack.initial_access", "attack.execution", "attack.persistence", "attack.privilege_escalation",
    "attack.defense_evasion", "attack.credential_access", "attack.discovery", "attack.lateral_movement",
    "attack.collection", "attack.command_and_control", "attack.exfiltration", "attack.impact",
}
RESERVED = {"condition", "timeframe"}
LOGSOURCE_SEL = "_logsource"

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS_OP = "Microsoft-Windows-PowerShell/Operational"
PS_CLASSIC = "Windows PowerShell"
# Windows logsource → (channel, event ids) alternatives (Sysmon / Security conventions used by Sigma backends)
WIN_CATEGORY: dict[str, list[tuple[str, list[int]]]] = {
    "process_creation": [(SYSMON, [1]), ("Security", [4688])],
    "process_access": [(SYSMON, [10])], "process_termination": [(SYSMON, [5])],
    "registry_set": [(SYSMON, [13])], "registry_add": [(SYSMON, [12])], "registry_delete": [(SYSMON, [12])],
    "registry_rename": [(SYSMON, [14])], "registry_event": [(SYSMON, [12, 13, 14])],
    "file_event": [(SYSMON, [11])], "file_delete": [(SYSMON, [23, 26])], "file_change": [(SYSMON, [2])],
    "file_executable_detected": [(SYSMON, [29])], "file_block_executable": [(SYSMON, [27])],
    "file_block_shredding": [(SYSMON, [28])], "create_stream_hash": [(SYSMON, [15])],
    "network_connection": [(SYSMON, [3])], "dns_query": [(SYSMON, [22])], "image_load": [(SYSMON, [7])],
    "driver_load": [(SYSMON, [6])], "create_remote_thread": [(SYSMON, [8])], "raw_access_thread": [(SYSMON, [9])],
    "pipe_created": [(SYSMON, [17, 18])], "wmi_event": [(SYSMON, [19, 20, 21])],
    "sysmon_status": [(SYSMON, [4, 16])], "sysmon_error": [(SYSMON, [255])], "process_tampering": [(SYSMON, [25])],
    "clipboard_capture": [(SYSMON, [24])],
    "ps_script": [(PS_OP, [4104])], "ps_module": [(PS_OP, [4103])],
    "ps_classic_start": [(PS_CLASSIC, [400])], "ps_classic_provider_start": [(PS_CLASSIC, [600])],
    "ps_classic_script": [(PS_CLASSIC, [800])],
}
WIN_SERVICE: dict[str, str] = {
    "security": "Security", "system": "System", "application": "Application", "sysmon": SYSMON,
    "powershell": PS_OP, "powershell-classic": PS_CLASSIC,
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "wmi": "Microsoft-Windows-WMI-Activity/Operational",
    "windefend": "Microsoft-Windows-Windows Defender/Operational",
    "bits-client": "Microsoft-Windows-Bits-Client/Operational",
    "codeintegrity-operational": "Microsoft-Windows-CodeIntegrity/Operational",
    "firewall-as": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "ntlm": "Microsoft-Windows-NTLM/Operational", "openssh": "OpenSSH/Operational",
    "terminalservices-localsessionmanager": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "printservice-admin": "Microsoft-Windows-PrintService/Admin",
    "printservice-operational": "Microsoft-Windows-PrintService/Operational",
    "smbclient-security": "Microsoft-Windows-SmbClient/Security", "dns-server": "DNS Server",
    "shell-core": "Microsoft-Windows-Shell-Core/Operational", "capi2": "Microsoft-Windows-CAPI2/Operational",
    "appxdeployment-server": "Microsoft-Windows-AppXDeploymentServer/Operational",
    "lsa-server": "Microsoft-Windows-LSA/Operational", "msexchange-management": "MSExchange Management",
}


def logsource_selection(logsource: dict) -> dict | None:
    """Implicit selection binding a rule to its event source.
    Windows: Channel + EventID per Sigma convention. Other products: never Windows-channel events.
    Events may carry `_product` (set at ingestion) to bind precisely. Events with neither
    Channel nor `_product` (custom or pre-filtered feeds) pass, so the filter never hides data."""
    prod = str(logsource.get("product") or "").lower()
    cat = str(logsource.get("category") or "").lower()
    svc = str(logsource.get("service") or "").lower()
    untagged = [{"field": "Channel", "mods": ["exists"], "values": ["false"]},
                {"field": "_product", "mods": ["exists"], "values": ["false"]}]
    if not prod and not cat and not svc:
        return None
    if prod != "windows":
        tag = prod or cat or svc
        return {"groups": [untagged, [{"field": "_product", "mods": [], "values": [tag]}]]}
    groups: list[list[dict]] = []
    if cat in WIN_CATEGORY:
        for chan, ids in WIN_CATEGORY[cat]:
            groups.append([{"field": "Channel", "mods": [], "values": [chan]},
                           {"field": "EventID", "mods": [], "values": [str(i) for i in ids]}])
    elif svc in WIN_SERVICE:
        groups.append([{"field": "Channel", "mods": [], "values": [WIN_SERVICE[svc]]}])
    else:
        groups.append([{"field": "Channel", "mods": ["exists"], "values": ["true"]}])
        groups.append([{"field": "_product", "mods": [], "values": ["windows"]}])
    groups.append(untagged)
    return {"groups": groups}


class SigmaError(ValueError):
    pass


@dataclass
class ParsedRule:
    raw: dict
    title: str
    rule_id: str
    level: str
    status: str
    description: str
    author: str
    tags: list[str]
    techniques: list[str]
    tactics: list[str]
    logsource: dict
    falsepositives: list[str]
    detection: dict
    normalized: dict = field(default_factory=dict)

    @property
    def category(self) -> str:
        return str(self.logsource.get("category") or "")


def _scalar(v: Any) -> str | None:
    if v is None:
        return None
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float, str)):
        return str(v)
    raise SigmaError(f"unsupported value type: {type(v).__name__}")


def _fields(name: str, d: dict) -> list[dict]:
    out = []
    if not d:
        raise SigmaError(f"selection '{name}' is empty")
    for key, val in d.items():
        parts = str(key).split("|")
        fld, mods = parts[0], [m for m in parts[1:] if m]
        if not fld:
            raise SigmaError(f"selection '{name}' has an empty field name")
        vals = val if isinstance(val, list) else [val]
        if not vals:
            raise SigmaError(f"field '{key}' in '{name}' has no values")
        out.append({"field": fld, "mods": mods, "values": [_scalar(x) for x in vals]})
    return out


def normalize_detection(det: dict, logsource: dict | None = None) -> dict:
    if not isinstance(det, dict):
        raise SigmaError("detection must be a mapping")
    cond = det.get("condition")
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    if not isinstance(cond, str) or not cond.strip():
        raise SigmaError("detection.condition is missing")
    sels: dict[str, dict] = {}
    for name, val in det.items():
        if name in RESERVED:
            continue
        if isinstance(val, dict) and val and all(str(k).startswith("|") for k in val):
            # keyword selection with modifiers, e.g.  keywords: {'|all': [a, b]}
            kws, mods = [], []
            for k, v in val.items():
                mods += [m for m in str(k).split("|") if m]
                kws += [str(x) for x in (v if isinstance(v, list) else [v])]
            sels[name] = {"keywords": kws, "kw_mods": mods}
        elif isinstance(val, dict):
            sels[name] = {"groups": [_fields(name, val)]}
        elif isinstance(val, list) and val and all(isinstance(x, dict) for x in val):
            sels[name] = {"groups": [_fields(name, x) for x in val]}
        elif isinstance(val, list) and val and all(not isinstance(x, (dict, list)) for x in val):
            sels[name] = {"keywords": [str(x) for x in val]}
        elif isinstance(val, (str, int)):
            sels[name] = {"keywords": [str(val)]}
        else:
            raise SigmaError(f"selection '{name}' has an unsupported shape")
    if not sels:
        raise SigmaError("detection has no selections")
    ls = logsource_selection(logsource or {})
    if ls:
        sels[LOGSOURCE_SEL] = ls
        cond = f"({cond}) and {LOGSOURCE_SEL}"
    return {"selections": sels, "condition": cond}


def parse(text: str) -> ParsedRule:
    if not text or len(text) > 3_000_000:
        raise SigmaError("rule text is empty or too large")
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise SigmaError(f"YAML error: {e}") from e
    if not isinstance(raw, dict):
        raise SigmaError("rule must be a YAML mapping")
    if "detection" not in raw:
        raise SigmaError("rule has no 'detection' section")
    title = str(raw.get("title") or "").strip()
    if not title:
        raise SigmaError("rule has no title")
    tags = [str(t).lower() for t in (raw.get("tags") or []) if t is not None]
    techniques = sorted({m.group(1).upper() for t in tags if (m := TECH_RE.match(t))})
    tactics = sorted({t.split(".", 1)[1] for t in tags if t in TACTIC_TAGS})
    logsource = raw.get("logsource") or {}
    if not isinstance(logsource, dict):
        raise SigmaError("logsource must be a mapping")
    fps = raw.get("falsepositives") or []
    if isinstance(fps, str):
        fps = [fps]
    pr = ParsedRule(
        raw=raw, title=title, rule_id=str(raw.get("id") or ""), level=str(raw.get("level") or "medium").lower(),
        status=str(raw.get("status") or "experimental"), description=str(raw.get("description") or ""),
        author=str(raw.get("author") or ""), tags=tags, techniques=techniques, tactics=tactics,
        logsource=logsource, falsepositives=[str(x) for x in fps], detection=raw["detection"],
    )
    pr.normalized = normalize_detection(pr.detection, logsource)
    return pr


def dump(raw: dict) -> str:
    return yaml.safe_dump(raw, sort_keys=False, allow_unicode=True, width=200)


def with_detection(raw: dict, detection: dict) -> dict:
    new = copy.deepcopy(raw)
    new["detection"] = detection
    return new


def ensure_id(raw: dict) -> dict:
    if not raw.get("id"):
        raw = copy.deepcopy(raw)
        raw["id"] = str(uuid.uuid4())
    return raw


def is_uuid(s: str) -> bool:
    try:
        uuid.UUID(str(s))
        return True
    except ValueError:
        return False


def condition_negated_names(cond: str) -> set[str]:
    """Selection names that appear right after 'not' (filters)."""
    toks = re.findall(r"\(|\)|[^\s()]+", cond)
    out = set()
    for i, t in enumerate(toks[:-1]):
        if t.lower() == "not" and toks[i + 1] not in ("(", ")"):
            out.add(toks[i + 1])
    return out
