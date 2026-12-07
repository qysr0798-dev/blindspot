"""Event normalization: turns raw Windows event JSON (evtx dumps, Winlogbeat-style
`Event.System` / `Event.EventData`) into the flat Sigma field names the engine uses.
Already-flat events pass through unchanged."""
from __future__ import annotations

from typing import Any


def _text(v: Any) -> Any:
    if isinstance(v, dict):
        if "#text" in v:
            return v["#text"]
        if "Value" in v:
            return v["Value"]
    return v


def _flatten_data(d: Any, out: dict) -> None:
    if isinstance(d, dict):
        if "Data" in d and isinstance(d["Data"], list):  # <Data Name="x">v</Data> list form
            for item in d["Data"]:
                if isinstance(item, dict):
                    name = (item.get("#attributes") or {}).get("Name") or item.get("Name")
                    if name:
                        out.setdefault(name, _text(item.get("#text", item.get("Value"))))
            return
        for k, v in d.items():
            if k == "#attributes":
                continue
            if isinstance(v, dict) and "#text" not in v:
                _flatten_data(v, out)
            else:
                out.setdefault(k, _text(v))


def _from_winlogbeat(e: dict) -> dict:
    w = e["winlog"]
    out: dict[str, Any] = {}
    eid = w.get("event_id") or (e.get("event") or {}).get("code")
    try:
        out["EventID"] = int(eid)
    except (TypeError, ValueError):
        out["EventID"] = eid
    out["Channel"] = w.get("channel")
    out["Computer"] = w.get("computer_name") or (e.get("host") or {}).get("name")
    if w.get("provider_name"):
        out["Provider_Name"] = w["provider_name"]
    for k, v in (w.get("event_data") or {}).items():
        out.setdefault(k, v)
    for k, v in (w.get("user_data") or {}).items():
        out.setdefault(k, v)
    if e.get("@timestamp"):
        out["TimeCreated"] = e["@timestamp"]
    return {k: v for k, v in out.items() if v is not None}


def normalize_event(e: dict) -> dict:
    if isinstance(e.get("winlog"), dict):
        return _alias(_from_winlogbeat(e))
    ev = e.get("Event") if isinstance(e.get("Event"), dict) else None
    if ev is None or "System" not in ev:
        return e
    sysd = ev.get("System") or {}
    out: dict[str, Any] = {}
    eid = _text(sysd.get("EventID"))
    try:
        out["EventID"] = int(eid)
    except (TypeError, ValueError):
        out["EventID"] = eid
    out["Channel"] = sysd.get("Channel")
    out["Computer"] = sysd.get("Computer")
    prov = (sysd.get("Provider") or {}).get("#attributes") or sysd.get("Provider") or {}
    if isinstance(prov, dict) and prov.get("Name"):
        out["Provider_Name"] = prov["Name"]
    for k in ("Level", "Task", "Opcode", "Keywords", "EventRecordID"):
        if k in sysd:
            out[k] = _text(sysd[k])
    tc = (sysd.get("TimeCreated") or {}).get("#attributes") or {}
    if tc.get("SystemTime"):
        out["TimeCreated"] = tc["SystemTime"]
    uid = ((sysd.get("Security") or {}).get("#attributes") or {}).get("UserID")
    if uid:
        out["SecurityUserID"] = uid
    _flatten_data(ev.get("EventData"), out)
    _flatten_data(ev.get("UserData"), out)
    out = {k: v for k, v in out.items() if v is not None}
    for k in [k for k in out if " " in k]:  # "New Value" → NewValue (Sigma field naming)
        out.setdefault(k.replace(" ", ""), out[k])
    return _alias(out)


def _alias(out: dict) -> dict:
    # Security 4688 → Sigma process_creation field names
    if out.get("EventID") == 4688 and str(out.get("Channel", "")).lower() == "security":
        if "NewProcessName" in out:
            out.setdefault("Image", out["NewProcessName"])
        if "ParentProcessName" in out:
            out.setdefault("ParentImage", out["ParentProcessName"])
    return out


_CAT_BY_ID = {1: "process_creation", 3: "network_connection", 5: "process_termination", 6: "driver_load",
              7: "image_load", 8: "create_remote_thread", 9: "raw_access_thread", 10: "process_access",
              11: "file_event", 12: "registry_add", 13: "registry_set", 14: "registry_rename",
              15: "create_stream_hash", 17: "pipe_created", 18: "pipe_created", 22: "dns_query", 23: "file_delete",
              26: "file_delete", 25: "process_tampering"}


def infer_logsource(ev: dict) -> tuple[str, str]:
    """(category, product) of a normalized event, for matching lab data to rules."""
    chan = str(ev.get("Channel") or "").lower()
    try:
        eid = int(ev.get("EventID"))
    except (TypeError, ValueError):
        eid = None
    if "sysmon" in chan and eid in _CAT_BY_ID:
        return _CAT_BY_ID[eid], "windows"
    if chan == "security" and eid == 4688:
        return "process_creation", "windows"
    if "powershell" in chan and eid == 4104:
        return "ps_script", "windows"
    if "powershell" in chan and eid == 4103:
        return "ps_module", "windows"
    if chan:
        return "", "windows"
    if ev.get("Platform") == "linux" or str(ev.get("Image", "")).startswith("/"):
        return ("process_creation" if "CommandLine" in ev else ""), "linux"
    if "EventID" in ev and "Image" in ev:
        return _CAT_BY_ID.get(eid, ""), "windows"
    return "", ""


_EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def from_evtx_xml(xml: str) -> dict:
    """Flatten one record's XML (python-evtx `record.xml()`) to Sigma field names."""
    import xml.etree.ElementTree as ET

    root = ET.fromstring(xml)

    def tag(e):
        return e.tag.split("}", 1)[-1]

    out: dict[str, Any] = {}
    for part in root:
        name = tag(part)
        if name == "System":
            for el in part:
                t = tag(el)
                if t == "Provider" and el.get("Name"):
                    out["Provider_Name"] = el.get("Name")
                elif t == "TimeCreated" and el.get("SystemTime"):
                    out["TimeCreated"] = el.get("SystemTime")
                elif t == "Security" and el.get("UserID"):
                    out["SecurityUserID"] = el.get("UserID")
                elif el.text is not None and el.text.strip() != "":
                    out[t] = el.text
        elif name == "EventData":
            for i, el in enumerate(part):
                key = el.get("Name") or f"Data{i}"
                out.setdefault(key, el.text if el.text is not None else "")
        elif name == "UserData":
            for el in part.iter():
                if len(el) == 0 and el.text is not None and tag(el) not in out:
                    out[tag(el)] = el.text
    try:
        out["EventID"] = int(out.get("EventID"))
    except (TypeError, ValueError):
        pass
    for k in [k for k in out if " " in k]:
        out.setdefault(k.replace(" ", ""), out[k])
    return _alias(out)


def read_evtx(path: str) -> list[dict]:
    import Evtx.Evtx as evtx  # optional dependency: python-evtx

    with evtx.Evtx(path) as log:
        return [from_evtx_xml(r.xml()) for r in log.records()]
