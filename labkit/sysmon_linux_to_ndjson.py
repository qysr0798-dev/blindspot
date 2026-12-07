"""Convert Sysmon for Linux output (XML events in syslog) to BLINDSPOT NDJSON.

  sudo grep -h 'Microsoft-Windows-Sysmon' /var/log/syslog > raw.log
  python3 sysmon_linux_to_ndjson.py raw.log day7_linux.ndjson
"""
import json
import re
import sys
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _find(node, tag):
    el = node.find(f"{NS}{tag}")
    return el if el is not None else node.find(tag)


def main(src, dst):
    n = 0
    with open(src, encoding="utf-8", errors="replace") as f, open(dst, "w", encoding="utf-8") as out:
        for line in f:
            m = re.search(r"<Event>.*</Event>|<Event .*</Event>", line)
            if not m:
                continue
            try:
                root = ET.fromstring(m.group(0))
            except ET.ParseError:
                continue
            sysn = _find(root, "System")
            data = _find(root, "EventData")
            ev = {"Platform": "linux", "_product": "linux"}
            if sysn is not None:
                for k in ("EventID", "Computer"):
                    el = _find(sysn, k)
                    if el is not None and el.text:
                        ev[k] = el.text
            if data is not None:
                for d in data:
                    if d.get("Name"):
                        ev[d.get("Name")] = d.text
            out.write(json.dumps(ev) + "\n")
            n += 1
    print(f"{n} events -> {dst}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
