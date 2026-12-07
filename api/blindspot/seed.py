"""Create the demo tenant (telecom operator) with users and a realistic starter rule set.

Run:  python -m blindspot.seed
"""
from __future__ import annotations

import os
import secrets
import sys

from . import config, db, security, services

DEMO_TENANT = "telecom-demo"
# No built-in password: set BLINDSPOT_DEMO_PASSWORD, or a random one is generated per install
# and written to <data>/DEMO_CREDENTIALS.txt (mode 600).
DEMO_PASSWORD = os.environ.get("BLINDSPOT_DEMO_PASSWORD") or (secrets.token_urlsafe(12) + "-Aa1")
DEMO_USERS = [("muhammad", "owner", "Muhammad (Owner)"), ("engineer", "detection_engineer", "Detection Engineer"),
              ("t2", "soc_t2", "SOC Tier-2"), ("analyst", "analyst", "Analyst"), ("auditor", "auditor", "Auditor")]

RULES = [
r"""title: Encoded PowerShell Command
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image: 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    CommandLine|contains|cased: '-EncodedCommand'
  condition: selection
tags: [attack.t1059.001]
level: high
""",
r"""title: LSASS Dump with ProcDump
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\procdump64.exe'
    CommandLine|contains: 'lsass'
  condition: selection
tags: [attack.credential_access, attack.t1003.001]
level: critical
""",
r"""title: Scheduled Task Created
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\schtasks.exe'
    CommandLine|contains: '/create'
  condition: selection
tags: [attack.persistence, attack.t1053.005]
level: medium
""",
r"""title: Certutil Download
id: 2b7c4e63-6f1e-4a8e-9a73-1f0f7d3c6a10
status: test
description: Detects certutil.exe used to download a payload from a remote URL.
author: SOC team
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains: 'urlcache'
  condition: selection
falsepositives: [Administrative cache maintenance]
tags: [attack.command_and_control, attack.t1105]
level: high
""",
r"""title: Event Log Cleared with Wevtutil
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\wevtutil.exe'
    CommandLine|contains: ' cl '
  condition: selection
tags: [attack.t1070.001]
level: high
""",
r"""title: Run Key Persistence to User Profile
logsource: {product: windows, category: registry_set}
detection:
  selection:
    TargetObject|contains: '\CurrentVersion\Run\'
    Details|contains: '\AppData\'
  condition: selection
tags: [attack.persistence, attack.t1547.001]
level: medium
""",
r"""title: Linux Reverse Shell
logsource: {product: linux, category: process_creation}
detection:
  selection:
    CommandLine|contains: '/dev/tcp/'
  condition: selection
tags: [attack.execution, attack.t1059.004]
level: critical
""",
r"""title: Domain Account Discovery
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\net.exe'
    CommandLine|contains: '/domain'
  condition: selection
tags: [attack.discovery, attack.t1087.002]
level: low
""",
r"""title: Microsoft Defender Real-Time Protection Disabled
id: 7f3a2c91-4d0b-4b8e-8a8e-3c1b2f9e5d44
status: stable
description: Detects attempts to turn off Microsoft Defender real-time and on-access protection via PowerShell.
author: SOC team
logsource: {product: windows, category: process_creation}
detection:
  selection:
    CommandLine|contains:
      - 'DisableRealtimeMonitoring'
      - 'DisableIOAVProtection'
  condition: selection
falsepositives: [Approved troubleshooting by the endpoint team]
tags: [attack.defense_evasion, attack.t1562.001]
level: high
""",
r"""title: Local Account Created
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\net.exe'
    CommandLine|contains: '/add'
  condition: selection
tags: [attack.persistence, attack.t1136.001]
level: high
""",
r"""title: Rundll32 Script Execution
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\rundll32.exe'
    CommandLine|contains: 'javascript:'
  condition: selection
tags: [attack.defense_evasion, attack.t1218.011]
level: high
""",
]


def seed(judge: bool = True) -> None:
    with db.platform() as con:
        exists = con.execute("SELECT 1 FROM tenants WHERE id=?", (DEMO_TENANT,)).fetchone()
    if exists:
        print(f"tenant {DEMO_TENANT} already exists — nothing to do")
        return
    security.create_tenant(DEMO_TENANT, "Demo Telecom Operator", "telecom")
    for u, role, name in DEMO_USERS:
        security.create_user(DEMO_TENANT, u, DEMO_PASSWORD, role, name)
    ids = []
    for y in RULES:
        ids.append(services.add_rule(DEMO_TENANT, y, "user:muhammad")["id"])
    if judge:
        for rid in ids:
            services.judge_rule(DEMO_TENANT, rid, "user:muhammad", use_llm=False)
    config.ensure_dirs()
    cred = config.DATA_DIR / "DEMO_CREDENTIALS.txt"
    fd = os.open(str(cred), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"tenant: {DEMO_TENANT}\npassword (all demo users): {DEMO_PASSWORD}\n"
                + "".join(f"{u} ({r})\n" for u, r, _ in DEMO_USERS))
    print(f"seeded tenant '{DEMO_TENANT}' with {len(ids)} rules; users: "
          + ", ".join(f"{u} ({r})" for u, r, _ in DEMO_USERS) + f" — credentials in {cred}")


if __name__ == "__main__":
    from . import engine
    if not engine.wait_ready(float(os.environ.get("ENGINE_WAIT_S", "60"))):
        sys.exit(f"detection engine not reachable at {config.ENGINE_URL}")
    seed(judge="--no-judge" not in sys.argv)
