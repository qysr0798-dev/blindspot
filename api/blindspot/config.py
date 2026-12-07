"""Runtime configuration, read from environment variables."""
from __future__ import annotations

import os
from pathlib import Path

DATA_DIR = Path(os.environ.get("BLINDSPOT_DATA", Path(__file__).resolve().parent.parent / "data"))
ENGINE_URL = os.environ.get("ENGINE_URL", "http://127.0.0.1:8088")
SESSION_HOURS = float(os.environ.get("SESSION_HOURS", "12"))
CV_INTERVAL_MIN = float(os.environ.get("CV_INTERVAL_MIN", "60"))  # continuous validation period
PLATFORM_ADMIN_KEY = os.environ.get("PLATFORM_ADMIN_KEY", "")
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
DEFAULT_MONTHLY_BUDGET_USD = 300.0
DEFAULT_LLM_SHARE = 0.4  # share of the monthly budget the LLM may spend

# Hard safety switch: the platform never executes response actions on its own.
# There is no code path that executes actions; this constant documents and
# enforces the policy (checked by tests and by the approvals module).
AUTONOMOUS_ACTIONS_ENABLED = False


def ensure_dirs() -> None:
    (DATA_DIR / "tenants").mkdir(parents=True, exist_ok=True)

# ---- outbound LLM calls (SSRF protection) ----
# Private / loopback / link-local destinations are refused unless explicitly allowed
# (on-prem Ollama or a self-hosted gateway). Extra provider hosts can be allowlisted.
LLM_ALLOW_PRIVATE = os.environ.get("BLINDSPOT_LLM_ALLOW_PRIVATE", "") == "1"
LLM_EXTRA_HOSTS = {h.strip().lower() for h in os.environ.get("BLINDSPOT_LLM_HOSTS", "").split(",") if h.strip()}

# ---- abuse limits ----
MAX_BODY_BYTES = int(os.environ.get("BLINDSPOT_MAX_BODY_MB", "50")) * 1024 * 1024
MAX_EVENTS_PER_BATCH = int(os.environ.get("BLINDSPOT_MAX_EVENTS", "20000"))
MAX_LAB_EVENTS = int(os.environ.get("BLINDSPOT_MAX_LAB_EVENTS", "20000"))
LOGIN_RATE_PER_MIN = int(os.environ.get("BLINDSPOT_LOGIN_RATE", "10"))
HEAVY_RATE_PER_MIN = int(os.environ.get("BLINDSPOT_HEAVY_RATE", "30"))
HEAVY_CONCURRENCY = int(os.environ.get("BLINDSPOT_HEAVY_CONCURRENCY", "2"))
