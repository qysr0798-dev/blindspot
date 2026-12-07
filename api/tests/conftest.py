import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "api"))
sys.path.insert(0, str(ROOT / "tools"))
os.environ.setdefault("BLINDSPOT_DEMO_PASSWORD", "Blindspot!2026")  # tests only; installs get a random one


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="session", autouse=True)
def engine_proc():
    binary = ROOT / "engine" / "bin" / "blindspot-engine"
    if not binary.exists():
        subprocess.run(["go", "build", "-o", str(binary), "."], cwd=ROOT / "engine", check=True)
    port = _free_port()
    env = dict(os.environ, ENGINE_ADDR=f"127.0.0.1:{port}")
    proc = subprocess.Popen([str(binary)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    from blindspot import config, engine
    config.ENGINE_URL = f"http://127.0.0.1:{port}"
    for _ in range(50):
        if engine.health():
            break
        time.sleep(0.1)
    yield proc
    proc.terminate()


@pytest.fixture()
def data_dir(tmp_path):
    from blindspot import config, db, limits, security
    config.DATA_DIR = tmp_path
    config.CV_INTERVAL_MIN = 0
    config.LOGIN_RATE_PER_MIN = 10_000
    config.HEAVY_RATE_PER_MIN = 10_000
    config.LLM_ALLOW_PRIVATE = False
    config.MAX_BODY_BYTES = 50 * 1024 * 1024
    limits.window.reset()
    security._audit_key[0] = None
    db.reset_cache()
    yield tmp_path
    db.reset_cache()
    security._audit_key[0] = None


@pytest.fixture()
def seeded(data_dir):
    from blindspot import seed
    seed.seed(judge=True)
    return seed.DEMO_TENANT


@pytest.fixture()
def client(seeded):
    from fastapi.testclient import TestClient
    from blindspot.main import app
    with TestClient(app) as c:
        yield c


def login(client, user, tenant="telecom-demo", password="Blindspot!2026"):
    r = client.post("/api/auth/login", json={"tenant": tenant, "username": user, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}
