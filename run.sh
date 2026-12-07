#!/usr/bin/env bash
# Run BLINDSPOT locally without Docker (Parrot / Kali / any Linux). Needs Go 1.22+ and Python 3.10+.
set -euo pipefail
cd "$(dirname "$0")"
(cd engine && go build -o bin/blindspot-engine .)
python3 -m pip install -q -r api/requirements.txt --break-system-packages 2>/dev/null || python3 -m pip install -q -r api/requirements.txt
./engine/bin/blindspot-engine & ENGINE_PID=$!
trap 'kill $ENGINE_PID 2>/dev/null' EXIT
# wait until the engine answers before seeding / starting the API
for i in $(seq 1 50); do
  if ./engine/bin/blindspot-engine -healthcheck; then break; fi
  if ! kill -0 $ENGINE_PID 2>/dev/null; then echo "engine failed to start" >&2; exit 1; fi
  sleep 0.2
done
./engine/bin/blindspot-engine -healthcheck || { echo "engine not ready after 10s" >&2; exit 1; }
cd api
python3 -m blindspot.seed
echo "BLINDSPOT → http://127.0.0.1:8000   (demo credentials: api/data/DEMO_CREDENTIALS.txt)"
python3 -m uvicorn blindspot.main:app --host 127.0.0.1 --port 8000
