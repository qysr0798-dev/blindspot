#!/usr/bin/env bash
# Start the BLINDSPOT range: the two lab machines (Docker) + BLINDSPOT itself.
#   ./range/start.sh            keep earlier runs (labs, rules, approvals)
#   ./range/start.sh --fresh    start the 10 days from zero
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
command -v docker >/dev/null || { echo "Docker is required: sudo apt install docker.io docker-compose-v2"; exit 1; }
docker compose -f "$HERE/docker-compose.yml" up -d --build
export BLINDSPOT_DATA="$HERE/.data"
export BLINDSPOT_DEMO_PASSWORD="${BS_PASSWORD:-BlindspotLab1!}"
export BLINDSPOT_HEAVY_RATE="${BLINDSPOT_HEAVY_RATE:-600}"
if [ "${1:-}" = "--fresh" ]; then rm -rf "$BLINDSPOT_DATA" "$HERE/.runs"; fi
cd "$ROOT"
(cd engine && go build -o bin/blindspot-engine .)
python3 -m pip install -q -r api/requirements.txt --break-system-packages 2>/dev/null || python3 -m pip install -q -r api/requirements.txt
./engine/bin/blindspot-engine & ENGINE_PID=$!
trap 'kill $ENGINE_PID 2>/dev/null; echo; echo "BLINDSPOT stopped. Lab machines still up: docker compose -f range/docker-compose.yml down"' EXIT
for i in $(seq 1 50); do ./engine/bin/blindspot-engine -healthcheck 2>/dev/null && break; sleep 0.2; done
cd api
[ -f "$BLINDSPOT_DATA/platform.db" ] || python3 -m blindspot.seed >/dev/null
cat <<MSG

  BLINDSPOT range is up.   UI: http://127.0.0.1:8000   password: $BLINDSPOT_DEMO_PASSWORD
  In a second terminal:
    python3 range/range.py check
    python3 range/range.py llm --provider deepseek --key YOUR_KEY     (optional)
    python3 range/range.py rules
    python3 range/range.py day 1        ... up to day 10, or: python3 range/range.py all

MSG
python3 -m uvicorn blindspot.main:app --host 127.0.0.1 --port 8000
