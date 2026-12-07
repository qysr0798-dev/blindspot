#!/usr/bin/env bash
# BLINDSPOT demo lab: a fresh, clean environment for presenting.
# Usage:  ./demo-lab/start-lab.sh            (password: BlindspotLab1!)
#         LAB_PASSWORD='MyPass!2026' ./demo-lab/start-lab.sh
# Each run wipes the lab data (demo-lab/.data) so every demo starts from the same state.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
export BLINDSPOT_DATA="$ROOT/demo-lab/.data"
export BLINDSPOT_DEMO_PASSWORD="${LAB_PASSWORD:-BlindspotLab1!}"
command -v go >/dev/null || { echo "Go 1.22+ is required (sudo apt install golang)"; exit 1; }
(cd engine && go build -o bin/blindspot-engine .)
python3 -m pip install -q -r api/requirements.txt --break-system-packages 2>/dev/null || python3 -m pip install -q -r api/requirements.txt
rm -rf "$BLINDSPOT_DATA"
./engine/bin/blindspot-engine & ENGINE_PID=$!
trap 'kill $ENGINE_PID 2>/dev/null' EXIT
for i in $(seq 1 50); do ./engine/bin/blindspot-engine -healthcheck 2>/dev/null && break; sleep 0.2; done
cd api && python3 -m blindspot.seed >/dev/null
cat <<MSG

  BLINDSPOT lab is ready →  http://127.0.0.1:8000
  Users (same password for all):  $BLINDSPOT_DEMO_PASSWORD
    muhammad  owner           (start here)
    t2        SOC Tier-2      (second approver, four-eyes)
    engineer  detection engineer
    analyst   analyst
    auditor   auditor (read-only)
  Press the "Guided lab" button in the top bar. Ctrl+C to stop.

MSG
python3 -m uvicorn blindspot.main:app --host 127.0.0.1 --port 8000
