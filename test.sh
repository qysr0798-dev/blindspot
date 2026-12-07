#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
(cd engine && go vet ./... && go test ./... && go build -o bin/blindspot-engine .)
(cd api && python3 -m pytest -q)
