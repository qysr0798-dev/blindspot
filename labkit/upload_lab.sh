#!/usr/bin/env bash
# Upload one lab file to BLINDSPOT.
#   ./upload_lab.sh <token> <file.ndjson> "<lab name>" <technique> <day> <train|test> [malicious|mixed]
# Get a token:  curl -s -X POST http://127.0.0.1:8000/api/auth/login -H 'Content-Type: application/json' \
#   -d '{"tenant":"telecom-demo","username":"engineer","password":"..."}'
set -euo pipefail
TOKEN=$1; FILE=$2; NAME=$3; TECH=$4; DAY=$5; SPLIT=$6; LABEL=${7:-malicious}
URL=${BLINDSPOT_URL:-http://127.0.0.1:8000}
curl -s -X POST "$URL/api/labs/raw?name=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1]))' "$NAME")&technique=$TECH&day=$DAY&split=$SPLIT&label=$LABEL" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/plain" --data-binary @"$FILE"
echo
