#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export DATA_DIR=./replay
mkdir -p replay
if [[ -n "$(ls -A replay)" ]]; then echo "Save or rename replay/ first." >&2; exit 1; fi
cp evidence/{capture.json,manifest.csv,flows.csv} replay/
docker compose build catalog
docker compose -p flowlab-study-replay run --rm --no-deps evaluate
for name in sessions.csv tree.txt profile.txt predictions.csv journal.tsv; do
    cmp "replay/$name" "evidence/$name"
done
echo 'Reference sessions, model, profile, predictions and decisions reproduced.'
