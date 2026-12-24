#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export DATA_DIR=./run
mkdir -p run
if [[ -n "$(ls -A run)" ]]; then echo "Save or rename run/ first." >&2; exit 1; fi
docker compose build catalog
trap 'docker compose down --timeout 5' EXIT
trap 'docker compose logs --no-color sensor client catalog archive' ERR
docker compose up -d --no-build sensor
docker compose wait sensor
docker compose wait client
docker compose logs --no-color sensor client
docker compose run --rm --no-deps evaluate
docker compose run --rm --no-deps evaluate /lab/infer view /data conflict 3
