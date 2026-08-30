#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

TEST_DB="/tmp/m365-pytest-$$.db"
trap 'docker compose exec -T app rm -f "$TEST_DB" >/dev/null 2>&1 || true' EXIT

echo "Running tests against isolated SQLite database: $TEST_DB"
docker compose exec -T \
  -e DATABASE_URL="sqlite:///$TEST_DB" \
  -e APP_ENV="test" \
  app pytest -v "$@"
