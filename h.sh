#!/usr/bin/env bash
set -euo pipefail
cd "${M365_DIR:-$HOME/m365}"

echo "== V19 test hotfix: existing-user password-change isolation =="

STAMP="$(date +%Y%m%d-%H%M%S)"
cp tests/test_web_security.py "tests/test_web_security.py.bak-$STAMP"

python3 - <<'PY'
from pathlib import Path

p = Path("tests/test_web_security.py")
s = p.read_text()

old = 'admin=User(email="admin@example.test",display_name="Admin",password_hash=hash_password("test-password-long-123"),role="ADMIN")'
new = 'admin=User(email="admin@example.test",display_name="Admin",password_hash=hash_password("test-password-long-123"),role="ADMIN",must_change_password=False)'

if old not in s:
    if "must_change_password=False" in s:
        print("Test is already patched.")
    else:
        raise SystemExit("Expected test user constructor was not found; no change made.")
else:
    s = s.replace(old, new, 1)
    p.write_text(s)
    print("Patched test_web_security.py")
PY

echo
echo "Running complete test suite..."
docker compose exec -T app pytest -v

echo
echo "Health check..."
curl -ksS https://192.168.1.10:8443/health
echo

echo "== Hotfix complete =="
echo "Backup: tests/test_web_security.py.bak-$STAMP"
