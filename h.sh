#!/usr/bin/env bash
set -euo pipefail

cd "${M365_DIR:-$HOME/m365}"
STAMP="$(date +%Y%m%d-%H%M%S)"

echo "== Hotfix: isolate write-freeze security test =="

cp tests/test_web_security.py "tests/test_web_security.py.bak-$STAMP"

python3 - <<'PY'
from pathlib import Path

p = Path("tests/test_web_security.py")
s = p.read_text()

if "from app.core.config import settings" not in s:
    lines = s.splitlines()
    insert_at = 0
    for i, line in enumerate(lines):
        if line.startswith("import ") or line.startswith("from "):
            insert_at = i + 1
    lines.insert(insert_at, "from app.core.config import settings")
    s = "\n".join(lines) + "\n"

needle = "def test_login_csrf_rbac_and_write_freeze():"
replacement = (
    "def test_login_csrf_rbac_and_write_freeze(monkeypatch):\n"
    "    monkeypatch.setattr(settings, 'graph_writes_enabled', False)"
)

if needle in s:
    s = s.replace(needle, replacement, 1)
elif "def test_login_csrf_rbac_and_write_freeze(monkeypatch):" not in s:
    raise SystemExit("Could not locate test function to patch")

p.write_text(s)
print("Patched tests/test_web_security.py")
PY

echo
echo "Rebuilding..."
docker compose up -d --build

echo
echo "Running tests..."
docker compose exec -T app pytest -v

echo
echo "Container status:"
docker compose ps

echo
echo "Health:"
curl -ksS https://192.168.1.10:8443/health || true
echo

echo "== Hotfix complete =="
echo "Backup: tests/test_web_security.py.bak-$STAMP"
