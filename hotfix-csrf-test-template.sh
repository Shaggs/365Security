#!/usr/bin/env bash
set -euo pipefail

cd "${M365_DIR:-$HOME/m365}"

echo "== CSRF Test + Template Hotfix =="

STAMP="$(date +%Y%m%d-%H%M%S)"

# Backups
cp tests/test_web_security.py "tests/test_web_security.py.bak-$STAMP"
cp app/templates/tenant.html "app/templates/tenant.html.bak-$STAMP"

# Fix template typo
sed -i 's/request\.statecsrf_token/request.state.csrf_token/g' \
    app/templates/tenant.html

# Fix test so it uses newest active application session
python3 - <<'PY'
from pathlib import Path

p = Path("tests/test_web_security.py")
s = p.read_text()

old = '''db=SessionLocal(); session=db.query(AppSession).first(); csrf=session.csrf_secret; db.close()
    response=client.post("/tenant/1/harden-now",data={"csrf_token":csrf}); assert response.status_code==503'''

new = '''db=SessionLocal()
    session = (
        db.query(AppSession)
        .filter(AppSession.revoked_at.is_(None))
        .order_by(AppSession.created_at.desc())
        .first()
    )
    assert session is not None
    csrf=session.csrf_secret
    db.close()

    response=client.post(
        "/tenant/1/harden-now",
        data={"csrf_token":csrf},
    )
    assert response.status_code==503'''

if old not in s:
    raise SystemExit(
        "ERROR: Expected test block not found. "
        "No test modification made."
    )

p.write_text(s.replace(old, new, 1))
print("Fixed tests/test_web_security.py")
PY

echo
echo "Checking template CSRF references..."

if grep -Rni "statecsrf" app; then
    echo "ERROR: Bad CSRF template reference still exists."
    exit 1
else
    echo "CSRF template references OK."
fi

echo
echo "Rebuilding application..."
docker compose up -d --build

echo
echo "Running tests..."
docker compose exec -T app pytest -v

echo
echo "Container status:"
docker compose ps

echo
echo "Health check:"
curl -ksS https://192.168.1.10:8443/health || true
echo

echo "========================================"
echo " Hotfix complete"
echo " Backup suffix: $STAMP"
echo "========================================"
