#!/usr/bin/env bash
# 脆弱構成（main）で、4つの層の弱点がそれぞれ実際に成り立つことを確かめる。
# どれか1つでも成り立たなければ非0で終わる（solution に当てると失敗する）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24820}"
DIRECT_PORT="${LAB_DIRECT_PORT:-24821}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-portal-lab" and d.get("variant")=="vulnerable-main" and d.get("accounts_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-remote-portal-lab (vulnerable-main) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

pre_logs="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT count(*) FROM access_audit_logs;")"
if [[ ! "$pre_logs" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read access_audit_logs count (got '${pre_logs}')" >&2
  exit 1
fi

login() {
  # login <username> <password> [otp] -> HTTP status, body in $TMP_DIR/login.json
  python3 - "$1" "$2" "${3:-}" > "$TMP_DIR/login_req.json" <<'PY'
import json, sys
body = {"username": sys.argv[1], "password": sys.argv[2]}
if sys.argv[3]:
    body["otp"] = sys.argv[3]
print(json.dumps(body))
PY
  curl -s -o "$TMP_DIR/login.json" -w '%{http_code}' -m 5 \
    -H 'Content-Type: application/json' --data @"$TMP_DIR/login_req.json" "${BASE_URL}/remote/login"
}

echo "=== [1] Layer 1: password-only login, retired account, no lockout ==="
code="$(login lab_vendor_old vendor-demo-2019)"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected retired account lab_vendor_old to log in with password only, got ${code}" >&2
  exit 1
fi
code="$(login lab_staff01 Demo-Staff01-Pass!)"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected lab_staff01 to log in without OTP, got ${code}" >&2
  exit 1
fi
TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$TMP_DIR/login.json")"
for i in $(seq 1 8); do
  code="$(login lab_staff02 "wrong-password-${i}")"
  if [[ "$code" != "401" ]]; then
    echo "FAIL: expected 401 for wrong password attempt ${i}, got ${code}" >&2
    exit 1
  fi
done
code="$(login lab_staff02 Demo-Staff02-Pass!)"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected lab_staff02 to log in after 8 failures (no lockout), got ${code}" >&2
  exit 1
fi
echo "REPRODUCED Layer 1: retired vendor account and password-only logins succeed; 8 consecutive failures cause no lockout."

echo "=== [2] Layer 2: HR records reachable from remote session, direct port, DB superuser ==="
code="$(curl -s -o "$TMP_DIR/hr.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOKEN}" "${BASE_URL}/remote/hr/former-employees")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected HR records endpoint to return 200 on vulnerable main, got ${code}" >&2
  exit 1
fi
python3 - "$TMP_DIR/hr.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
items = d.get("items") or []
names = {x.get("full_name") for x in items}
if len(items) != 4 or "鈴木 一郎" not in names or not all(x.get("bank_account") and x.get("pension_no") for x in items):
    sys.exit(f"FAIL: expected 4 former-employee records with bank/pension fields, got {len(items)}")
print(f"  remote session read {len(items)} former-employee records incl. bank_account / pension_no")
PY
direct_resp="$(curl -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" || true)"
if ! echo "$direct_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-portal-lab" else 1)' 2>/dev/null; then
  echo "FAIL: expected direct app port ${DIRECT_PORT} to serve jusnity-remote-portal-lab" >&2
  exit 1
fi
is_super="$(docker compose exec -T app python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0])')"
if [[ "$is_super" != "True" ]]; then
  echo "FAIL: expected portal_app to be SUPERUSER on vulnerable main, got '${is_super}'" >&2
  exit 1
fi
echo "REPRODUCED Layer 2: HR records readable via remote session, direct port ${DIRECT_PORT} open, DB role is SUPERUSER."

echo "=== [3] Layer 3: backup store writable from the business server (app) ==="
vault_ok=0
for _ in $(seq 1 30); do
  if docker compose exec -T vault python3 vault.py verify > "$TMP_DIR/verify.json" 2>/dev/null; then
    vault_ok=1
    break
  fi
  sleep 1
done
if [[ "$vault_ok" -ne 1 ]]; then
  echo "FAIL: vault restore drill did not succeed on vulnerable main" >&2
  exit 1
fi
docker compose exec -T app python3 - <<'PY'
import json, os, sys, urllib.request

# (a) 共有ボリュームに業務サーバーから書き込めて、消せる
probe = "/backups/probe-from-app.txt"
try:
    with open(probe, "w") as f:
        f.write("probe")
    os.remove(probe)
except OSError as e:
    sys.exit(f"FAIL: expected /backups to be writable from app on vulnerable main: {e}")
if not any(n.startswith("snap-") for n in os.listdir("/backups")):
    sys.exit("FAIL: expected vault snapshots to be visible under /backups from app")

# (b) 保管庫の書き込み・削除 API に業務サーバーから届く（試し書きの小さなファイルだけを書いて消す）
def call(method, data=None):
    req = urllib.request.Request("http://vault:9000/snapshots/probe-from-app.json", data=data, method=method)
    with urllib.request.urlopen(req, timeout=3) as r:
        return r.status

if call("PUT", b"{}") != 201 or call("DELETE") != 200:
    sys.exit("FAIL: expected unauthenticated PUT/DELETE on vault to succeed from app")
print("  app can write/delete under /backups and call vault PUT/DELETE without authentication")
PY
echo "REPRODUCED Layer 3: backup volume and vault write API are reachable from the business server."

echo "=== [4] Layer 4: login attempts are not recorded; audit table is tamperable ==="
post_logs="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT count(*) FROM access_audit_logs;")"
if [[ "$post_logs" != "$pre_logs" ]]; then
  echo "FAIL: expected 0 new audit rows on vulnerable main (pre=${pre_logs}, post=${post_logs})" >&2
  exit 1
fi
docker compose exec -T app python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    try:
        conn.execute("DELETE FROM access_audit_logs")
        conn.rollback()
    except psycopg.Error as e:
        sys.exit(f"FAIL: expected portal_app to be able to DELETE audit rows on vulnerable main ({e.sqlstate})")
print("  portal_app can DELETE from access_audit_logs (rolled back)")
PY
echo "REPRODUCED Layer 4: 11 login attempts left 0 audit rows, and the app role can delete audit rows."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
