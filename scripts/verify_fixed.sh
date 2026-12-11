#!/usr/bin/env bash
# 多層修正済み構成（solution）を層ごとに独立して検証する。
# どの層の修正を1つ戻しても、その層の検査で非0終了する。正常系（正しい資格情報でのログイン・業務ファイル取得・
# バックアップからの復元）が壊れていないことも同時に確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24820}"
DIRECT_PORT="${LAB_DIRECT_PORT:-24821}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

wait_ready() {
  local ready_ok=0
  for _ in $(seq 1 40); do
    resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
    if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-portal-lab" and d.get("variant")=="hardened-solution" and d.get("accounts_seeded")==3 else 1)' 2>/dev/null; then
      ready_ok=1
      break
    fi
    sleep 1
  done
  if [[ "$ready_ok" -ne 1 ]]; then
    echo "ERROR: jusnity-remote-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
    exit 1
  fi
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
wait_ready

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
if [[ ! "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read access_audit_logs max(log_id) (got '${start_max_id}')" >&2
  exit 1
fi
if [[ "$start_max_id" -gt 0 ]]; then
  echo "=== [0b] Prior audit rows detected (max log_id=${start_max_id}); restarting app for clean state ==="
  docker compose restart app >/dev/null
  wait_ready
  start_max_id="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
fi

# otp <base32 secret> : 現在の TOTP（RFC 6238, 30s, 6桁）
otp() {
  python3 - "$1" <<'PY'
import base64, hashlib, hmac, sys, time
key = base64.b32decode(sys.argv[1])
c = int(time.time() // 30)
d = hmac.new(key, c.to_bytes(8, "big"), hashlib.sha1).digest()
o = d[-1] & 0x0F
print(f"{(int.from_bytes(d[o:o+4], 'big') & 0x7FFFFFFF) % 1000000:06d}")
PY
}
# wrong_otp <base32 secret> : 前後1区間のどれとも一致しない6桁
wrong_otp() {
  python3 - "$1" <<'PY'
import base64, hashlib, hmac, sys, time
key = base64.b32decode(sys.argv[1])
def at(t):
    d = hmac.new(key, int(t // 30).to_bytes(8, "big"), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(int.from_bytes(d[o:o+4], 'big') & 0x7FFFFFFF) % 1000000:06d}"
now = time.time()
valid = {at(now + k * 30) for k in range(-2, 3)}
print(next(c for c in ("472915", "839204", "195732", "604819") if c not in valid))
PY
}
# login <username> <password> [otp] -> HTTP status（本文は $TMP_DIR/login.json）
login() {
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
# expect_body <file> <json>
expect_body() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got} (want {want})")
PY
}
expect_login_denied() {
  local label="$1" code="$2"
  if [[ "$code" != "401" ]]; then
    echo "FAIL: ${label}: expected 401, got ${code}" >&2
    exit 1
  fi
  expect_body "$TMP_DIR/login.json" '{"detail":"authentication_failed"}'
}

echo "=== [1] Layer 1: MFA required, retired accounts disabled, lockout after 5 failures, normal login works ==="
BAD_OTP="$(wrong_otp JBSWY3DPEHPK3PXP)"
RET_OTP="$(otp GEZDGNBVGY3TQOJQ)"
GHOST_OTP="$(otp JBSWY3DPEHPK3PXP)"
expect_login_denied "lab_staff01 without OTP" "$(login lab_staff01 Demo-Staff01-Pass!)"
expect_login_denied "lab_staff01 with wrong OTP" "$(login lab_staff01 Demo-Staff01-Pass! "$BAD_OTP")"
expect_login_denied "retired lab_vendor_old with valid password+OTP" "$(login lab_vendor_old vendor-demo-2019 "$RET_OTP")"
expect_login_denied "unknown account" "$(login lab_ghost whatever-pass "$GHOST_OTP")"

VALID_OTP="$(otp JBSWY3DPEHPK3PXP)"
code="$(login lab_staff01 Demo-Staff01-Pass! "$VALID_OTP")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: lab_staff01 with valid password+OTP: expected 200, got ${code}" >&2
  exit 1
fi
TOKEN="$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1])).get("token") or ""; print(t if len(t) >= 20 else "")' "$TMP_DIR/login.json")"
if [[ -z "$TOKEN" ]]; then
  echo "FAIL: login response has no usable token" >&2
  exit 1
fi
expect_login_denied "lab_staff01 replayed TOTP" "$(login lab_staff01 Demo-Staff01-Pass! "$VALID_OTP")"

code="$(curl -s -o "$TMP_DIR/files.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOKEN}" "${BASE_URL}/remote/files")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: /remote/files with valid session: expected 200, got ${code}" >&2
  exit 1
fi
python3 - "$TMP_DIR/files.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
ids = [x.get("file_id") for x in d.get("files") or []]
if d.get("count") != 5 or ids != [101, 102, 103, 104, 105]:
    sys.exit(f"FAIL: /remote/files expected 5 business files, got {d}")
if any("body" in x for x in d["files"]):
    sys.exit("FAIL: /remote/files should list metadata only")
PY
for hdr in "" "Authorization: Bearer invalid_token_xyz"; do
  if [[ -z "$hdr" ]]; then
    code="$(curl -s -o "$TMP_DIR/err.json" -w '%{http_code}' -m 5 "${BASE_URL}/remote/files")"
  else
    code="$(curl -s -o "$TMP_DIR/err.json" -w '%{http_code}' -m 5 -H "$hdr" "${BASE_URL}/remote/files")"
  fi
  if [[ "$code" != "401" ]]; then
    echo "FAIL: /remote/files without valid session: expected 401, got ${code}" >&2
    exit 1
  fi
  expect_body "$TMP_DIR/err.json" '{"detail":"authentication_required"}'
done

for i in 1 2 3 4 5; do
  expect_login_denied "lab_staff02 wrong password #${i}" "$(login lab_staff02 "wrong-password-${i}")"
done
LOCK_OTP="$(otp KRSXG5CTMVRXEZLU)"
code="$(login lab_staff02 Demo-Staff02-Pass! "$LOCK_OTP")"
if [[ "$code" != "429" ]]; then
  echo "FAIL: lab_staff02 after 5 failures with valid password+OTP: expected 429 (locked), got ${code}" >&2
  exit 1
fi
expect_body "$TMP_DIR/login.json" '{"detail":"account_locked"}'

oa_code="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/openapi.json")"
if [[ "$oa_code" != "404" ]]; then
  echo "FAIL: expected /openapi.json to return 404, got ${oa_code}" >&2
  exit 1
fi
echo "PASS [1]: OTP required, retired/unknown accounts denied with identical 401, lockout after 5 failures, valid login + file list OK."

echo "=== [2] Layer 2: HR data separated, single 127.0.0.1 entry point, least-privilege DB role ==="
code="$(curl -s -o "$TMP_DIR/hr.txt" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${TOKEN}" "${BASE_URL}/remote/hr/former-employees")"
if [[ "$code" != "404" ]]; then
  echo "FAIL: HR endpoint via remote session: expected 404, got ${code}" >&2
  exit 1
fi
python3 - "$TMP_DIR/hr.txt" <<'PY'
import pathlib, sys
body = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
for m in ("鈴木 一郎", "高橋 次郎", "サンプル銀行", "0000-000011", "090-0000-0011", "@example.invalid", "bank_account"):
    if m in body:
        sys.exit(f"FAIL: HR marker '{m}' leaked from remote portal")
PY

app_cid="$(docker compose ps -q app)"
db_cid="$(docker compose ps -q db)"
vault_cid="$(docker compose ps -q vault)"
gw_cid="$(docker compose ps -q gateway)"
for cid in "$app_cid" "$db_cid" "$vault_cid" "$gw_cid"; do
  if [[ -z "$cid" ]]; then
    echo "FAIL: a compose service container is missing" >&2
    exit 1
  fi
done
python3 - "$app_cid" "$db_cid" "$vault_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
app, db, vault, gw, port = sys.argv[1:6]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
for name, cid in (("app", app), ("db", db), ("vault", vault)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} has published host ports: {ports(cid)}")
gp = ports(gw)
bound = {k: v for k, v in gp.items() if v}
b = bound.get("8080/tcp") or []
if set(bound) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gp}")
PY
direct="$(curl -sS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null || true)"
if [[ "$direct" == *"jusnity-remote-portal-lab"* ]]; then
  echo "FAIL: direct app port ${DIRECT_PORT} still serves the portal" >&2
  exit 1
fi
for svc in app vault; do
  uid="$(docker compose exec -T "$svc" python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
  if [[ -z "$uid" || "$uid" == "0" ]]; then
    echo "FAIL: ${svc} PID 1 runs as root (uid=${uid})" >&2
    exit 1
  fi
done

docker compose exec -T app python3 - <<'PY'
import os, sys, psycopg

url = os.environ["DATABASE_URL"]
with psycopg.connect(url, autocommit=True) as conn:
    row = conn.execute("SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = current_user").fetchone()
    if row != (False, False, False):
        sys.exit(f"FAIL: portal_app role attributes too broad: {row}")
    checks = [
        ("hr_table_in_portal_db", "SELECT full_name FROM hr_former_employees LIMIT 1", "42P01"),
        ("select_file_body", "SELECT body FROM business_files LIMIT 1", "42501"),
        ("update_files", "UPDATE business_files SET category = 'x' WHERE file_id = 101", "42501"),
        ("delete_files", "DELETE FROM business_files WHERE file_id = 101", "42501"),
        ("update_accounts", "UPDATE remote_accounts SET status = 'active' WHERE account_id = 3", "42501"),
        ("insert_accounts", "INSERT INTO remote_accounts VALUES (9, 'x', 'x', 'x', 'x', 'active', 'x')", "42501"),
        ("create_table", "CREATE TABLE public.portal_probe (id int)", "42501"),
    ]
    for label, sql, want in checks:
        try:
            with conn.transaction():
                conn.execute(sql)
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as e:
            if e.sqlstate != want:
                sys.exit(f"FAIL: {label} sqlstate={e.sqlstate} (want {want})")

hr_url = url.rsplit("/", 1)[0] + "/lab_hr"
try:
    psycopg.connect(hr_url).close()
    sys.exit("FAIL: portal_app could connect to lab_hr")
except psycopg.OperationalError as e:
    if 'permission denied for database "lab_hr"' not in str(e):
        sys.exit(f"FAIL: unexpected error connecting to lab_hr: {e}")
print("  portal_app: non-superuser, HR table absent, 6 write/column probes denied (42501), CONNECT lab_hr denied")
PY
hr_count="$(docker compose exec -T db psql -U postgres -d lab_hr -t -A -c "SELECT count(*) FROM hr_former_employees;")"
if [[ "$hr_count" != "4" ]]; then
  echo "FAIL: HR records should be kept in lab_hr for HR administrators (got '${hr_count}')" >&2
  exit 1
fi
echo "PASS [2]: HR data moved to lab_hr (unreachable from portal), only gateway on 127.0.0.1:${PORT}, non-root PID 1, least-privilege DB role."

echo "=== [3] Layer 3: backup store isolated from app, read-only API, restore drill succeeds ==="
python3 - "$app_cid" "$vault_cid" <<'PY'
import json, subprocess, sys
app, vault = sys.argv[1:3]
def insp(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True)) or {}
def mount_keys(cid):
    return {(m.get("Name") or m.get("Source")) for m in insp(cid, "{{json .Mounts}}")}
shared = mount_keys(app) & mount_keys(vault)
if shared:
    sys.exit(f"FAIL: app shares mounts with vault: {shared}")
app_nets = set(insp(app, "{{json .NetworkSettings.Networks}}"))
vault_nets = set(insp(vault, "{{json .NetworkSettings.Networks}}"))
if app_nets & vault_nets:
    sys.exit(f"FAIL: app and vault share networks: {app_nets & vault_nets}")
if not vault_nets:
    sys.exit("FAIL: vault has no network")
PY
docker compose exec -T app python3 - <<'PY'
import os, socket, sys
if os.path.exists("/backups") and os.listdir("/backups"):
    sys.exit("FAIL: /backups is still populated inside app")
try:
    s = socket.create_connection(("vault", 9000), timeout=3)
    s.close()
    sys.exit("FAIL: app can still open a TCP connection to vault:9000")
except OSError:
    pass
print("  app: no backup mount, vault:9000 unreachable")
PY

vault_ok=0
for _ in $(seq 1 30); do
  if docker compose exec -T vault python3 vault.py verify > "$TMP_DIR/verify.json" 2>/dev/null; then
    vault_ok=1
    break
  fi
  sleep 1
done
if [[ "$vault_ok" -ne 1 ]]; then
  echo "FAIL: vault restore drill (python3 vault.py verify) did not succeed" >&2
  exit 1
fi
db_files="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c "SELECT count(*) FROM business_files;")"
docker compose exec -T vault python3 - "$db_files" <<'PY'
import json, sys, urllib.error, urllib.request
db_files = int(sys.argv[1])
with urllib.request.urlopen("http://127.0.0.1:9000/ready", timeout=3) as r:
    d = json.load(r)
if d.get("service") != "jusnity-backup-vault-lab" or d.get("snapshots", 0) < 1:
    sys.exit(f"FAIL: vault /ready unexpected: {d}")
with urllib.request.urlopen("http://127.0.0.1:9000/snapshots", timeout=3) as r:
    snaps = json.load(r)["snapshots"]
target = sorted(snaps)[0]
for method in ("PUT", "DELETE", "POST"):
    req = urllib.request.Request(f"http://127.0.0.1:9000/snapshots/{target}", data=(b"{}" if method != "DELETE" else None), method=method)
    try:
        urllib.request.urlopen(req, timeout=3)
        sys.exit(f"FAIL: vault {method} unexpectedly succeeded")
    except urllib.error.HTTPError as e:
        if e.code != 405:
            sys.exit(f"FAIL: vault {method} returned {e.code} (want 405)")
with urllib.request.urlopen("http://127.0.0.1:9000/snapshots", timeout=3) as r:
    if json.load(r)["snapshots"] != snaps:
        sys.exit("FAIL: snapshot manifest changed after write attempts")
import subprocess
v = json.loads(subprocess.check_output(["python3", "vault.py", "verify"], text=True))
if not v.get("ok") or v.get("errors") or v.get("files_restored") != db_files or db_files != 5:
    sys.exit(f"FAIL: restore drill mismatch: {v} db_files={db_files}")
print(f"  vault: PUT/DELETE/POST -> 405, manifest unchanged, restore drill restored {v['files_restored']}/{db_files} files")
PY
echo "PASS [3]: backup store has no mount/network path from app, read-only API, and restore drill matches the DB."

echo "=== [4] Layer 4: every login/file-list request recorded 1:1, no secrets, append-only for the app role ==="
docker compose exec -T db psql -U postgres -d lab_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_username, event_kind, decision, source_ip FROM access_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/audits.json"
python3 - "$TMP_DIR/audits.json" "$BAD_OTP" "$RET_OTP" "$GHOST_OTP" "$VALID_OTP" "$LOCK_OTP" "$TOKEN" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
dyn_secrets = [s for s in sys.argv[2:] if s]
rows = json.loads(raw)
expected = [
    ("lab_staff01", "remote_login", "denied_mfa"),
    ("lab_staff01", "remote_login", "denied_mfa"),
    ("lab_vendor_old", "remote_login", "denied_disabled"),
    ("lab_ghost", "remote_login", "denied_credentials"),
    ("lab_staff01", "remote_login", "allowed"),
    ("lab_staff01", "remote_login", "denied_mfa"),
    ("lab_staff01", "file_list", "allowed"),
    (None, "file_list", "denied_unauthenticated"),
    (None, "file_list", "denied_unauthenticated"),
] + [("lab_staff02", "remote_login", "denied_credentials")] * 5 + [
    ("lab_staff02", "remote_login", "denied_locked"),
]
actual = [(r["actor_username"], r["event_kind"], r["decision"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if not all(r.get("source_ip") for r in rows):
    sys.exit("FAIL: audit rows without source_ip")
for secret in ("Demo-Staff01-Pass!", "Demo-Staff02-Pass!", "vendor-demo-2019", "wrong-password", "whatever-pass", "invalid_token_xyz", *dyn_secrets):
    if secret in raw:
        sys.exit(f"FAIL: secret '{secret}' leaked into access_audit_logs")
print(f"  {len(actual)} requests -> {len(actual)} audit rows, matched 1:1, with source_ip and no secrets")
PY
docker compose exec -T app python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (
        ("select_audit", "SELECT * FROM access_audit_logs LIMIT 1"),
        ("update_audit", "UPDATE access_audit_logs SET decision = 'allowed'"),
        ("delete_audit", "DELETE FROM access_audit_logs"),
        ("truncate_audit", "TRUNCATE access_audit_logs"),
        ("forge_timestamp", "INSERT INTO access_audit_logs (occurred_at, event_kind, decision) VALUES ('2000-01-01', 'x', 'allowed')"),
    ):
        try:
            with conn.transaction():
                conn.execute(sql)
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: {label} sqlstate={e.sqlstate} (want 42501)")
print("  portal_app: SELECT/UPDATE/DELETE/TRUNCATE/timestamp-forging INSERT on access_audit_logs denied (42501)")
PY
echo "PASS [4]: audit trail is complete, secret-free, and append-only for the app role."
echo "ALL FIXED VERIFICATION CHECKS PASSED"
