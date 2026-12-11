"""
教材用リモート接続ポータル（多層修正済み：solution ブランチ）。

層1 認証・アクセス管理：TOTP 必須、無効（retired）アカウント拒否、連続5回失敗でロック。
層2 データ配置：退職者の人事情報 API を外した（人事情報は別 DB lab_hr にあり、ポータルからは接続できない）。
層4 監査記録：ログイン試行とファイル一覧の取得を access_audit_logs に追記する（パスワード・TOTP は残さない）。
"""
import hashlib
import hmac
import logging
import os
import secrets
import threading
import time
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict

from totp import verify_totp

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-remote-portal-lab"
VARIANT = "hardened-solution"

MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60
SESSION_SECONDS = 30 * 60

logger = logging.getLogger("lab_portal")
app = FastAPI(title="Lab Remote Access Portal", docs_url=None, redoc_url=None, openapi_url=None)

_SESSIONS: dict[str, dict] = {}
_FAILURES: dict[str, dict] = {}
_LOCK = threading.Lock()


class LoginIn(BaseModel):
    model_config = ConfigDict(str_max_length=256)
    username: str
    password: str
    otp: Optional[str] = None


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def client_ip(request: Request) -> str:
    return (request.headers.get("x-real-ip") or (request.client.host if request.client else "") or "")[:64]


def record_audit(actor_username: Optional[str], event_kind: str, decision: str, source_ip: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO access_audit_logs (actor_username, event_kind, decision, source_ip) VALUES (%s, %s, %s, %s)",
            ((actor_username or "")[:64] or None, event_kind, decision, source_ip),
        )
        conn.commit()


def check_password(stored: str, password: str) -> bool:
    try:
        algo, iterations, salt, digest = stored.split("$", 3)
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iterations)).hex()
    return hmac.compare_digest(calc, digest)


def is_locked(username: str) -> bool:
    with _LOCK:
        st = _FAILURES.get(username)
        return bool(st and st.get("locked_until", 0) > time.time())


def note_failure(username: str) -> None:
    with _LOCK:
        if len(_FAILURES) > 10_000:
            _FAILURES.clear()
        st = _FAILURES.setdefault(username, {"count": 0, "locked_until": 0})
        st["count"] += 1
        if st["count"] >= MAX_FAILURES:
            st["locked_until"] = time.time() + LOCK_SECONDS


def reset_failures(username: str) -> None:
    with _LOCK:
        _FAILURES.pop(username, None)


def current_account(authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    with _LOCK:
        acct = _SESSIONS.get(token)
        if acct and acct["expires_at"] < time.time():
            _SESSIONS.pop(token, None)
            acct = None
    return acct


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM remote_accounts").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "accounts_seeded": n}


@app.post("/remote/login")
def remote_login(body: LoginIn, request: Request):
    ip = client_ip(request)
    username = body.username

    def deny(decision: str, count_failure: bool = True):
        if count_failure:
            note_failure(username)
        record_audit(username, "remote_login", decision, ip)
        raise HTTPException(status_code=401, detail="authentication_failed")

    if is_locked(username):
        record_audit(username, "remote_login", "denied_locked", ip)
        raise HTTPException(status_code=429, detail="account_locked")

    with get_conn() as conn:
        acct = conn.execute(
            "SELECT account_id, username, display_name, password_hash, mfa_secret, status, role "
            "FROM remote_accounts WHERE username = %s",
            (username,),
        ).fetchone()
    if not acct or not check_password(acct["password_hash"], body.password):
        deny("denied_credentials")
    if acct["status"] != "active":
        deny("denied_disabled")
    if not verify_totp(acct["mfa_secret"], body.otp):
        deny("denied_mfa")

    reset_failures(username)
    token = secrets.token_urlsafe(32)
    with _LOCK:
        _SESSIONS[token] = {
            "account_id": acct["account_id"],
            "username": acct["username"],
            "role": acct["role"],
            "expires_at": time.time() + SESSION_SECONDS,
        }
    record_audit(acct["username"], "remote_login", "allowed", ip)
    return {"token": token, "username": acct["username"], "display_name": acct["display_name"]}


@app.get("/remote/files")
def remote_files(request: Request, authorization: Optional[str] = Header(default=None)):
    acct = current_account(authorization)
    if not acct:
        record_audit(None, "file_list", "denied_unauthenticated", client_ip(request))
        raise HTTPException(status_code=401, detail="authentication_required")
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT file_id, file_name, category, updated_on FROM business_files ORDER BY file_id"
        ).fetchall()
    record_audit(acct["username"], "file_list", "allowed", client_ip(request))
    return {"count": len(rows), "files": [{**r, "updated_on": r["updated_on"].isoformat()} for r in rows]}
