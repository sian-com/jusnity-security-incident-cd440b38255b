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

from totp import match_totp_step

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-remote-portal-lab"
VARIANT = "hardened-solution"

MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60
IP_WINDOW_SECONDS = 60
IP_MAX_FAILURES = 20
SESSION_SECONDS = 30 * 60
MAX_FAILURE_KEYS = 10_000
MAX_TRACKED_IPS = 10_000
MAX_SESSIONS = 4_096
MAX_TOTP_TRACKED = 10_000

logger = logging.getLogger("lab_portal")
app = FastAPI(title="Lab Remote Access Portal", docs_url=None, redoc_url=None, openapi_url=None)

_SESSIONS: dict[str, dict] = {}
_FAILURES: dict[tuple[str, str], dict] = {}
_IP_FAILURES: dict[str, list[float]] = {}
_LAST_TOTP_STEP: dict[int, int] = {}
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


def _prune_failure_locked(key: tuple[str, str], now: float) -> Optional[dict]:
    st = _FAILURES.get(key)
    if not st:
        return None
    if st["locked_until"] > 0:
        if st["locked_until"] <= now:
            _FAILURES.pop(key, None)
            return None
        return st
    if now - st["last_at"] > LOCK_SECONDS:
        _FAILURES.pop(key, None)
        return None
    return st


def _evict_failures_if_full_locked(now: float) -> None:
    if len(_FAILURES) < MAX_FAILURE_KEYS:
        return
    for k in list(_FAILURES):
        _prune_failure_locked(k, now)
    if len(_FAILURES) < MAX_FAILURE_KEYS:
        return
    unlocked = [k for k, v in _FAILURES.items() if v["locked_until"] <= now]
    victim = (
        min(unlocked, key=lambda k: _FAILURES[k]["last_at"])
        if unlocked
        else min(_FAILURES, key=lambda k: _FAILURES[k]["locked_until"])
    )
    _FAILURES.pop(victim, None)


def _is_ip_limited_locked(ip: str, now: float) -> bool:
    times = _IP_FAILURES.get(ip)
    if not times:
        return False
    cutoff = now - IP_WINDOW_SECONDS
    fresh = [t for t in times if t > cutoff]
    if fresh:
        _IP_FAILURES[ip] = fresh
    else:
        _IP_FAILURES.pop(ip, None)
    return len(fresh) >= IP_MAX_FAILURES


def _note_ip_failure_locked(ip: str, now: float) -> int:
    cutoff = now - IP_WINDOW_SECONDS
    if len(_IP_FAILURES) >= MAX_TRACKED_IPS and ip not in _IP_FAILURES:
        for k in list(_IP_FAILURES):
            kept = [t for t in _IP_FAILURES[k] if t > cutoff]
            if kept:
                _IP_FAILURES[k] = kept
            else:
                _IP_FAILURES.pop(k, None)
        if len(_IP_FAILURES) >= MAX_TRACKED_IPS:
            victim = min(_IP_FAILURES, key=lambda k: _IP_FAILURES[k][-1])
            _IP_FAILURES.pop(victim, None)
    times = [t for t in _IP_FAILURES.get(ip, []) if t > cutoff]
    times.append(now)
    _IP_FAILURES[ip] = times
    return len(times)


def is_locked(username: str, ip: str) -> bool:
    now = time.time()
    with _LOCK:
        if _is_ip_limited_locked(ip, now):
            return True
        st = _prune_failure_locked((username, ip), now)
        return bool(st and st["locked_until"] > now)


def note_failure(username: str, ip: str, track_account: bool = True) -> int:
    now = time.time()
    with _LOCK:
        ip_count = _note_ip_failure_locked(ip, now)
        if not track_account:
            return ip_count
        key = (username, ip)
        st = _prune_failure_locked(key, now)
        if st is None:
            _evict_failures_if_full_locked(now)
            st = {"count": 0, "locked_until": 0.0, "last_at": now}
            _FAILURES[key] = st
        st["count"] += 1
        st["last_at"] = now
        if st["count"] >= MAX_FAILURES:
            st["locked_until"] = now + LOCK_SECONDS
        return st["count"]


def current_account(authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    now = time.time()
    with _LOCK:
        acct = _SESSIONS.get(token)
        if acct and acct["expires_at"] <= now:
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

    def deny(decision: str, track_account: bool = True):
        fail_count = note_failure(username, ip, track_account=track_account)
        record_audit(username, "remote_login", decision, ip)
        time.sleep(min(0.05 * fail_count, 0.25))
        raise HTTPException(status_code=401, detail="authentication_failed")

    if is_locked(username, ip):
        record_audit(username, "remote_login", "denied_locked", ip)
        raise HTTPException(status_code=429, detail="account_locked")

    with get_conn() as conn:
        acct = conn.execute(
            "SELECT account_id, username, display_name, password_hash, mfa_secret, status, role "
            "FROM remote_accounts WHERE username = %s",
            (username,),
        ).fetchone()
    if not acct or not check_password(acct["password_hash"], body.password):
        deny("denied_credentials", track_account=bool(acct))
    if acct["status"] != "active":
        deny("denied_disabled")

    matched_step = match_totp_step(acct["mfa_secret"], body.otp)
    if matched_step is None:
        deny("denied_mfa")
    with _LOCK:
        last_step = _LAST_TOTP_STEP.get(acct["account_id"], -1)
        if matched_step <= last_step:
            replayed = True
        else:
            if len(_LAST_TOTP_STEP) >= MAX_TOTP_TRACKED and acct["account_id"] not in _LAST_TOTP_STEP:
                _LAST_TOTP_STEP.pop(next(iter(_LAST_TOTP_STEP)), None)
            _LAST_TOTP_STEP[acct["account_id"]] = matched_step
            replayed = False
    if replayed:
        deny("denied_mfa")

    now = time.time()
    token = secrets.token_urlsafe(32)
    with _LOCK:
        _FAILURES.pop((username, ip), None)
        expired = [k for k, v in _SESSIONS.items() if v["expires_at"] <= now]
        for k in expired:
            _SESSIONS.pop(k, None)
        while len(_SESSIONS) >= MAX_SESSIONS:
            _SESSIONS.pop(next(iter(_SESSIONS)), None)
        _SESSIONS[token] = {
            "account_id": acct["account_id"],
            "username": acct["username"],
            "role": acct["role"],
            "expires_at": now + SESSION_SECONDS,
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
