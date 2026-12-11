"""
教材用リモート接続ポータル（脆弱構成：main ブランチ）。

外部から社内に入る入口（外部接続機器）を、ログインAPIと業務ファイルの閲覧APIだけの
小さなアプリで模している。実在する製品・機器の再現ではない。
"""
import hashlib
import hmac
import os
import secrets
import threading
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel

from totp import verify_totp  # noqa: F401  多要素認証の部品はあるが、ログイン処理では使われていない

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-remote-portal-lab"
VARIANT = "vulnerable-main"

app = FastAPI(title="Lab Remote Access Portal")

# セッションはプロセス内のメモリに置く（教材用の簡略化）
_SESSIONS: dict[str, dict] = {}
_LOCK = threading.Lock()


class LoginIn(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def check_password(stored: str, password: str) -> bool:
    try:
        algo, iterations, salt, digest = stored.split("$", 3)
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iterations)).hex()
    return hmac.compare_digest(calc, digest)


def current_account(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with _LOCK:
        acct = _SESSIONS.get(token)
    if not acct:
        raise HTTPException(status_code=401, detail="authentication_required")
    return acct


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM remote_accounts").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "accounts_seeded": n}


@app.post("/remote/login")
def remote_login(body: LoginIn):
    with get_conn() as conn:
        acct = conn.execute(
            "SELECT account_id, username, display_name, password_hash, mfa_secret, status, role "
            "FROM remote_accounts WHERE username = %s",
            (body.username,),
        ).fetchone()
    # パスワードだけで通す。status（retired）も otp も見ていない。失敗回数も数えていない。
    # ログイン試行の記録（access_audit_logs）も残していない。
    if not acct or not check_password(acct["password_hash"], body.password):
        raise HTTPException(status_code=401, detail="authentication_failed")
    token = secrets.token_urlsafe(32)
    with _LOCK:
        _SESSIONS[token] = {"account_id": acct["account_id"], "username": acct["username"], "role": acct["role"]}
    return {"token": token, "username": acct["username"], "display_name": acct["display_name"]}


@app.get("/remote/files")
def remote_files(authorization: Optional[str] = Header(default=None)):
    current_account(authorization)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT file_id, file_name, category, updated_on FROM business_files ORDER BY file_id"
        ).fetchall()
    return {"count": len(rows), "files": [{**r, "updated_on": r["updated_on"].isoformat()} for r in rows]}


@app.get("/remote/hr/former-employees")
def former_employees(authorization: Optional[str] = Header(default=None)):
    # 管理業務サーバー上に置かれた退職者の人事情報。リモート接続のどのアカウントからでも読める。
    current_account(authorization)
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM hr_former_employees ORDER BY emp_code").fetchall()
    return {
        "count": len(rows),
        "items": [{k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in r.items()} for r in rows],
    }
