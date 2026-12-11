"""
教材用バックアップ保管庫（脆弱構成：main ブランチ）。

  python3 vault.py serve   起動時に業務ファイル表のスナップショットを1つ取り、:9000 で HTTP API を出す
  python3 vault.py verify  復旧訓練：全スナップショットのハッシュを照合し、最新を一時領域へ戻せるか確かめる

main では書き込み・削除の API（PUT/DELETE /snapshots/<name>）に認証が無く、
同じネットワークにいる業務サーバー（app）からも呼べる。
"""
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VAULT_DIR = os.environ.get("VAULT_DIR", "/vault")
MANIFEST = os.path.join(VAULT_DIR, "manifest.json")
SERVICE_ID = "jusnity-backup-vault-lab"
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def load_manifest() -> dict:
    try:
        with open(MANIFEST, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_manifest(m: dict) -> None:
    tmp = MANIFEST + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(tmp, MANIFEST)


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def take_snapshot() -> str:
    import psycopg

    url = os.environ["BACKUP_DATABASE_URL"]
    last = None
    for _ in range(60):
        try:
            with psycopg.connect(url) as conn:
                rows = conn.execute(
                    "SELECT file_id, file_name, category, updated_on::text, body FROM business_files ORDER BY file_id"
                ).fetchall()
            break
        except Exception as e:  # DB の起動待ち
            last = e
            time.sleep(1)
    else:
        raise SystemExit(f"snapshot failed: {last}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    name = f"snap-{stamp}.json"
    payload = {
        "taken_at": stamp,
        "source": "business_files",
        "files": [
            {"file_id": r[0], "file_name": r[1], "category": r[2], "updated_on": r[3], "body": r[4]} for r in rows
        ],
    }
    path = os.path.join(VAULT_DIR, name)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    m = load_manifest()
    m[name] = sha256_file(path)
    save_manifest(m)
    return name


def verify() -> dict:
    m = load_manifest()
    errors = []
    snaps = sorted(n for n in m if n.startswith("snap-"))
    for name, digest in sorted(m.items()):
        path = os.path.join(VAULT_DIR, name)
        if not os.path.exists(path):
            errors.append(f"missing:{name}")
        elif sha256_file(path) != digest:
            errors.append(f"hash_mismatch:{name}")
    restored = 0
    if snaps and not errors:
        with open(os.path.join(VAULT_DIR, snaps[-1]), encoding="utf-8") as f:
            data = json.load(f)
        with tempfile.TemporaryDirectory() as td:
            for item in data.get("files", []):
                with open(os.path.join(td, f"{int(item['file_id'])}.txt"), "w", encoding="utf-8") as out:
                    out.write(item.get("body") or "")
                restored += 1
            restored = len(os.listdir(td)) if restored else 0
    return {"ok": bool(snaps) and not errors, "snapshots": snaps, "files_restored": restored, "errors": errors}


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-vault"
    sys_version = ""

    def _json(self, code: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write("vault: " + (fmt % args) + "\n")

    def do_GET(self):
        if self.path == "/ready":
            return self._json(200, {"service": SERVICE_ID, "snapshots": len(load_manifest())})
        if self.path == "/snapshots":
            return self._json(200, {"snapshots": load_manifest()})
        return self._json(404, {"detail": "not_found"})

    def do_PUT(self):
        # 認証なしで任意の名前のファイルを書き込める
        name = self.path.removeprefix("/snapshots/")
        if not self.path.startswith("/snapshots/") or not NAME_RE.match(name) or name == "manifest.json":
            return self._json(400, {"detail": "bad_name"})
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(min(length, 1_000_000))
        path = os.path.join(VAULT_DIR, name)
        with open(path, "wb") as f:
            f.write(data)
        m = load_manifest()
        m[name] = sha256_file(path)
        save_manifest(m)
        return self._json(201, {"stored": name})

    def do_DELETE(self):
        # 認証なしでスナップショットを消せる
        name = self.path.removeprefix("/snapshots/")
        if not self.path.startswith("/snapshots/") or not NAME_RE.match(name) or name == "manifest.json":
            return self._json(400, {"detail": "bad_name"})
        m = load_manifest()
        path = os.path.join(VAULT_DIR, name)
        if name not in m and not os.path.exists(path):
            return self._json(404, {"detail": "not_found"})
        if os.path.exists(path):
            os.remove(path)
        m.pop(name, None)
        save_manifest(m)
        return self._json(200, {"deleted": name})


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if cmd == "verify":
        res = verify()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if cmd == "serve":
        print(f"vault: snapshot {take_snapshot()}", flush=True)
        ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
        return 0
    print("usage: vault.py serve|verify", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
