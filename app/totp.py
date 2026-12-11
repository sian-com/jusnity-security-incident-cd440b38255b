"""RFC 6238 TOTP（30秒・6桁・HMAC-SHA1）の最小実装。標準ライブラリのみ。"""
import base64
import hashlib
import hmac
import time


def totp_at(secret_b32: str, for_time: float, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32.upper())
    counter = int(for_time // step)
    digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF) % (10 ** digits)
    return f"{code:0{digits}d}"


def verify_totp(secret_b32: str, code: str | None, window: int = 1, step: int = 30) -> bool:
    if not code or not isinstance(code, str) or len(code) != 6 or not code.isdigit():
        return False
    now = time.time()
    for drift in range(-window, window + 1):
        if hmac.compare_digest(totp_at(secret_b32, now + drift * step, step), code):
            return True
    return False
