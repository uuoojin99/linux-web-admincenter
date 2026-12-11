"""TOTP 2단계 인증 (Phase 13, RFC 6238 / RFC 4226, 표준 라이브러리만 사용).

- 비밀 키·복구 코드는 관리자 계정 저장소(admins.json, 0600)의 계정 항목 "totp" 에 둔다:
    {"secret": <base32>, "created": <시각>, "last_step": <마지막으로 쓴 시간 단계>, "recovery": [<sha256>...]}
- 등록·해제는 서버 터미널의 CLI 로만 한다 (lac totp <이름>). 웹에서는 등록·해제할 수 없다:
  비밀번호만 훔친 사람이 자기 OTP 앱을 등록하는 것을 막기 위해서다.
- 코드는 6자리·30초, 앞뒤 한 단계(±30초)까지 받는다. 같은 단계나 이전 단계의 코드는 다시 받지 않는다(재사용 방지).
- 복구 코드 10개(xxxx-xxxx, 약 40비트)는 sha256 으로만 저장하고 한 번 쓰면 지운다.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from datetime import datetime
from urllib.parse import quote

DIGITS = 6
PERIOD = 30
WINDOW = 1
RECOVERY_COUNT = 10
ISSUER = "LAC"
_RC_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"   # 헷갈리는 글자(i l o 0 1) 제외


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret: str) -> bytes:
    s = secret.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(secret: str, counter: int, digits: int = DIGITS, digest=hashlib.sha1) -> str:
    mac = hmac.new(_key(secret), struct.pack(">Q", counter), digest).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // PERIOD)


def code_at(secret: str, now: float | None = None) -> str:
    return hotp(secret, step(now))


def match(secret: str, code: str, now: float | None = None, last_step: int = -1) -> int | None:
    """맞으면 그 시간 단계, 아니면 None. last_step 이하(이미 쓴) 단계는 받지 않는다."""
    code = (code or "").strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    cur = step(now)
    for s in range(cur - WINDOW, cur + WINDOW + 1):
        if s > last_step and hmac.compare_digest(hotp(secret, s), code):
            return s
    return None


def uri(secret: str, account: str, issuer: str = ISSUER) -> str:
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits={DIGITS}&period={PERIOD}"


# ---------------------------------------------------------------- 복구 코드
def _rc_hash(code: str) -> str:
    return hashlib.sha256(code.strip().lower().replace("-", "").encode()).hexdigest()


def new_recovery_codes(n: int = RECOVERY_COUNT) -> list[str]:
    out = []
    for _ in range(n):
        raw = "".join(secrets.choice(_RC_ALPHABET) for _ in range(8))
        out.append(f"{raw[:4]}-{raw[4:]}")
    return out


def looks_like_recovery(code: str) -> bool:
    c = (code or "").strip().lower().replace("-", "")
    return len(c) == 8 and all(ch in _RC_ALPHABET for ch in c)


# ---------------------------------------------------------------- 계정 저장소와 연결
def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def enabled(username: str) -> bool:
    from . import auth
    entry = auth.load_admins().get(username) or {}
    return bool((entry.get("totp") or {}).get("secret"))


def any_enabled() -> bool:
    from . import auth
    return any((e.get("totp") or {}).get("secret") for e in auth.load_admins().values())


def enroll(username: str, secret: str, confirm_code: str, now: float | None = None) -> list[str]:
    """확인 코드가 맞으면 등록하고 복구 코드(평문, 이때 한 번만 보여 줌)를 돌려준다. 틀리면 ValueError."""
    from . import auth
    st = match(secret, confirm_code, now)
    if st is None:
        raise ValueError("totp.bad_code")
    codes = new_recovery_codes()

    def change(entry: dict) -> None:
        entry["totp"] = {"secret": secret, "created": _now_iso(), "last_step": st,
                         "recovery": [_rc_hash(c) for c in codes]}
    auth.update_admin(username, change)
    return codes


def disable(username: str) -> bool:
    from . import auth
    found = {"v": False}

    def change(entry: dict) -> None:
        found["v"] = entry.pop("totp", None) is not None
    auth.update_admin(username, change)
    return found["v"]


def verify(username: str, code: str, now: float | None = None) -> str | None:
    """OTP 또는 복구 코드 확인. 맞으면 'totp' / 'recovery' (쓴 단계·복구 코드는 저장소에 반영), 아니면 None."""
    from . import auth
    result = {"v": None}

    def change(entry: dict) -> None:
        t = entry.get("totp") or {}
        if not t.get("secret"):
            return
        st = match(t["secret"], code, now, int(t.get("last_step", -1)))
        if st is not None:
            t["last_step"] = st
            result["v"] = "totp"
            return
        if looks_like_recovery(code):
            h = _rc_hash(code)
            left = [x for x in t.get("recovery", []) if not hmac.compare_digest(x, h)]
            if len(left) != len(t.get("recovery", [])):
                t["recovery"] = left
                result["v"] = "recovery"
    auth.update_admin(username, change)
    return result["v"]


def status(username: str) -> dict:
    from . import auth
    t = (auth.load_admins().get(username) or {}).get("totp") or {}
    return {"enabled": bool(t.get("secret")), "created": t.get("created"),
            "recovery_left": len(t.get("recovery", [])) if t.get("secret") else 0}
