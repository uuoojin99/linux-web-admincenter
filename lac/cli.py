"""LAC 관리 CLI.

  python3 -m lac.cli set-password <이름>   관리자 계정 생성/비밀번호 변경
  python3 -m lac.cli list-admins          관리자 계정 목록
  python3 -m lac.cli audit [-n 20]        최근 감사 로그
  python3 -m lac.cli check [--no-api]     실시스템 읽기 전용 점검 (설치·권한·helper·서비스·조회 API)
  python3 -m lac.cli totp <이름> [--disable]  2단계 인증(OTP 앱) 등록·해제 (Phase 13, 서버 터미널에서만)
  python3 -m lac.cli totp-status          2단계 인증 등록 현황
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

from lac.core import audit, auth
from lac.core.config import lac_home
from lac.core.i18n import t


def main(argv: list[str] | None = None) -> int:
    if os.geteuid() == 0:
        print("root 로 실행할 수 없습니다. 웹서버를 실행할 일반 사용자로 실행하세요.", file=sys.stderr)
        return 2
    ap = argparse.ArgumentParser(prog="python3 -m lac.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("set-password", help="관리자 계정 생성/비밀번호 변경")
    sp.add_argument("username")
    sub.add_parser("list-admins", help="관리자 계정 목록")
    au = sub.add_parser("audit", help="최근 감사 로그")
    au.add_argument("-n", type=int, default=20)
    ck = sub.add_parser("check", help="실시스템 읽기 전용 점검")
    ck.add_argument("--no-api", action="store_true", help="조회 API 점검 생략")
    tp = sub.add_parser("totp", help="2단계 인증 등록·해제")
    tp.add_argument("username")
    tp.add_argument("--disable", action="store_true", help="2단계 인증 해제")
    sub.add_parser("totp-status", help="2단계 인증 등록 현황")
    args = ap.parse_args(argv)

    if args.cmd == "totp":
        return _totp(args.username, args.disable)
    if args.cmd == "totp-status":
        from lac.core import totp
        for name in auth.load_admins():
            st = totp.status(name)
            print(f"{name}\t" + (f"사용 중 (등록 {st['created']}, 남은 복구 코드 {st['recovery_left']}개)"
                                 if st["enabled"] else "등록 안 됨"))
        return 0

    if args.cmd == "set-password":
        if not auth.USERNAME_RE.match(args.username):
            print(t("auth.invalid_username"), file=sys.stderr)
            return 1
        pw = getpass.getpass("새 비밀번호: ")
        if pw != getpass.getpass("비밀번호 확인: "):
            print("비밀번호가 일치하지 않습니다.", file=sys.stderr)
            return 1
        try:
            existed = args.username in auth.load_admins()
            auth.set_password(args.username, pw)
        except ValueError as exc:
            print(t(str(exc)), file=sys.stderr)
            return 1
        audit.record("auth.set_password", "success", user=args.username, interface="cli",
                     message="updated" if existed else "created")
        print(f"관리자 '{args.username}' {'비밀번호를 변경' if existed else '계정을 생성'}했습니다. "
              f"({lac_home() / 'admins.json'})")
        return 0

    if args.cmd == "list-admins":
        for name, info in auth.load_admins().items():
            print(f"{name}\tcreated={info.get('created')}\tupdated={info.get('updated')}")
        return 0

    if args.cmd == "check":
        from lac.core import selfcheck
        items = selfcheck.check(api=not args.no_api)
        for status, name, detail in items:
            print(f"[{status:4}] {name:15} {detail}")
        fails = sum(1 for s, *_ in items if s == "FAIL")
        print(f"\n결과: FAIL {fails}, WARN {sum(1 for s, *_ in items if s == 'WARN')}")
        return 1 if fails else 0

    if args.cmd == "audit":
        for e in audit.read(args.n):
            print(json.dumps(e, ensure_ascii=False))
        return 0
    return 1


def _print_qr(data: str) -> bool:
    try:
        import qrcode  # apt: python3-qrcode (install.sh 가 설치)
    except ImportError:
        return False
    qr = qrcode.QRCode(border=2)
    qr.add_data(data)
    qr.make(fit=True)
    qr.print_ascii(invert=True)
    return True


def _totp(username: str, disable: bool) -> int:
    from lac.core import totp
    if username not in auth.load_admins():
        print(f"없는 관리자 계정입니다: {username}", file=sys.stderr)
        return 1
    if disable:
        if not totp.enabled(username):
            print(f"'{username}' 은 2단계 인증을 쓰고 있지 않습니다.")
            return 0
        if input(f"'{username}' 의 2단계 인증을 해제하려면 계정 이름을 입력하세요: ").strip() != username:
            print("취소했습니다.")
            return 1
        totp.disable(username)
        audit.record("auth.totp_disable", "success", user=username, interface="cli", target=username)
        print("해제했습니다. 외부 접속(Tailscale)으로는 이 계정으로 로그인할 수 없습니다.")
        return 0
    if totp.enabled(username):
        ans = input(f"'{username}' 은 이미 2단계 인증을 쓰고 있습니다. 새로 등록하면 기존 OTP 앱 항목과 복구 코드는 "
                    "더 이상 쓸 수 없습니다. 계속할까요? [y/N] ").strip().lower()
        if ans not in ("y", "yes"):
            print("취소했습니다.")
            return 1
    secret = totp.new_secret()
    uri = totp.uri(secret, username)
    print(f"\n휴대폰의 OTP 앱(Google Authenticator, Microsoft Authenticator, 1Password 등)으로 아래 QR 코드를 찍으세요.\n")
    if not _print_qr(uri):
        print("(QR 코드를 그리려면 python3-qrcode 가 필요합니다: sudo apt-get install python3-qrcode)")
    spaced = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    print(f"\nQR 을 찍을 수 없으면 앱에서 '키 직접 입력' → 계정 LAC:{username}, 키: {spaced} (시간 기준, 6자리)\n")
    for _ in range(3):
        code = input("앱에 나온 6자리 코드를 입력하세요 (취소: 빈 값): ").strip()
        if not code:
            print("취소했습니다. 등록하지 않았습니다.")
            return 1
        try:
            codes = totp.enroll(username, secret, code)
        except ValueError as exc:
            print(t(str(exc)), file=sys.stderr)
            continue
        audit.record("auth.totp_enroll", "success", user=username, interface="cli", target=username)
        print(f"\n등록했습니다. 이제 '{username}' 으로 로그인할 때 OTP 코드를 묻습니다 (웹·TUI·외부 접속 모두).")
        print("\n복구 코드 (휴대폰을 잃어버렸을 때 한 번씩 쓸 수 있음. 지금만 보여 줍니다 - 안전한 곳에 적어 두세요):")
        for i in range(0, len(codes), 2):
            print("   " + "    ".join(codes[i:i + 2]))
        return 0
    print("세 번 틀려서 등록하지 않았습니다.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
