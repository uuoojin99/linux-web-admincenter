"""LAC 관리 CLI.

  python3 -m lac.cli set-password <이름>   관리자 계정 생성/비밀번호 변경
  python3 -m lac.cli list-admins          관리자 계정 목록
  python3 -m lac.cli audit [-n 20]        최근 감사 로그
  python3 -m lac.cli check [--no-api]     실시스템 읽기 전용 점검 (설치·권한·helper·서비스·조회 API)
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
    args = ap.parse_args(argv)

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


if __name__ == "__main__":
    sys.exit(main())
