"""python3 -m lac.tui - LAC 터미널 관리 화면.

  --lang ko|en   처음 언어 (화면에서 L 키로 바꿈)
root 로는 실행할 수 없다. 최소 터미널 크기 80×24.
"""
from __future__ import annotations

import argparse
import locale
import os
import sys


def main(argv: list[str] | None = None) -> int:
    if os.geteuid() == 0:
        print("보안 정책: root 로 실행할 수 없습니다. 일반 사용자로 실행하세요. / Refusing to run as root.", file=sys.stderr)
        return 2
    ap = argparse.ArgumentParser(prog="python3 -m lac.tui", description="Linux Administration Center TUI")
    ap.add_argument("--lang", choices=("ko", "en"), default=os.environ.get("LAC_LANG", "ko")
                    if os.environ.get("LAC_LANG") in ("ko", "en") else "ko")
    args = ap.parse_args(argv)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("터미널에서 실행하세요. / Run this in a terminal.", file=sys.stderr)
        return 2
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")

    from lac.core import auth
    if not auth.has_admin():
        from lac.core.config import admin_hint
        print(f"[안내] 관리자 계정이 없습니다. 먼저 실행하세요: {admin_hint()}", file=sys.stderr)
        return 1

    import curses

    from .app import App
    from .term import CursesTerm

    curses.wrapper(lambda scr: App(CursesTerm(scr), lang=args.lang).run())
    return 0


if __name__ == "__main__":
    sys.exit(main())
