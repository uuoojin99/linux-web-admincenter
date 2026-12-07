"""Linux Administration Center 실행 진입점.

실행: python3 app.py            (기본 127.0.0.1:5000, 로컬에서만 접속 가능)
환경변수 LAC_HOST / LAC_PORT 로 바인딩 주소를 바꿀 수 있으나,
0.0.0.0 등 외부 인터페이스 공개는 운영자 승인 후에만 사용한다(HTTPS 미적용).

애플리케이션 본체는 lac/ 패키지(create_app)에 있다.
"""
from __future__ import annotations

import os
import sys

if os.geteuid() == 0:
    sys.exit("보안 정책: root 로 실행할 수 없습니다. 일반 사용자로 실행하세요.")

from lac import create_app  # noqa: E402
from lac.core import auth  # noqa: E402

app = create_app()


def main() -> None:
    host = os.environ.get("LAC_HOST", "127.0.0.1")
    port = int(os.environ.get("LAC_PORT", "5000"))
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"[경고] {host} 에 바인딩합니다. 외부에서 접속 가능하며 HTTPS 가 적용되지 않습니다.",
              file=sys.stderr)
    if not auth.has_admin():
        print("[안내] 관리자 계정이 없습니다. 먼저 실행하세요: python3 -m lac.cli set-password admin",
              file=sys.stderr)
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    main()
