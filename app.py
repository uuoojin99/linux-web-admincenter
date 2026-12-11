"""Linux Administration Center 실행 진입점.

실행: python3 app.py            (기본 127.0.0.1:5000, 로컬에서만 접속 가능)
환경변수 LAC_HOST / LAC_PORT 로 바인딩 주소를 바꿀 수 있으나,
0.0.0.0 등 외부 인터페이스 공개는 운영자 승인 후에만 사용한다(HTTPS 미적용).

웹 서버 (Phase 8): waitress 가 설치되어 있으면 waitress(운영용), 없으면 Flask 개발 서버.
LAC_SERVER=dev 로 개발 서버를 강제할 수 있다. 운영은 systemd lac-web.service (deploy/).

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
        from lac.core.config import admin_hint
        print(f"[안내] 관리자 계정이 없습니다. 먼저 실행하세요: {admin_hint()}",
              file=sys.stderr)
    server = choose_server()
    if server == "waitress":
        import waitress
        print(f"[LAC] waitress {host}:{port}", file=sys.stderr, flush=True)
        # ident=None: Server 헤더에 버전을 드러내지 않음. 백그라운드 작업 스레드가 있으므로 한 프로세스로 실행.
        waitress.serve(app, host=host, port=port, threads=8, ident=None)
    else:
        print("[LAC] Flask 개발 서버 (waitress 미설치 또는 LAC_SERVER=dev)", file=sys.stderr, flush=True)
        app.run(host=host, port=port, debug=False)


def choose_server() -> str:
    if os.environ.get("LAC_SERVER") == "dev":
        return "dev"
    try:
        import waitress  # noqa: F401
    except ImportError:
        return "dev"
    return "waitress"


if __name__ == "__main__":
    main()
