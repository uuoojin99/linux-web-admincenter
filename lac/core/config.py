"""LAC 공통 설정과 데이터 디렉터리.

데이터 디렉터리(기본 ~/.config/lac, 환경변수 LAC_HOME 으로 변경)는 0700,
그 안의 파일(비밀키, 관리자 계정, 감사 로그)은 0600 으로 유지한다.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

VERSION = "1.1.0"
INSTALL_DIR = "/opt/lac"   # install.sh 가 코드를 두는 곳


def admin_hint(name: str = "admin") -> str:
    """관리자 계정 만들기 안내 명령: 운영 설치면 lac 명령, 저장소에서 바로 실행하면 CLI 모듈."""
    here = str(Path(__file__).resolve().parent.parent.parent)
    return f"sudo lac passwd {name}" if here == INSTALL_DIR else f"python3 -m lac.cli set-password {name}"


def lac_home() -> Path:
    home = Path(os.environ.get("LAC_HOME") or Path.home() / ".config" / "lac")
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    return home


def write_private(path: Path, data: str) -> None:
    """0600 권한으로 원자적으로 파일을 쓴다."""
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)
    os.replace(tmp, path)


def secret_key() -> str:
    path = lac_home() / "secret_key"
    if not path.exists():
        write_private(path, secrets.token_hex(32))
    return path.read_text(encoding="utf-8").strip()
