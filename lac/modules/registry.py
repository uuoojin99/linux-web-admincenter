"""18개 관리 모듈 정의.

status
  partial : 일부 기능 구현(조회 등). 구현 범위는 화면의 '구현 범위' 안내에 표시
  planned : 미구현. 공통 '준비 중' 페이지가 연결됨
  done    : 요청서 기능 전체 구현 (현재 없음)

새 모듈 추가 절차
  1) lac/modules/<id>/__init__.py 에 Blueprint `bp` 정의 (페이지 엔드포인트 이름은 'page')
  2) 아래 MODULES 의 has_blueprint=True, status 갱신
  3) lac/i18n/{ko,en}.json 에 module.<id>.* 키 추가 (테스트가 누락을 검사)
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Module:
    id: str
    name: str          # 영문 메뉴명 (두 언어 공통 표기)
    icon: str          # 아이콘 키 (Phase 2 에서 아이콘 세트에 매핑)
    phase: int         # 요청서 개발 단계
    status: str = "planned"
    has_blueprint: bool = False

    @property
    def path(self) -> str:
        return "/" if self.id == "dashboard" else f"/{self.id}"


MODULES: tuple[Module, ...] = (
    Module("dashboard", "Dashboard", "gauge", 2, "partial", True),
    Module("users", "Users", "user", 3, "partial", True),
    Module("groups", "Groups", "users", 3, "partial", True),
    Module("permissions", "Permissions", "lock", 3),
    Module("network", "Network", "network", 3),
    Module("firewall", "Firewall", "shield", 4),
    Module("processes", "Processes", "cpu", 3),
    Module("services", "Services", "server", 3),
    Module("logs", "Logs", "file-text", 3),
    Module("packages", "Packages", "package", 4),
    Module("scheduler", "Scheduler", "clock", 4),
    Module("storage", "Storage", "hard-drive", 4),
    Module("encryption", "Encryption", "key", 5),
    Module("compression", "Compression", "archive", 5),
    Module("backup", "Backup", "save", 5),
    Module("integrity", "Integrity", "check-shield", 5),
    Module("commands", "Command Guide", "terminal", 6),
    Module("audit", "Audit", "list", 6),
)

BY_ID = {m.id: m for m in MODULES}
