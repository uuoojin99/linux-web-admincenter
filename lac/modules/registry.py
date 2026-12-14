"""18개 관리 모듈 정의.

status
  partial : 일부 기능 구현(조회 등). 구현 범위는 화면의 '구현 범위' 안내에 표시
  planned : 미구현. 공통 '준비 중' 페이지가 연결됨
  done    : 요청서 기능 전체 구현. needs_helper 모듈의 변경 기능은 root helper 설치 후 동작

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
    needs_helper: bool = False   # 변경 기능이 root helper 를 필요로 함 (미설치 시 안내 표시)
    readonly: bool = False       # 조회 전용 모듈

    @property
    def path(self) -> str:
        return f"/{self.id}"   # 대시보드도 /dashboard (메인 / 는 서버 목록, Phase 10)


MODULES: tuple[Module, ...] = (
    Module("dashboard", "Dashboard", "gauge", 2, "done", True, readonly=True),
    Module("users", "Users", "user", 3, "done", True, needs_helper=True),
    Module("groups", "Groups", "users", 3, "done", True, needs_helper=True),
    Module("permissions", "Files & Permissions", "lock", 3, "done", True, needs_helper=True),
    Module("network", "Network", "network", 3, "done", True, needs_helper=True),
    Module("firewall", "Firewall", "shield", 4, "done", True, needs_helper=True),
    Module("processes", "Processes", "cpu", 3, "done", True, needs_helper=True),
    Module("services", "Services", "server", 3, "done", True, needs_helper=True),
    Module("logs", "Logs", "file-text", 3, "done", True, readonly=True),
    Module("packages", "Packages", "package", 4, "done", True, needs_helper=True),
    Module("scheduler", "Scheduler", "clock", 4, "done", True, needs_helper=True),
    Module("storage", "Storage", "hard-drive", 4, "done", True, needs_helper=True),
    Module("encryption", "Encryption", "key", 5, "done", True, needs_helper=True),
    Module("compression", "Compression", "archive", 5, "done", True),
    Module("backup", "Backup", "save", 5, "done", True, needs_helper=True),
    Module("integrity", "Integrity", "check-shield", 5, "done", True),
    Module("commands", "Command Guide", "terminal", 6, "done", True, readonly=True),
    Module("audit", "Audit", "list", 6, "done", True, readonly=True),
)

BY_ID = {m.id: m for m in MODULES}
