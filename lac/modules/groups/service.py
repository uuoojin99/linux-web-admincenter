"""Groups 서비스 계층. 웹과 TUI(Phase 7)가 공통으로 사용한다."""
import collectors


def list_groups():
    return collectors.get_groups()
