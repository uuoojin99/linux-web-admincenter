"""Dashboard 서비스 계층. Phase 2 에서 CPU/메모리/디스크/네트워크 지표를 추가한다."""
import collectors


def system_info():
    return collectors.get_system_info()
