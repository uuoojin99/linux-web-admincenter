"""Users 서비스 계층. 웹과 TUI(Phase 7)가 공통으로 사용한다.

조회는 기존 collectors.py(getent passwd / getent group / id)를 그대로 사용한다.
"""
import collectors


def list_users():
    return collectors.get_users()


def user_detail(name: str):
    # collectors.get_user_detail 은 getent passwd 에 존재하는 이름만 id 로 조회함
    return collectors.get_user_detail(name)
