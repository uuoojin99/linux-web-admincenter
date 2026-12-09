"""TUI 테스트용 가짜 화면: 글자 격자에 그리고, 미리 넣은 키를 차례로 돌려준다."""
from lac.tui.term import char_width, clip


class OutOfKeys(BaseException):  # 앱의 except Exception 에 잡히지 않게
    pass


class FakeTerm:
    def __init__(self, keys=(), h=24, w=80):
        self.h, self.w = h, w
        self.keys = list(keys)
        self.grid = [[" "] * w for _ in range(h)]
        self.attrs = [["normal"] * w for _ in range(h)]
        self.frames = 0
        self.cursor = None
        self.snapshots = []

    def size(self):
        return self.h, self.w

    def clear(self):
        self.grid = [[" "] * self.w for _ in range(self.h)]
        self.attrs = [["normal"] * self.w for _ in range(self.h)]

    def put(self, y, x, text, attr="normal"):
        if y < 0 or y >= self.h or x >= self.w:
            return
        for ch in clip(text, self.w - x, ""):
            cw = char_width(ch)
            if x + cw > self.w:
                break
            self.grid[y][x] = ch
            self.attrs[y][x] = attr
            if cw == 2:
                self.grid[y][x + 1] = ""
            x += cw

    def refresh(self):
        self.frames += 1

    def show_cursor(self, y=None, x=None):
        self.cursor = None if y is None else (y, x)

    def getkey(self, timeout_ms=1000):
        self.snapshots.append(self.text())
        if not self.keys:
            raise OutOfKeys()
        k = self.keys.pop(0)
        if callable(k):
            return k()
        return k

    def lines(self):
        return ["".join(r) for r in self.grid]

    def text(self):
        return "\n".join(self.lines())

    def width_ok(self):
        """모든 줄의 표시 너비가 화면 너비 이하인지."""
        from lac.tui.term import width
        return all(width(l) <= self.w for l in self.lines())


def typed(s):
    return list(s)
