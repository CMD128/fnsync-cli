"""单实例锁：同一个用户只允许跑一个 GUI/服务进程。

用 `flock` 而不是 pid 文件——进程被 kill -9 时内核会自动释放，不会留下"假占用"。
锁文件放在 `~/.lnxsync/serve.lock`，内容是持有者 pid，方便排查。
"""
from __future__ import annotations

import os

try:
    import fcntl
except ImportError:                      # Windows 上没有 fcntl，退化成功
    fcntl = None

DEFAULT = os.path.join(os.path.expanduser("~/.lnxsync"), "serve.lock")


def acquire(path: str | None = None):
    """拿到锁返回文件对象（要一直持有），拿不到返回 None。"""
    if fcntl is None:
        return _Null()
    p = path or DEFAULT
    os.makedirs(os.path.dirname(p), exist_ok=True)
    # 注意：这里绝不能用 "w"——第二个实例一打开就会把持有者的 pid 截断掉，
    # 拿不到锁的同时还破坏了排查线索（这个 bug 就是被 test_lockfile 抓出来的）。
    f = open(p, "a+")
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    f.seek(0)
    f.truncate()
    f.write(str(os.getpid()))
    f.flush()
    return f


def holder(path: str | None = None) -> str:
    """读锁文件里的 pid（拿不到锁时用来提示"谁在占着"）。"""
    try:
        return open(path or DEFAULT).read().strip()
    except Exception:
        return ""


class _Null:
    def close(self):        # 兼容 with / close 调用
        pass
