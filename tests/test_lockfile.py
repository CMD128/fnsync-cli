"""单实例锁：第二个进程拿不到；释放后能再拿。"""
from __future__ import annotations

import os

from fnsync import lockfile


def test_acquire_and_release(tmp_path):
    p = str(tmp_path / "serve.lock")
    a = lockfile.acquire(p)
    assert a is not None
    try:
        assert lockfile.acquire(p) is None          # 同进程第二次也拿不到
        assert lockfile.holder(p) == str(os.getpid())
    finally:
        a.close()
    b = lockfile.acquire(p)
    assert b is not None
    b.close()
