"""进度表：GUI 进度条读的就是这些字段。"""
from __future__ import annotations

import pytest

from fnsync import progress


@pytest.fixture(autouse=True)
def clean():
    progress.STATE.clear()
    yield
    progress.STATE.clear()


def test_lifecycle():
    progress.begin("t1", total_files=2, total_bytes=1000)
    s = progress.snapshot("t1")
    assert s["active"] is True and s["percent"] == 0.0

    progress.file_start("t1", "a.bin", 400)
    progress.bytes_done("t1", 200, 400)
    s = progress.snapshot("t1")
    assert s["percent"] == 50.0 and s["rel"] == "a.bin" and s["sent"] == 200

    progress.bytes_done("t1", 300, 400, offset=100)
    s = progress.snapshot("t1")
    assert s["resumed"] is True and s["offset"] == 100

    progress.file_done("t1", "a.bin", 400)
    progress.file_start("t1", "b.bin", 600)
    progress.bytes_done("t1", 300, 600)
    s = progress.snapshot("t1")
    assert s["percent"] == 50.0 and s["bytes_done"] == 400

    progress.finish("t1", True, "完成")
    s = progress.snapshot("t1")
    assert s["active"] is False and s["phase"] == "done" and s["msg"] == "完成"


def test_finish_failed():
    progress.begin("t2")
    progress.finish("t2", False, "2 个失败")
    assert progress.snapshot("t2")["phase"] == "failed"


def test_unknown_key_is_noop():
    assert progress.snapshot("nope") is None
    progress.file_start("nope", "x", 1)      # 不抛
    progress.bytes_done("nope", 1, 1)
    progress.file_done("nope", "x", 1)
    progress.finish("nope")
    assert progress.snapshot("nope") is None


def test_total_byte_fallback():
    """没有单文件大小时退回整轮字节进度。"""
    progress.begin("t3", total_files=3, total_bytes=1000)
    progress.file_done("t3", "a", 250)
    progress.file_start("t3", "b", 0)
    assert progress.snapshot("t3")["percent"] == 25.0


def test_trim_keeps_recent():
    for i in range(progress.KEEP + 10):
        progress.begin(f"k{i}")
    assert len(progress.STATE) <= progress.KEEP + 1
