"""目录浏览器：只列目录、跳过隐藏项、路径不存在时兜底到 home。"""
from __future__ import annotations

import os

from fnsync import fsbrowse


def test_listing(tmp_path):
    (tmp_path / "alpha").mkdir()
    (tmp_path / "beta").mkdir()
    (tmp_path / ".hidden").mkdir()
    (tmp_path / "file.txt").write_text("x")

    r = fsbrowse.listing(str(tmp_path))
    assert r["ok"] is True
    assert [d["name"] for d in r["dirs"]] == ["alpha", "beta"]     # 排序且无隐藏/文件
    assert r["dirs"][0]["path"] == os.path.join(str(tmp_path), "alpha")
    assert r["parent"] == os.path.dirname(str(tmp_path))


def test_missing_path_falls_back_to_home():
    r = fsbrowse.listing("/definitely/not/here")
    assert r["ok"] is True
    assert r["path"] == os.path.abspath(os.path.expanduser("~"))


def test_limit(tmp_path):
    for i in range(5):
        (tmp_path / f"d{i}").mkdir()
    r = fsbrowse.listing(str(tmp_path), limit=2)
    assert len(r["dirs"]) == 2 and r["truncated"] is True
