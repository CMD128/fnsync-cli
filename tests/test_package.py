"""包的对外形状：版本、导出的名字、入口点。"""
from __future__ import annotations

import os

import fnsync

try:                       # 3.11+ 自带；3.10 用 tomli（dev 依赖里带环境标记）
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib


def test_version_matches_pyproject():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    meta = tomllib.load(open(os.path.join(root, "pyproject.toml"), "rb"))
    assert meta["project"]["version"] == fnsync.__version__


def test_public_exports():
    for name in ("Session", "connect", "login", "handshake", "build_x_sign",
                 "resume_checksum", "probe_offsets", "main", "safe_delete"):
        assert hasattr(fnsync, name), name
    assert fnsync.Data is fnsync.Session       # 历史别名


def test_entry_point_target():
    from fnsync import core
    assert callable(core.main)


def test_package_ships_web_page():
    here = os.path.dirname(os.path.abspath(fnsync.__file__))
    assert os.path.exists(os.path.join(here, "web", "index.html"))
