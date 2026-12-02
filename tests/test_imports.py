"""打包后的导入纪律：包内模块只能用相对导入。

绝对导入（`import sync_core`）在源码目录里跑得通、装成包就 ModuleNotFoundError，
而且函数里的这种导入只有跑到那一行才炸——用 AST 静态查一遍最省事。
"""
from __future__ import annotations

import ast
import os

import pytest

PKG = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INTERNAL = {"sign", "progress", "sync_core", "sync_engine", "auto_sync", "tasks",
            "limits", "autostart", "tray", "webui", "ws_events", "travel_parse",
            "fsbrowse", "lockfile", "core"}


def _modules():
    root = os.path.join(PKG, "fnsync")
    for base, _, files in os.walk(root):
        for f in files:
            if f.endswith(".py"):
                yield os.path.join(base, f)


def test_no_absolute_internal_imports():
    bad = []
    for path in _modules():
        tree = ast.parse(open(path).read(), filename=path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in INTERNAL:
                        bad.append(f"{os.path.relpath(path, PKG)}:{node.lineno} import {a.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module in INTERNAL:
                    bad.append(f"{os.path.relpath(path, PKG)}:{node.lineno} from {node.module}")
    assert not bad, "包内绝对导入：" + "; ".join(bad)


def test_every_module_imports():
    import importlib
    import pkgutil

    import fnsync
    for m in pkgutil.iter_modules(fnsync.__path__):
        importlib.import_module("fnsync." + m.name)


def test_package_has_no_sys_path_hacks():
    for path in _modules():
        src = open(path).read()
        assert "sys.path.insert" not in src, os.path.relpath(path, PKG)
