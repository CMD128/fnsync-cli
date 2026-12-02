"""页面里的 onclick 必须真的有对应函数。

这条是补漏的：加日志页时把 `loadLog/logSearch/logPage` 的调用写进了模板，
定义那一段却没插进去——浏览器里点一下才报 ReferenceError。静态查一遍最省事。
"""
from __future__ import annotations

import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "fnsync", "web", "index.html")

BUILTINS = {"alert", "confirm", "prompt", "show", "hide", "window", "document"}


def page() -> str:
    return open(PAGE, encoding="utf-8").read()


def defined_names(src: str) -> set[str]:
    names = set(re.findall(r"\bfunction\s+([A-Za-z_$][\w$]*)", src))
    names |= set(re.findall(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", src))
    return names


def called_names(src: str) -> set[str]:
    out = set()
    for attr in re.findall(r'on\w+="([^"]+)"', src):
        # 只算自由函数调用，方法调用（document.getElementById）不算
        out |= set(re.findall(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(", attr))
    return out


def test_every_handler_exists():
    src = page()
    have = defined_names(src)
    missing = sorted(n for n in called_names(src) - have - BUILTINS)
    assert not missing, f"页面里调用了没定义的函数: {missing}"


def test_no_absolute_urls_to_local_service():
    """页面里不该出现写死的后端地址。"""
    src = page()
    assert "http://127.0.0.1:8787" not in src
    assert "fetch('http" not in src


def test_page_has_no_emoji():
    src = page()
    bad = [c for c in src if 0x1F300 <= ord(c) <= 0x1FAFF or 0x2600 <= ord(c) <= 0x27BF]
    assert not bad, f"页面里有 emoji: {bad}"


def test_page_has_no_debug_bar():
    """回归：主界面底部那排调试按钮已移除，只在设置页的折叠区里。"""
    src = page()
    assert "调试工具" in src
    assert '<div class="bar">' not in src
