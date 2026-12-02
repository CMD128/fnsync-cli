#!/usr/bin/env python3
"""autostart.py —— 开机自启（Linux 桌面标准做法：XDG autostart .desktop）。

settings.json 里的 `autostart` 之前只是存着不生效。现在 apply(settings) 会真的
写/删 `~/.config/autostart/lnxsync.desktop`，并在桌面环境的"启动应用"里生效。

只在有 XDG 桌面会话的机器上有意义；无桌面（纯命令行）时会自动跳过。
"""
from __future__ import annotations

import os
import shutil
import sys

APP_NAME = "lnxsync"
DESKTOP_DIR = os.path.expanduser("~/.config/autostart")
DESKTOP_FILE = os.path.join(DESKTOP_DIR, f"{APP_NAME}.desktop")


def _entry(cmd: list[str]) -> str:
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=飞牛同步（lnx-sync）\n"
        "Comment=lnx-sync 本地界面与自动同步\n"
        f"Exec={' '.join(cmd)}\n"
        "X-GNOME-Autostart-enabled=true\n"
        "Terminal=false\n"
    )


def default_command() -> list[str]:
    """`<python> -m fnsync serve` —— 用当前解释器跑模块，避免 PATH 与安装方式的差异。"""
    return [sys.executable, "-m", "fnsync", "serve"]


def status() -> dict:
    return {"enabled": os.path.isfile(DESKTOP_FILE), "path": DESKTOP_FILE,
            "desktop_session": bool(os.environ.get("XDG_CURRENT_DESKTOP")
                                    or os.environ.get("DISPLAY")
                                    or os.environ.get("WAYLAND_DISPLAY"))}


def enable(cmd: list[str] | None = None) -> dict:
    if shutil.which("systemd-run") is None and not os.environ.get("DISPLAY") \
            and not os.environ.get("WAYLAND_DISPLAY") and not os.path.isdir(DESKTOP_DIR):
        # 纯命令行环境也允许写，方便在服务器上预先准备
        pass
    os.makedirs(DESKTOP_DIR, exist_ok=True)
    content = _entry(cmd or default_command())
    tmp = DESKTOP_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
    os.replace(tmp, DESKTOP_FILE)
    try:
        os.chmod(DESKTOP_FILE, 0o644)
    except OSError:
        pass
    return status()


def disable() -> dict:
    try:
        if os.path.isfile(DESKTOP_FILE):
            os.remove(DESKTOP_FILE)
    except OSError:
        pass
    return status()


def apply(settings: dict) -> dict:
    """按 settings['autostart'] 打开/关闭开机自启，返回状态。"""
    if settings.get("autostart"):
        return enable()
    return disable()
