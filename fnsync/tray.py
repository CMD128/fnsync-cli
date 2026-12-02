#!/usr/bin/env python3
"""tray.py —— 托盘图标（可选依赖，缺了就降级）。

Linux 下托盘要么走 AppIndicator/StatusNotifier，要么走 XEmbed。这里用 `pystray`：
    pip install pystray pillow
没装时 start() 返回 {"ok": False, "reason": "..."}，界面照常工作，只是没有托盘。

用法（GUI 里）：
    import tray; tray.start(open_ui=lambda: webbrowser.open(url), on_quit=server_stop)
"""
from __future__ import annotations

import threading

_state = {"thread": None, "icon": None, "ok": False}


def available() -> dict:
    try:
        import pystray  # noqa: F401
        from PIL import Image  # noqa: F401
    except Exception as e:
        return {"ok": False, "reason": f"缺少依赖：{type(e).__name__}: {e}（pip install pystray pillow）"}
    return {"ok": True}


def _icon_image():
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([4, 4, 60, 60], radius=14, fill=(43, 108, 246, 255))
    d.rectangle([18, 22, 46, 30], fill=(255, 255, 255, 255))
    d.rectangle([18, 34, 46, 42], fill=(255, 255, 255, 255))
    return img


def start(open_ui=None, on_quit=None, title="飞牛同步") -> dict:
    st = available()
    if not st["ok"]:
        return st
    if _state["thread"] and _state["thread"].is_alive():
        return {"ok": True, "reason": "已在运行"}

    import pystray

    def _open(icon, item):
        if open_ui:
            threading.Thread(target=open_ui, daemon=True).start()

    def _quit(icon, item):
        try:
            icon.stop()
        finally:
            if on_quit:
                on_quit()

    menu = pystray.Menu(
        pystray.MenuItem("打开界面", _open, default=True),
        pystray.MenuItem("退出", _quit),
    )
    icon = pystray.Icon("lnxsync", _icon_image(), title, menu)
    th = threading.Thread(target=icon.run, daemon=True)
    _state.update(thread=th, icon=icon, ok=True)
    th.start()
    return {"ok": True}


def stop() -> None:
    icon = _state.get("icon")
    if icon:
        try:
            icon.stop()
        except Exception:
            pass
    _state.update(icon=None, thread=None, ok=False)
