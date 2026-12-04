"""fnsync —— 飞牛同步（fnOS Sync）的 Linux 客户端。

协议实现来自对官方 Windows 客户端 0.2.3 与 NAS 侧 sync_server 0.20.x 的
黑盒分析，详见 docs/。对外只暴露少量入口，内部模块可以自由重构：

    from fnsync import connect, Session, login, handshake, build_x_sign

命令行：

    python3 -m fnsync login|travel|get|serve
"""
from __future__ import annotations

__version__ = "0.26.0"

from .core import (  # noqa: F401
    Session,
    TwofaRequired,
    Data,
    connect,
    login,
    handshake,
    load_cfg,
    main,
    safe_delete,
)
from .sign import (  # noqa: F401
    AEAD_KEY,
    SIGN_KEY,
    SIGN_PREFIX,
    build_x_sign,
    compute_sign,
    probe_offsets,
    resume_checksum,
)

__all__ = [
    "__version__",
    "Session", "TwofaRequired", "Data", "connect", "login", "handshake", "load_cfg", "main", "safe_delete",
    "AEAD_KEY", "SIGN_KEY", "SIGN_PREFIX", "build_x_sign", "compute_sign",
    "probe_offsets", "resume_checksum",
]
