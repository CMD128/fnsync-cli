#!/usr/bin/env python3
"""totp.py —— RFC 6238 动态码（动手写 20 行，省一个依赖）。

飞牛账号开了两步验证时，`user.login` 会回一坨 2FA 信息：

    {"isTwofaEnforced": true, "isBindTwofaSecret": false,
     "twofaSecret": "<base32>", "otpauth": "otpauth://totp/fnOS:user@host?...",
     "accessToken": "...", "result": "succ"}

`isBindTwofaSecret=false` 表示这个账号还没绑定过（服务端把准备绑的 secret 给你），
绑定之后每次登录都要带 6 位动态码。这里只负责算码，绑定/登录流程在 core 里。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time


def hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32.strip().upper() + "=" * (-len(secret_b32.strip()) % 8))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp(secret_b32: str, at: float | None = None, period: int = 30, digits: int = 6) -> str:
    ts = time.time() if at is None else at
    return hotp(secret_b32, int(ts // period), digits)


def remaining(period: int = 30) -> int:
    return period - int(time.time() % period)


def from_otpauth(url: str) -> str:
    """从 otpauth:// URL 里抠 secret（GUI 直接贴 otpauth 也能用）。"""
    from urllib.parse import parse_qs, urlparse
    q = parse_qs(urlparse(url).query)
    return (q.get("secret") or [""])[0]
