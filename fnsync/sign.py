#!/usr/bin/env python3
"""sign.py —— 飞牛同步鉴权原语的唯一来源。

以前 `SIGN_KEY / SIGN_PREFIX / AEAD_KEY / compute_sign / build_x_sign` 在
`core.py` 与 `ws_events.py` 曾经各写一份（`tools/` 里还有两份），改一处就会静默失配。
现在都从这里 import。

协议（详见 docs/97）：
    x-sign 明文 = `nonce=<n>&timestamp=<ms>&sign=<64hex>`
    sign        = hex(HMAC-SHA256(SIGN_KEY, f"{PREFIX}_{path}_{nonce}_{ts}_{sha256(sessionid).hex()}"))
    x-sign 传输 = base64( nonce12 ‖ ChaCha20-Poly1305(AEAD_KEY, nonce12, 明文) )
    x-client    = base64( 12×00 ‖ ChaCha20-Poly1305(AEAD_KEY, 12×00, 自己的 X25519 公钥) )
    ServerPubKey= 12×00 ‖ ChaCha20-Poly1305(AEAD_KEY, 12×00, 服务端 X25519 公钥)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

SIGN_KEY = b"zF01TfcmzRhmcs3qlzk4zh36nC"
SIGN_PREFIX = "Fb93ZNftshbftT9143nbFtf8Md"
AEAD_KEY = b"Aef72m9S13^pOmz37PRh10INt2v0x#bn"


def compute_sign(sessionid: str, nonce: int, ts_ms: int, path: str) -> str:
    """内层 sign：HMAC-SHA256，全局常量密钥（换账号同样有效）。"""
    digest = hashlib.sha256(sessionid.encode()).hexdigest()
    msg = f"{SIGN_PREFIX}_{path}_{nonce}_{ts_ms}_{digest}".encode()
    return hmac.new(SIGN_KEY, msg, hashlib.sha256).hexdigest()


def build_x_sign(sessionid: str, path: str, nonce: int, ts_ms: int) -> str:
    """x-sign 头：AEAD 封一层，明文是 `nonce=..&timestamp=..&sign=..`。"""
    sign = compute_sign(sessionid, nonce, ts_ms, path)
    pt = f"nonce={nonce}&timestamp={ts_ms}&sign={sign}".encode()
    n12 = os.urandom(12)
    return base64.b64encode(n12 + ChaCha20Poly1305(AEAD_KEY).encrypt(n12, pt, None)).decode()


def seal_pubkey(pub: bytes) -> bytes:
    """用固定 AEAD_KEY + 12 零 nonce 封 32 字节 X25519 公钥（x-client / ServerPubKey 共用）。"""
    n12 = bytes(12)
    return n12 + ChaCha20Poly1305(AEAD_KEY).encrypt(n12, pub, None)


def unseal_pubkey(blob: bytes):
    """解封对方公钥；容忍 60B 封包的三种切法（实测服务端用「12 零 nonce + 48B ct」）。"""
    for n12, body in ((blob[:12], blob[12:]), (bytes(12), blob), (blob[-12:], blob[:-12])):
        try:
            return ChaCha20Poly1305(AEAD_KEY).decrypt(n12, body, None)
        except Exception:
            continue
    return None


def resume_checksum(content: bytes, offset: int, window: int = 4096) -> str:
    """续传校验值 = md5(已上传前缀的最后 4096 字节)。

    服务端在 GET /sync/upload 的响应头 `x-diffmd5` 里给的就是这个值；
    续传时把它放进 POST /sync/genapply 的 `x-checksum`。
    """
    import hashlib
    seg = content[max(0, offset - window):offset]
    return hashlib.md5(seg).hexdigest() if seg else ""


def probe_offsets(content: bytes, offset: int, window: int = 4096, steps: int = 4):
    """从 offset 起按 window 向下试探，产出 (k, md5(content[k-window:k]))。

    只用于**诊断**：服务端不接受 rewind（实测 x-offset 小于 temp 长度会直接断连），
    所以命中也不能拿来续传；它的价值是区分"本地文件变了"还是"temp 不是当前内容的前缀"。
    """
    for i in range(1, steps + 1):
        k = offset - i * window
        if k <= 0:
            break
        yield k, resume_checksum(content, k, window)
