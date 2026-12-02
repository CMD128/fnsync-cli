#!/usr/bin/env python3
"""飞牛同步 x-sign 内层 sign 的完整算法（2026-12-01 逆向确定）

sign = hex( HMAC-SHA256( KEY, MSG ) )

MSG = f"{PREFIX}_{path}_{nonce}_{timestamp_ms}_{sha256(sessionid).hex()}"

其中：
  KEY    = b"zF01TfcmzRhmcs3qlzk4zh36nC"   （26 字节，服务端验签用同一把）
  PREFIX = "Fb93ZNftshbftT9143nbFtf8Md"     （26 字符，账号级常量；本实验账号实测恒定）
  path   = 请求路径，如 "/sync/event/register"
  nonce  = 十进制整数（与明文里的 nonce= 一致）
  timestamp_ms = 毫秒时间戳（与明文里的 timestamp= 一致）
  sessionid    = x-sessionid 头（UUID 文本）

x-sign 头 = base64( nonce12 ‖ ChaCha20-Poly1305(K_aead, nonce12, "nonce=..&timestamp=..&sign=..") )
K_aead = b"Aef72m9S13^pOmz37PRh10INt2v0x#bn"

证据链见 docs/97 §84–§86 与 docs/98 附六。
"""
import base64
import hashlib
import hmac
import os
import time

SIGN_KEY = b"zF01TfcmzRhmcs3qlzk4zh36nC"
SIGN_PREFIX = "Fb93ZNftshbftT9143nbFtf8Md"
AEAD_KEY = b"Aef72m9S13^pOmz37PRh10INt2v0x#bn"


def compute_sign(sessionid: str, nonce: int, timestamp_ms: int, path: str) -> str:
    digest = hashlib.sha256(sessionid.encode()).hexdigest()
    msg = f"{SIGN_PREFIX}_{path}_{nonce}_{timestamp_ms}_{digest}".encode()
    return hmac.new(SIGN_KEY, msg, hashlib.sha256).hexdigest()


def build_x_sign(sessionid: str, path: str, nonce: int = None, timestamp_ms: int = None) -> str:
    nonce = nonce if nonce is not None else int.from_bytes(os.urandom(4), "big") % 90000000 + 1000000
    timestamp_ms = timestamp_ms if timestamp_ms is not None else int(time.time() * 1000)
    sign = compute_sign(sessionid, nonce, timestamp_ms, path)
    plaintext = f"nonce={nonce}&timestamp={timestamp_ms}&sign={sign}".encode()
    n12 = os.urandom(12)
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    ct = ChaCha20Poly1305(AEAD_KEY).encrypt(n12, plaintext, None)
    return base64.b64encode(n12 + ct).decode()


if __name__ == "__main__":
    import sys
    sid = sys.argv[1] if len(sys.argv) > 1 else "11111111-2222-3333-4444-555555555555"
    path = sys.argv[2] if len(sys.argv) > 2 else "/sync/event/register"
    print("sign     =", compute_sign(sid, 42424242, 1796057137607, path))
    print("x-sign   =", build_x_sign(sid, path)[:40] + "...")
