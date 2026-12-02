"""鉴权原语与续传校验的回归测试。

`samples.jsonl` 里的期望值都是从真实 NAS 抓的（见 lab/oracle/README.md）。
`oracle-cut.bin` 是 8 MiB 随机文件，体积原因不入库；缺文件时跳过对应样本。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from fnsync import sign

HERE = os.path.dirname(os.path.abspath(__file__))
ORACLE = os.path.join(os.path.dirname(HERE), "lab", "oracle")


def _samples():
    with open(os.path.join(ORACLE, "samples.jsonl")) as f:
        return [json.loads(x) for x in f if x.strip()]


def test_resume_checksum_samples():
    """续传校验值 = md5(前缀最后 4096 字节)，对真实抓到的样本逐个核对。"""
    big_path = os.path.join(ORACLE, "oracle-cut.bin")
    big = open(big_path, "rb").read() if os.path.exists(big_path) else None
    pat = (bytes(range(256)) * 1200)[:120000]
    checked = 0
    for s in _samples():
        if s.get("file") == "oracle-cut.bin":
            if big is None:
                continue
            content = big
        else:
            content = pat
        assert sign.resume_checksum(content, s["offset"]) == s["checksum"]
        checked += 1
    assert checked >= 1, "至少应有一个不需要 oracle-cut.bin 的样本"


def test_resume_checksum_window():
    content = bytes(range(256)) * 64
    # 窗口边缘：offset 小于窗口时只取前面的部分
    assert sign.resume_checksum(content, 100) == hashlib.md5(content[:100]).hexdigest()
    assert sign.resume_checksum(content, 0) == ""
    # 默认窗口正好是 4096
    assert sign.resume_checksum(content, 4096) == hashlib.md5(content[:4096]).hexdigest()


def test_probe_offsets():
    content = bytes(range(256)) * 80
    got = list(sign.probe_offsets(content, 16384, 4096, 3))
    assert [k for k, _ in got] == [12288, 8192, 4096]
    for k, ck in got:
        assert ck == sign.resume_checksum(content, k)
    # 到 0 就停
    assert list(sign.probe_offsets(content, 4096, 4096, 3)) == []


def test_compute_sign_is_deterministic():
    a = sign.compute_sign("sid-1", 123456, 1700000000000, "/sync/genapply")
    b = sign.compute_sign("sid-1", 123456, 1700000000000, "/sync/genapply")
    assert a == b
    assert len(a) == 64
    # 任何一个输入变了都要变
    assert a != sign.compute_sign("sid-2", 123456, 1700000000000, "/sync/genapply")
    assert a != sign.compute_sign("sid-1", 123457, 1700000000000, "/sync/genapply")
    assert a != sign.compute_sign("sid-1", 123456, 1700000000001, "/sync/genapply")
    assert a != sign.compute_sign("sid-1", 123456, 1700000000000, "/sync/gendiff")


def test_build_x_sign_roundtrip():
    blob = sign.build_x_sign("sid-1", "/sync/genapply", 424242, 1700000000000)
    raw = base64.b64decode(blob)
    n12, ct = raw[:12], raw[12:]
    plain = ChaCha20Poly1305(sign.AEAD_KEY).decrypt(n12, ct, None).decode()
    assert plain.startswith("nonce=424242&timestamp=1700000000000&sign=")
    assert plain.rsplit("sign=", 1)[1] == sign.compute_sign(
        "sid-1", 424242, 1700000000000, "/sync/genapply")


def test_pubkey_seal_roundtrip():
    pub = os.urandom(32)
    sealed = sign.seal_pubkey(pub)
    assert len(sealed) == 12 + 32 + 16          # nonce + ct(+tag)
    assert sign.unseal_pubkey(sealed) == pub


def test_unseal_tolerates_layouts():
    """服务端 60 字节封包有三种切法，unseal 都要能开。"""
    pub = os.urandom(32)
    n12 = bytes(12)
    ct = ChaCha20Poly1305(sign.AEAD_KEY).encrypt(n12, pub, None)
    for blob in (n12 + ct, ct + n12):
        assert sign.unseal_pubkey(blob) == pub
    assert sign.unseal_pubkey(b"\x00" * 60) is None


def test_unknown_bytes_raise():
    with pytest.raises(Exception):
        ChaCha20Poly1305(sign.AEAD_KEY).decrypt(bytes(12), b"\x00" * 48, None)
