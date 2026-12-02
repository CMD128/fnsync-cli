"""TOTP：RFC 6238 官方测试向量 + otpauth 解析。"""
from __future__ import annotations

import pytest

from fnsync import totp

SEC = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"      # base32("12345678901234567890")


@pytest.mark.parametrize("ts,code", [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
])
def test_rfc6238_vectors(ts, code):
    assert totp.hotp(SEC, ts // 30, 8) == code


def test_six_digits_and_window():
    assert len(totp.totp(SEC, at=1111111109)) == 6
    T = 1111111110                      # 落在窗口中间
    a = totp.totp(SEC, at=T)
    b = totp.totp(SEC, at=T + 10)       # 同一个 30s 窗口
    c = totp.totp(SEC, at=T + 30)       # 下一个窗口
    assert a == b and a != c


def test_from_otpauth():
    url = "otpauth://totp/fnOS:test@DEMO-NAS?algorithm=SHA1&digits=6&issuer=fnOS&period=30&secret=ABC234"
    assert totp.from_otpauth(url) == "ABC234"


def test_padding_tolerated():
    # 长度不是 8 的倍数也要能解（base32 补 =）
    assert totp.hotp("MZXW6", 0) == totp.hotp("MZXW6===", 0)
