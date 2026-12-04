"""`fnsync demo` 必须真的能跑通（它是陌生人的第一印象）。"""
from __future__ import annotations

import io

from fnsync import demo


def test_demo_runs_offline():
    buf = io.StringIO()
    assert demo.run(buf) == 0
    out = buf.getvalue()
    for must in ("x-sign", "续传校验", "过滤规则", "冲突副本", "两步验证码", "mDNS"):
        assert must in out, must
    assert "签名一致" in out
    assert "330" not in out and "Traceback" not in out


def test_demo_sample_mdns_is_parseable():
    recs = demo._sample_mdns()
    from fnsync import discovery
    parsed = discovery.parse_packet(recs)
    kinds = {r[1]: r[2] for r in parsed}
    assert kinds[33] == ("DEMO-NAS.local", 5666)
    assert kinds[16]["https"] == "5667"
    assert kinds[1] == "192.168.1.10"
