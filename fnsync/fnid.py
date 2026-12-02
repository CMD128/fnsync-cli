#!/usr/bin/env python3
"""fnid.py —— 把 FN ID（飞牛的公网标识）解析成中继地址。

公开接口（实测 2026-12-02）：

    POST https://fnos.net/api/v1/fn/con      body: {"fnId":"xxx"}
    authx: nonce=<6位>&timestamp=<ms>&sign=<32hex>
    sign = md5( PREFIX + "_" + path + "_" + nonce + "_" + ts + "_" + md5(body) + "_" + API_KEY )

给对了返回 `{"code":0,"data":{"fn":["xxx.fnos.net:443"]}}`；
签名不对是 `{"code":5000,"msg":"invalid sign"}`；
FN ID 不存在是 `{"code":3000037,"msg":"Not Found Error"}`。

所以这个模块能做的只有**解析地址**：拿到 `host:port` 之后，数据面能不能过去，
取决于那台设备的中继有没有把 `/sync/*` 转发出去——这一段只能在真实 FN ID 上验证。
"""
from __future__ import annotations

import hashlib
import json
import random
import ssl
import time
import urllib.request

PREFIX = "NDzZTVxnRKP8Z0jXg1VAMonaG8akvh"
API_KEY = "zIGtkc3dqZnJpd29qZXJqa2w7c"
PATH = "/api/v1/fn/con"
CONNECT_DOMAINS = ("fnos.net", "5ddd.com")

CTX = ssl.create_default_context()

# 服务端业务码
CODE_OK = 0
CODE_BAD_SIGN = 5000
CODE_NOT_FOUND = 3000037


class FnidError(RuntimeError):
    """解析失败：code/message 原样带出来，别吞。"""

    def __init__(self, msg, code=None, domain=None):
        super().__init__(msg)
        self.code = code
        self.domain = domain


def make_sign(body: str, nonce: str, ts: int, path: str = PATH) -> str:
    inner = hashlib.md5(body.encode()).hexdigest()
    raw = f"{PREFIX}_{path}_{nonce}_{ts}_{inner}_{API_KEY}"
    return hashlib.md5(raw.encode()).hexdigest()


def _one(domain: str, fnid: str, timeout: float) -> dict:
    body = json.dumps({"fnId": fnid}, separators=(",", ":"))
    nonce = f"{random.randrange(100000, 1000000):06d}"
    ts = int(time.time() * 1000)
    sign = make_sign(body, nonce, ts)
    req = urllib.request.Request(
        f"https://{domain}{PATH}", body.encode(),
        {"content-type": "application/json",
         "authx": f"nonce={nonce}&timestamp={ts}&sign={sign}"})
    with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
        payload = r.read()
    try:
        data = json.loads(payload)
    except Exception:
        raise FnidError(f"返回不是 JSON: {payload[:120]!r}", domain=domain)
    code = data.get("code")
    if code == CODE_BAD_SIGN:
        raise FnidError("签名被拒（接口可能改过算法）", code=code, domain=domain)
    if code != CODE_OK:
        raise FnidError(data.get("msg") or f"code={code}", code=code, domain=domain)
    fn = ((data.get("data") or {}).get("fn") or [])
    if not fn:
        raise FnidError("接口没给出中继地址", code=code, domain=domain)
    addr = fn[0]
    host, _, port = addr.rpartition(":")
    if not host:                       # 没有端口就当 443
        host, port = addr, "443"
    return {"fnid": fnid, "address": addr, "host": host, "port": int(port or 443),
            "domain": domain, "raw": data}


def resolve(fnid: str, timeout: float = 8.0, domains=CONNECT_DOMAINS) -> dict:
    """按顺序试域名，第一个成功的返回；全失败时抛最后一个错误。"""
    fnid = (fnid or "").strip()
    if not fnid:
        raise FnidError("FN ID 不能为空")
    last = None
    for d in domains:
        try:
            return _one(d, fnid, timeout)
        except FnidError as e:
            last = e
            if e.code == CODE_NOT_FOUND:
                break                      # 这个 ID 在第一个域名就不存在，别试第二个
        except Exception as e:             # 网络错误：换下一个域名
            last = FnidError(f"{type(e).__name__}: {e}", domain=d)
    raise last or FnidError("解析失败")


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="fnsync-resolve",
                                 description="把 FN ID 解析成中继地址（只打 fnos.net 公开接口）")
    ap.add_argument("fnid")
    ap.add_argument("--timeout", type=float, default=8.0)
    a = ap.parse_args(argv)
    try:
        r = resolve(a.fnid, a.timeout)
    except FnidError as e:
        print(json.dumps({"ok": False, "error": str(e), "code": e.code,
                          "domain": e.domain}, ensure_ascii=False))
        return 1
    print(json.dumps({"ok": True, **{k: r[k] for k in ("fnid", "address", "host", "port",
                                                       "domain")}}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
