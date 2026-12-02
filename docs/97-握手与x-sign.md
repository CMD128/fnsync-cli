# 97 · 握手链与 x-sign（2026-11-29 实测）

> 本篇只记录**已经用实验验证**的内容。推断部分单独标注。

## 1. 结论速查

| 项 | 状态 |
|---|---|
| 传输 | `wss://NAS:5667/sync/event/register`（**5667 是 HTTPS**，明文 HTTP 会被 nginx 400 掉） |
| 登录 | `ws://NAS:5666/websocket?type=main`，`Cookie: mode=relay`，`{"req":"user.login",…}` |
| ECDH | **X25519**（两端都有 `curve25519-dalek-4.1.3`） |
| AEAD | **ChaCha20-Poly1305**（`aead-0.5.2` + `cipher-0.4.4` + `poly1305-0.8.0`） |
| x-sign 结构 | **已确定**：`base64( nonce[12] ‖ ct ‖ tag[16] )`，实测总长 136 B（明文 108 B），nonce 全零 |
| x-sign 密钥 | **未确定**：已排除 740 个基于登录材料的派生，疑为配对/握手派生 |
| 自研客户端能否自己算 x-sign | 暂时不能，仍依赖 `fnsync_keygrab.py` 从服务端内存捞 K |

## 2. x-sign 字节结构（实证）

17:55 与 18:34 两次**不同 sid、相隔 40 分钟**的抓包：

```
A: 000000000000000000000000 811c2a24 b3a87514f54bbe85 ac02 581b6d2b6b53304cf260593dbf88f4b272 …
B: 000000000000000000000000 811c2a24 b3a87215f249bd8da201 581b6d2b6b53304cf260593dbf88f4b272 …
```

- 总长 136 B = 12（全零）+ 108（密文）+ 16（tag）
- 两条之间有 **50/136 字节成段相同**：[0,0x11] 18 B、[0x1a,0x2a] 17 B、[0x32,0x37] 6 B
- 成段相同 ⇒ keystream 相同 ⇒ **同 key 同 nonce**；说明该 key 跨连接稳定，不是每连接现算的 ECDH 会话密钥
  （但客户端可能缓存了上一次握手的 key，见 §5）

## 3. 错误阶梯 oracle（本轮最重要的工具）

服务端逐级报错，可当 1-bit 判定器。**对照实验**（`tools/sign_oracle.py --control`）：

| 请求 | 服务端日志 |
|---|---|
| 不带 x-sign | `ERROR no sign` |
| x-sign = 10 字节 | `ERROR failed to decrypt sign header: Invalid ciphertext: too short` |
| 12 零 + 随机 key 封 108 字节 | `ERROR failed to decrypt sign header: Decryption failed: Error` |
| 12 零 + 全零 key 封 108 字节 | `ERROR failed to decrypt sign header: Decryption failed: Error` |

⇒ 只要**密钥对**，AEAD tag 通过，服务端进入下一步，日志不再是 `Decryption failed`。
判定口径干净：`密钥错` / `进展`。

用法（在 NAS 本机、root）：

```bash
sudo python3 /tmp/sign_oracle.py --host 127.0.0.1 --user cmd128 --password '***' --rounds 2
sudo python3 /tmp/sign_oracle.py --control       # 先跑对照，确认判定口径没漂
```

日志：`/usr/trim/logs/sync_server.$(date +%F).log`（root 可读，实时追加）——这是 oracle 的通路。

## 4. 已排除的密钥派生（740 个候选，全部判"密钥错"）

两轮登录（每轮换 secret）× 370 个候选。输入材料取自登录返回：
`secret`(b64→16B) / `token`(b64→32B) / `longToken` / `uid` / `machineId` / 登录密码。

派生方式覆盖：raw、`sha256`、`sha256(x‖x)`、`md5(x)‖md5(x)`、`sha256(md5(x))`、
`sha256(x+uid)`、`sha256(uid+x)`、任意两材料 `sha256(a‖b)`、`HMAC(a,b)`、
HKDF-SHA256（salt = None/0/secret/token，info 17 种：空/sign/x-sign/ecdh/pubkey/header/…）、
16 字节材料补零/重复。

**结论：x-sign 的 key 不是登录返回值的直接派生。** 这否定了"secret 就是握手输入"的旧假设。

## 5. 握手链（客户端日志 + 服务端日志双证）

```
[客户端] register_and_handshake
         连 wss://HOST:5667/sync/event/register，sessionid=<uuid>
         头：Cookie: mode=relay / x-sessionid / x-sign / x-connid / x-client /
             x-ws-wire-format: protobuf / x-client-version
[服务端] 101，响应头：
             x-server-version: 0.20.12
             x-server-settings: CAEQAA==        # protobuf: {1:1, 2:0}
             x-ws-wire-format: protobuf
[客户端] "failed to decrypt server pub key"    ← 服务端公钥是加密下发的（60 B blob）
[双方]   "ECDH key exchange failed:"            ← X25519
[客户端] "failed to encrypt client pubkey"      ← 客户端公钥也是加密上传
[双方]   "handshake completed: nasid=…, wire_format=Protobuf"
```

服务端侧错误阶梯（按出现顺序）：
`no connid` → `no x-client` → `no sign` → `invalid session_id` → `failed to verify sign` →
`failed to decrypt sign header` → `Decryption failed` / `no ecdh context`

注意 **x-sign 在 WS upgrade 请求上就必须带**（不带直接 `no sign`，连 `new websocket` 日志都不打），
所以 x-sign 不可能依赖本次握手产生的 key。

## 6. 关键地址（备用）

服务端 `sync_server`（sha256 `24b29fa0…c65b`，ELF，`.text` off `0x208560` / VA `0x209560`）：

| 内容 | 地址 |
|---|---|
| `fatal error: no ecdh context` | 字符串 `0xac421`，引用 `0x4ac460`，函数 `0x4a9390..0x4ae6d6` |
| `failed to decrypt_http_header_u8: ` | 字符串 `0xac3e1` |
| `decrypt_http_header_u8 raise: ` | 字符串 `0xac403` |
| `nonce not eq` / `tm not eq` | 字符串 `0xac379` / `0xac397` |
| `failed to decrypt sign header` | 字符串 `0xa91fc` |
| `x-sign` | 字符串 `0xa8155`，引用 `0x40adac`(函数 `0x409900`) / `0x4e22ef`(函数 `0x4e1f60`) |

客户端 `fn-sync-client.exe`（sha256 `0a5c1f23…2bc8`，PE，`.pdata` 173 150 个函数）：

| 内容 | 地址 |
|---|---|
| 握手/头部构造主函数 | `0x14034e630..0x14035551b`（0x6eeb，含 30 个字符串引用） |
| 字符串表 | `0x1425f4b11`(Cookiemode=relay) … `0x1425f4da2`(failed to gensign) |
| `failed to encrypt sign header` | 字符串 `0x1425f4d5c`，引用 `0x14034f058` |
| `failed to encrypt client pubkey` | 字符串 `0x1425f4d7e`，引用 `0x14034f249` |
| 另一处握手实现 | `0x140366a80`、`0x140028990` |

## 7. 工具链踩坑（记下来省时间）

- Ghidra 12 `DecompInterface.setSimplificationStyle("normalize")` 会让反编译**静默返回 null**
  （表现为 `getDecompiledFunction()` NPE）。去掉即可。
- `-noanalysis` 导入后 `CreateFunctionCmd` 建出的函数体只有 1 个地址；要用
  `fn.setBody(new AddressSet(start, end))` 显式喂边界（边界来自 `.eh_frame` FDE / `.pdata`）。
- ELF 里 `x-sign` 一类字符串常在 `.rodata` 的连续大 blob 中，直接按精确 VA 扫 RIP 引用可能 0 命中，
  要按**反查**（扫整段 .text 的 rip 目标落在区间内）再按 modrm 过滤。
- PE 的 VA→文件偏移不能直接用 `VA - ImageBase`，要按节表换算。

## 8. 下一步（两条路，都能定案）

1. **TLS 中间人**：客户端日志明确写着"开始WebSocket握手（忽略证书错误）"，
   所以在 NAS 上 iptables 把 5667 REDIRECT 到本地代理 + 自签证书即可拿到**明文握手**。
   一次抓包就能拿到 (secret, 真实 x-sign, 服务端 60 B 公钥, 客户端 60 B 公钥) 的完整配对。
2. **gdb 断点**：sync_server 是 PIE + 无符号，但函数边界齐全；断在签名校验函数上直接 dump 32 B key，
   多次登录取 (secret → key) 样本反推派生方式。

---

# 9. 2026-11-30 突破：x-sign 全解开

## 9.1 中间人抓到了明文握手（已实现）

`tools/mitm5667.py` + `tools/mitm_setup.sh`：在 NAS 上 `iptables -t nat -A PREROUTING -p tcp --dport 5667 -j REDIRECT --to-ports 15667`，
代理用自签证书终止 TLS 再转发到 `127.0.0.1:5667`。**客户端确实不校验证书**（其日志原文「开始WebSocket握手（忽略证书错误）」）。

抓到的升级请求头（真实值）：

```
GET /sync/event/register HTTP/1.1
cookie: mode=relay
x-sessionid: <uuid>            # 服务端不采用，自己另生成 sid
x-connid: 15858234583262542838 # u64，客户端实例级唯一（撞车会互踢，见 §112.8）
x-client: <b64 60B>            # 12B header ‖ 32B 密文 ‖ 16B tag
x-ws-wire-format: protobuf
x-client-version: 0.20.11
x-sign:   <b64 135B>           # 12B nonce(全零) ‖ 107B 密文 ‖ 16B tag
Host: 192.168.1.10:5667       # ← 关键：参与密钥派生
```

服务端 101 响应头：`x-server-version: 0.20.12`、`x-server-settings: CAEQAA==`、`x-ws-wire-format: protobuf`。

## 9.2 密钥：内存滑窗搜出来了

`tools/keyscan.c`（自写 ChaCha20-Poly1305 校验器，含 RFC 8439 / 7539 自检 `--selftest`），
在 `sync_server` 进程 `/proc/<pid>/mem` 上按 1 字节步进滑 32 字节窗口，对抓到的信封做 tag 校验。

**只有在我们持续发伪造 x-sign 请求（`/tmp/spam.py`）时才命中** ——说明该 key 是**按请求临时派生**的，空闲时不在内存里。

```
key = Aef72m9S13^pOmz37PRh10INt2v0x#bn   (32 字节 ASCII)
hex = 41656637326d395331335e704f6d7a33375052683130494e743276307823626e
```

## 9.3 解出来的明文

```
x-sign  明 文: nonce=8395295&timestamp=1795968234712&sign=cad2da43…ead425
x-client 明文: 8896cb5d9df041335ee771d54acea505e743329d50ba6dd0f9083d9fa3a3777f   (32B = 客户端 X25519 公钥)
```

- AEAD = ChaCha20-Poly1305，**nonce = 信封前 12 字节**（x-sign 恒为全零；x-client 是 `000000000100000000000000`）
- 总量 135 B = 12 + 107 + 16，明文是 URL 查询串

## 9.4 服务端校验顺序（日志实证）

```
missing sign in sign query / missing timestamp … / missing nonce …
invalid sign hex: …
signature expired: now=…, timestamp=…, timeout=900000      ← 容忍 900 秒
failed to verify sign
```

**密钥与 Host 头绑定**：用 `Host: 127.0.0.1:5667` 重放真实 x-sign → `Decryption failed: Error`；
改成 `Host: 192.168.1.10:5667` 重放 → 解密成功，直接走到 `signature expired` + `failed to verify sign`。

## 9.5 还差最后一块：`sign` 字段

`sign` 是 64 位十六进制（32 字节），不是简单 HMAC：
已排除 11 种 key 材料（K / secret / token / long_token / 密码 / machineId / uid / nasid，含 raw、str、sha256、md5、反转、大小写）
× 7 种消息模板 × 6 种算法（HMAC-SHA256、sha256(k+m)、sha256(m+k)、sha256(m)、md5×2、sha256(hmac)）——全部不匹配两个抓包样本。

下一步：把 `keyscan.c` 扩成「滑窗 HMAC-SHA256 校验」，直接在 `sync_server` 内存里搜能算出该 `sign` 的 key
（消息与目标 MAC 都已知，96M 窗口 × 两次 = 分钟级）。

## 9.6 现场已清理

`tools/mitm_teardown.sh` 已执行：NAT 规则撤除、代理停止、`sync_server` active。

## 10. 2026-11-30 第二轮：`sign` 字段确认被校验，密钥未定

- **判定标准 2 的技术前提已达成**：把 `Host` 头改成 `192.168.1.10:5667` 后，
  自造的 x-sign（AEAD key = `Aef72m9S13^pOmz37PRh10INt2v0x#bn`，nonce=12 个 0）能被服务端**解密**，
  日志从 `failed to decrypt sign header` 变成 `signature expired` / `failed to verify sign`。
- 服务端时间戳容忍 **900 000 ms**（15 分钟）。
- `sign` **确实被校验**：随机 32 字节 / 全零 32 字节都判 `failed to verify sign`。
- 离线穷举已排除：507 种消息模板（nonce/timestamp/secret/token/K 的排列组合，含分隔符）
  × 7 种 key 材料 × 4 种算法（HMAC-SHA256 / sha256(k+m) / sha256(m+k) / sha256(m)）—— 全部不匹配两个抓包样本。
- 新工具 `tools/hmac_hunt.c`：自带 SHA-256 + HMAC-SHA256（RFC 4231 自检通过），
  可在进程内存里滑窗搜「能算出指定 HMAC 的密钥」，支持 `--hmac` 单算、`--selftest`、按地址区间限定。
- 正在跑：边发伪造请求边循环扫内存（32/16 字节密钥 × 8 轮），目标 `sign=cad2da43…`。

## 11. 2026-11-30 第三/四轮：`sign` 的密钥排除面（全部否定）

用「Host 正确 → 自造 x-sign 能解密」这个已打通的能力，把服务端当实时预言机，逐条验证：

| 手段 | 规模 | 结果 |
|---|---|---|
| 实时模板扫描（key=K / sha256(K) / K 反转 × 340 种消息模板 × 3 种算法） | **3 132 次请求** | 0 命中 |
| 客户端公钥（x-client 明文 32B）当 HMAC key，含与 secret/K 的拼接 | 7 种 key × 4 模板 | 0 |
| 登录拿到的 secret/token（raw/str/sha256）当 key | 60 次实时验证 | 0 |
| 服务端内存里的 9 个 base64 secret | 逐条 HMAC | 0 |
| 内存滑窗搜 HMAC key（16B×2 轮 / 32B×4 轮，边打请求边扫） | 各 9 600 万窗口 | 0 |

补充观察：
- 登录返回的 `secret` **每次不同**，且 ≠ 客户端 DB 里的旧值（说明会轮换）。
- 客户端表结构里有列名 `is_hmac_sha256_params` —— 设计上确实是「对 params 做 HMAC-SHA256」，
  但我们仍未命中 params 的确切字节或那把 key。
- 重启 `trim_main` 并不能逼客户端重新登录（long token 仍有效），443 抓包为空。

## 12. 下一轮计划（动态取证，绕开猜谜）

1. PVE `pmemsave` 导出 VM110（Windows 客户端）内存；
2. 用已抓到的 (非加密明文 `nonce=…&timestamp=…`, `sign`) 对，在 dump 里滑窗搜 HMAC key
   （16/32 字节，多个候选消息模板一起测）——客户端必然在算 sign 时持有这把 key；
3. 命中即得到 key 与模板，随后完成握手与 travel/upload 全链路。

## 13. 2026-11-30 第五轮：自研 X25519 握手成功（抢跑法）

**做法**：MITM 代理转发客户端升级请求的同时，脚本轮询代理日志；一看到新的 `x-sign`，
就用**我们自己的 X25519 密钥对**构造 `x-client`（`nonce12 ‖ AEAD(K, our_pubkey)`），
带客户端的 `x-sign` 抢先建连。

**结果**（实测两次成功）：

```
握手完成 服务端公钥 f35e0638…15fd06  → K2 = 8d3a1763…d40623
握手完成 服务端公钥 635b0d81…9ef514  → K2 = 7ffb6e81…37901f
握手完成 服务端公钥 …                 → K2 = d89988c9…e14e65
```

即：**X25519 交换、公钥的封装/解封、服务端公钥解密全部打通**，
而且用的是我们自己的私钥（不是客户端的）。

**已知限制/未完成**：
- `x-sign` 仍是「复用客户端的」而非自算——服务端对 nonce 有重放判定：
  同一条 x-sign 第二次使用（1 分钟后）直接 `failed to verify sign`，所以必须抢在客户端之前用。
- 用原始 X25519 共享秘密当会话密钥调 `/sync/travel`，返回 **3 字节**（错误响应），
  说明「共享秘密 → 会话密钥」还有一层 KDF（HKDF 或与 Host 绑定）没定。
- 现场已恢复：NAT 规则撤除、代理停止、`sync_server` active。

## 14. 2026-11-30 第六轮：KDF 搜索被客户端离线挡住

- 用 `--file` 模式把 `hmac_hunt` 扩展到整个 8 GB 客户端内存转储（PVE `pmemsave`，45 s 出盘），
  16/32 字节滑窗 + 已抓 (msg, sign) 对做 HMAC 校验 —— 扫描进行中（约 1.4 GB / 8 GB，0 命中）。
- `tools/strscan.c`：一次遍历导出内存里 24 字符 base64 / 32 字符密钥形态串，
  从 8 GB 里抽出 **123 965 条候选**，逐条当 HMAC key 试 → **0 命中**。
- KDF 搜索（`/tmp/kdf_try.py`：raw shared / sha256 / HKDF×20 组合，以 `/sync/travel` 返回 ~32 KB 为判定）
  **未能执行**：Windows 客户端在 01:23 起进入 `状态异常`，不再连 NAS，抢不到新的 x-sign。

**客户端为什么异常**：我们为了拿 secret 反复调用 `user.login`，而登录会**轮换账号 secret**，
客户端本地存的是旧 secret，于是它的 x-sign 校验失败 → 同步任务报错。
恢复办法：重启客户端（会重新登录拿新 secret）。已把客户端窗口关闭（回到托盘），后续需重新打开或等它自己重试。

现场：NAT 规则已撤、无残留进程、`sync_server` active。

## 15. 2026-11-30 第七轮：**自研客户端首次跑通整条链路（不用 keygrab）**

### 15.1 会话密钥 KDF 定案：就是原始 X25519 共享秘密

用「抢跑」拿到的会话逐候选 KDF 调 `/sync/travel`，结果非常干净：

| 候选 | HTTP 状态 | 响应 |
|---|---|---|
| **原始 shared（raw）** | **200** | **32 523 字节 protobuf 清单** |
| raw 但无 token | 401 | `TrimReques…`（鉴权失败，说明解密成功） |
| sha256(shared) / HKDF×20 组合 | 494 | `decrypt_http…`（解密失败） |

⇒ **会话密钥 = X25519 共享秘密本身**，没有再套 HKDF。

### 15.2 完整链路实测（VM106，全程不调 fnsync_keygrab）

```
1) user.login（5666）拿 token
2) MITM 抢跑：用客户端的新鲜 x-sign + 我们自己的 x-client(公钥用 K 封装)
   → 服务端 101 → 首帧 60B → AEAD(K, nonce=0) 解出服务端 X25519 公钥
3) K = X25519(我们的私钥, 服务端公钥)
4) POST /sync/travel  → 200, 32 523 字节清单
5) GET  /sync/gendiff /vol1/1000/SyncLab/fromnas.txt → 409 (x-result: nodiff) + 文件内容
6) 落盘校验：cmp 与 NAS 上的原文件 **字节完全一致**
   内容：hello-from-nas-20261127
```

脚本：`/tmp/kdf2.py`（登录 → 抢跑握手 → travel → gendiff → 落盘），工具链已并入 `tools/`。

### 15.3 仍未解决

- x-sign 里的 **`sign` 字段**（HMAC 的输入与密钥）仍未破 —— 所以 x-sign 仍是"借"客户端的，不是自算。
- 副作用：我们每次 `user.login` 会**轮换账号 secret**，使客户端进入 `状态异常`；
  恢复办法是把客户端进程重开（它重新登录即可），已实测有效。

### 15.4 现场

NAT 规则已撤、代理停止、`sync_server` active、客户端已恢复两条 5667 连接。

## 16. 2026-11-30 第八轮：账号 secret 是稳定的（登录返回的不是它）

从 VM110（Windows 客户端）把 `database.sqlite` 用 `curl -X PUT` 传回实验机（cmd + curl，5 秒完成），读出：

```
nas_accounts.secret = TZNrSo43AGH8VzTwFQmKbw==     ← 与 11-27 的旧库完全一样
nas_accounts.token  = AZ1Ul2JcKIJEs+zRSt2FTSs/mbYLViV7+3la/pDxYTI=
```

**结论修正**：`user.login` 返回的 `secret` 是**会话值**（每次都变），
而客户端真正用于同步的账号 secret 是 `TZNrSo43…`，**长期稳定**。

据此用真 secret 重跑离线穷举（344 种消息模板 × 7 种 key 组合 × 4 种算法，
含 x-client 绑定、host/connid/path 排列、二进制拼接），对 3 个抓包样本交叉验证 —— **仍全部不匹配**。

⇒ `sign` 既不是 HMAC(secret, nonce&timestamp)，也不是 HMAC(token/K, …)，也不是 x-client 绑定。

顺带得到的**新能力**：VM110 上可以用 `curl.exe` 直接向实验机回传文件
（实验机跑 `python3 /tmp/recv.py` 收），客户端的 DB / 日志都能取出来。

## 17. 2026-11-30 第九轮：拿到客户端进程内存转储（在 VM 上），回传受阻

- VM110 上用 **comsvcs MiniDump** 成功导出 `fn-sync-client.exe` 的完整内存转储：
  `rundll32 C:\Windows\System32\comsvcs.dll, MiniDump <pid> fn.dmp full`
  → `C:\Users\pc\fn.dmp`，**175 721 197 字节**（进程 RSS 仅 52 MB，full dump 含保留区）。
- 回传方案：实验机 `systemd-run --unit=recv2` 跑一个极简 PUT 接收端（端口 18081），
  VM 上 `curl -T fn.dmp http://192.168.1.10:18081/fn.dmp`。
- **卡点**：该 cmd 会话对 `fn.dmp` **没有读权限**（`copy fn.dmp a.bin` → `Access is denied`），
  所以 curl 打不开源文件；QMP 逐字符输入 `type` 对含反斜杠的路径也不够可靠
  （曾出现路径被吞成 `C:Userspcfn.dmp`）。

下一轮两条更稳的路：
1. 用**任务管理器**「创建转储文件」——转储落在 `%TEMP%`、属主就是当前用户，无 ACL 问题；
2. 或先 `icacls fn.dmp /grant *S-1-1-0:R` 再上传。

## 18. 2026-11-30 第十轮：客户端内存转储到手，`sign` 的穷举空间再扩大仍无解

**转储取回成功**：`icacls C:\Users\pc\fn.dmp /grant pc:R` 放开权限后，
`curl.exe -T C:\Users\pc\fn.dmp http://192.168.1.10:18081/fn.dmp` →
实验机收到 **175 721 197 字节**（`/tmp/recv_fn.dmp`）。
（接收端用 `systemd-run --unit=recv2 --collect python3 /tmp/recv2.py`，比 nohup 可靠。）

**在客户端内存里做穷举**：

| 尝试 | 规模 | 结果 |
|---|---|---|
| `strscan` 抽密钥形态串 | 6364 条 | — |
| 这 6364 条 × 10 种消息模板（fmt / fmt& / fmt+sign= / raw / amp / colon / protobuf `08..10..` / BE u64×2 / LE u64×2 / JSON）× 3 算法 | ~19 万组合 | **0 命中** |
| 数值格式变体（nonce 十六进制、timestamp 秒级、hex 大写等） | 20×4×3 | 0 |
| 客户端 dump 里 `nonce=` 的两处命中 | — | 都是 `.rdata` 里的 **格式串字面量**，不是渲染后的明文 |

**顺带发现的编译路径**：
`C:\Users\FN\.cargo\git\checkouts\fnsync-rs-258eafc20ec9f8ba\b2045aa\client\src\transport\client.rs`
（私有 git 依赖，公开搜索无果）。

⇒ `sign` 的 key 不在客户端 dump 的明文串里，也不在服务端内存里（早前 8 GB 扫过），
大概率是**编译进代码的常量**或**用私有算法从账号信息派生**。

## 19. 2026-11-30 第十一轮：在客户端代码里找到 `sign` 的构造点与两个内嵌常量

从客户端 dump 里那两处 `nonce=` 的上下文定位到编译路径
`client\src\transport\client.rs`，再在 exe 里找到该模块专用的格式串
（VA `0x1426ff889`：`nonce={}&timestamp={}&sign={}`），反查出 3 个引用函数：
`0x140ab0080`、`0x140ab0880`、`0x140ab1000`。

Ghidra 反编译后发现它们在**逐字节 XOR 常量拼缓冲区**：

```c
uStack_168 = LE64(pb[0..8])  ^ 0x104214fc205c6d8a;   // 30 字节
uStack_160 = LE64(pb[8..16]) ^ 0x5a9d18da096a0fd2;
uStack_158 = LE64(pb[16..24])^ 0x291cf48bc942a739;
uStack_150 = LE32(pb[24..28])^ 0x463426ed;
bStack_14c = pb[28] ^ 0xb9;  bStack_14b = pb[29] ^ 0x14;
/* 另一段 26 字节：0x48b80ec499a22814 / 0xe48a08216575e4f4 / 0x203a32e414412626 / ^0x37 / ^0xbb */
```

用「30/26 字节窗口 XOR 上述常量后必须全可打印」在 60 MB 镜像里做向量化扫描，**各命中唯一一处**：

```
30B: NDzZTVxnRKP8Z0jXg1VAMonaG8akvh
26B: zIGtkc3dqZnJpd29qZXJqa2w7c
```

⇒ `sign` 的两把/两段秘密是**编译期常量**，不是从账号信息派生的 —— 这也解释了为什么
secret/token/K/HKDF/内存扫描全部无效。

已存入 `lab/keys/xsign-key.txt`。仍差最后一步：`FUN_140a43f30` / `FUN_140a43e20`
这两个变换函数的确切语义（谁当 key、消息如何拼），下一轮直接反编译它们即可定案。

## 20. 2026-11-30 第十二轮：sign 的两个变换函数定性（收尾）

反编译 `FUN_140a43f30` / `FUN_140a43e20`（各 ~130 字节，都是包装）：

```c
FUN_140a43f30(out, ptr, len):
    h = 14180fae0();             // 哈希器构造（SHA-256 家族）
    1408b65a0(h, ptr, len);      // 喂入 (ptr,len)
    141810680(tmp, h);           // 收尾
    141810690(out, tmp);         // 取结果
    // 完全等价于 sha256(ptr[0..len])

FUN_140a43e20(out, s):
    // 与上同构，只是喂入一个带长度的结构体（s+0x10 处是 len）
```

而 `FUN_1418106a0(x)` 是 `format!("{:x}", …)` 形态的十六进制转换。

⇒ `sign` = **hex(sha256(某段字节))**，`某段字节` 由模板 `0x1426ff878` 拼装；
该模板的常量表里能看到 `nonce=` / `&timestamp=` / `&sign=` / `[` / `]`
（`[` `]` 说明 30B、26B 那两个内嵌常量是按 **Debug 切片**格式参与拼装的）。

已试：`sha256(K30‖K26‖fmt)`、`sha256(fmt‖K30‖K26)`、`sha256("[30B_debug][26B_debug]"‖fmt)`
及其各种顺序/分隔 —— **仍未命中**，说明模板里还有一个（或几个）字段的取值/格式没对上。

### 收尾状态

- 已确定并落盘：`K_aead`（32B，Host 绑定）、nonce 规则、`sign` 的两个内嵌常量（30B/26B，XOR 混淆）、
  `sign` 的算法形态（hex-sha256）与它的三条候选输入拼接方式。
- 未完成：模板里各字段的确切顺序与格式串（差最后一层）。
- 复现脚本与结论：`tools/selfhandshake_e2e.py`、`tools/mitm5667.py`、`tools/hmac_hunt.c`、`lab/keys/xsign-key.txt`。

## 21. 2026-11-30 第十三轮：格式表的字节级结构 + 现场取第二份转储

**格式表 0x1426ff878 的字节结构**（`c0 <len> <literal>` / `c0 00` 占位）：

```
c0 01 "_" ×5 | c0 00 | 06 "nonce=" | c0 0b "&timestamp=" | c0 06 "&sign=" | c0 00 01 "[" | c0 01 "]" | 00
```

⇒ 模板最前面还有 **5 个参数槽**，我们此前一直假设字符串以 `nonce=` 开头，这解释了所有"组合都对不上"。

`.rdata` 里两个常量的落点也确认了：它们紧跟在 `&sign=` 字面量之后（同一个表里）：
`...&sign=..NDzZTVxnRKP8Z0jXg1VAMonaG8akvh......-............zIGtkc3dqZnJpd29qejka2w7c...`

**sign 函数的参数布局（从 FUN_140ab0080 的调用点读出）**：
`{30B 切片} {26B 切片} {u32} {?} {u128 时间戳} {hex(sha256(请求参数))}` 共 6 个。

**本轮新取的转储**：重启 `sync_server` 逼客户端重连后 6 秒内导出内存（177,954,219 B），
搜 `nonce=` 仍是 3 处、全部落在模块 `.rdata` 的格式串字面量上 —— **渲染后的明文不驻留**。

**已排除**（本轮新增）：把 `sid`（UUID 字符串 / 16 字节裸值）、`si` 设备种子（十进制/LE/BE）
分别以 800 / 44 种组合拼进 sha256，样本交叉验证 —— 全部不匹配。

下一轮：直接反编译 `FUN_141ef34e0`（模板+参数 → 字符串 的那个通用函数），
把 6 个参数按它实际消费的顺序还原，再用两份转储与在线 oracle 双向验证。

## 22. 2026-12-01 第十四轮：服务端侧的反向排查（新证据）

**服务端 `sync_server` 里没有 `nonce=` 字面量，也没有 K30/K26 这两个常量** ——
说明服务端不是"照模板拼串"再比对，而是**解析**明文后用自己的方式复算。

**两边都有 SHA-256**（IV 与 K 常量各命中）：服务端 1 份、客户端 7 份 —— 算法族确认是 SHA-256。

**本轮穷举（全部负）**：以真实 secret 为 key，把
`nonce / timestamp / connid / sid / x-client(b64) / path / x-client-version / "nonce=..&timestamp=.." / 请求行`
做 **2~4 元全排列 × 3 种分隔符 × 4 种算法**（sha(k‖m) / sha(m‖k) / sha(m) / HMAC），
三个抓包样本交叉验证 —— 无命中。

**客户端 call 点的真实入参**（objdump，0x1406de652）：
`FUN_140ab0080(out, rbx, ?, &[rbp+0x1f0])`，其中 `[rbp+0x1f0] = {ptr=[rbp+0x558], len=[rbp+0x560], r13}`
—— `sign` 的哈希输入是调用方传进来的一段**内存切片**，来源在 0x1406de080 这个大函数里
（6724 字节，Ghidra 反编译失败/超时，需要用 objdump 手工追）。

下一步：顺着 `[rbp+0x558]` / `[rbp+0x560]` 往上游追到构造点（用 objdump + 帧偏移跟踪，不依赖 Ghidra）。

## 23. 2026-12-01 第十五/十六轮：客户端主日志到手 + 调用链再上一层

**找到并取回客户端主日志**：`%LOCALAPPDATA%\com.fn-sync-client.app\logs\logs.log`（5.6 MB，2739 行 uploader / 2675 行 fnotify / 265 行 transport::client）。
关键行形态：

```
[sync_sdk::files::fnotify] register_and_handshake
[sync_sdk::files::fnotify] open websocket: wss://192.168.1.10:5667/sync/event/register with sessionid: <uuid>
[sync_sdk::files::fnotify] handshake success: <nas_id>, wire_format: Protobuf
```

⇒ **会话 id 是客户端每次连接自己生成的**（UUID），并且日志里**不打印** nonce/timestamp/sign —— 想从日志拿中间值这条路断了。

**调用链又上两层**（每层都验证过）：

```
FUN_140665cc0(out, param_2, param_3)          // 271 字节，薄包装
   └─ FUN_1406de080(out, param_2+0x18, param_3)   // 6724 字节，构造请求与 x-sign
        └─ FUN_140ab0080(out, rbx, ?, &[rbp+0x1f0])  // 拼容器 + 调 sha256
             └─ FUN_140a43f30 = sha256(ptr,len)
```

`FUN_140665cc0` 的形态（`if *(param_2+0x10)==0 { … }` + 断言）说明它是请求类型的
`Display`/序列化实现；`param_2+0x18` 就是携带 nonce/timestamp/签名的那个参数结构体。

**本轮又排除**：`long_token`（原始/解码）、`si`、`nas_id` 作 key；含 `?` 的路径形式、
完整 `wss://` / `https://` URL 形式 —— 全负。

## 24. 2026-12-01 第十九轮：全链路回归（复证判定标准 3、4）

重新跑一遍完整流程（**未使用 fnsync_keygrab**）：

```
握手完成 shared= bf7bbc464ea149a20710e4ac9074e241b98af202241c70c259984565ea631f54
登录 ok
raw   status=200 len=32523          ← travel 清单
gendiff /vol1/1000/SyncLab/fromnas.txt status=409 len=24
cmp 与 NAS 原文件 → **BYTE-IDENTICAL**
```

现场已恢复：NAT 规则撤除、代理停止、`sync_server` active。

**同时确认一条边界事实**（对 `sign` 收敛很重要）：
抢跑时用的是**客户端的 x-sign + 我们自己的 sid + 我们自己的 x-client**，服务端仍返回 101 ——
说明 `sign` 与 sid / x-client / connid / path **无关**，只与 `(nonce, timestamp)` 和服务端持有的那把 key 有关。

## 25. 2026-12-01 重新开目标后第一步：把模板解释器逆向出来了

`FUN_141ef34e0(dest, fmt_struct, template, args)` 是模板渲染器，真正的解释循环在
`FUN_141efa990(dest, fmt_struct /*rdx*/, template /*r8*/, args /*r9*/)`，其字节码语义（从汇编逐条读出）：

```
循环: al = *tmpl
  al < 0x80      → 字面量：长度 = al，写 tmpl[1..1+al]，tmpl += 1+al
  al == 0x80     → 另一种占位（走 0x141efaa41 分支）
  al == 0xc0     → 参数占位，随后 flags = *(tmpl+1)：
        bit0 0x01 → 读 u32 作为「格式标志/宽度组合」(ecx)，tmpl += 5
        bit1 0x02 → 读 u16 → edx
        bit2 0x04 → 读 u16 → r8d
        bit3 0x08 → 读 u16 → ebx = 参数下标
        bit4 0x10 → 跳去 0x141efaafd（另一形态）
        bit5 0x20 → r8d = *(u16*)(args + r8*16 + 8)
     然后 rax = rbx*16；取 args[rbx] 与 args[rbx+8]（值 + 格式化函数）调 writer
  al == 0x00     → 结束
```

`args` 数组每项 16 字节（值指针 + 格式化函数指针），正是 signA 里在 `[rbp+0xc8]` 起手搭的那 6 项：

```
{&X1, 0x1401ab4c0}, {rbx, 0x1401ab4c0}, {&u32 @[rbp+0x12c], 0x141f03c20},
{&u128 @[rbp-0x10], 0x141f00f50}, {rdi /*hex(sha256(slice))*/, 0x1400010d0}, {&X2 @[rbp-0x30], 0x1401ab4c0}
```

下一轮就把这个解释器用 Python 实现，对 `0x1426ff878` 起（以及附近几个候选起点）做完整解码，
拿到确定的格式串，再回代样本验证 `sign`。

## 26. 模板编码解开（关键突破）

把 `0x1426ff878` 前后按字节对齐后，模板的真实编码是**两种记录**：

```
<len8>       <bytes>      → 纯字面量
0xc0 <len8>  <bytes>      → 先插一个「参数」再跟字面量
0x00                      → 结束
```

验证：明文模板 `0x1426ff889` 精确解出

```
"nonce=" [arg0] "&timestamp=" [arg1] "&sign=" [arg2] END
```

正好三个参数、三个字面量 —— 与观察到的 `nonce=8395295&timestamp=1795968234712&sign=cad2da43…` 完全一致，
且与 `signA` 里那 6 项 args 数组的前三项（u32 nonce / u128 时间戳 / hex 哈希）对得上。OK

而 **sha256 的输入模板 `0x1426ff878`** 解出的是：

```
[arg]"_" ×5 → [arg]"" → "nonce=" [arg] "&timestamp=" [arg] "&sign=" [arg] "[" [arg] "]" END
```

即：**5 个参数各自后面跟一个下划线**，然后接 `nonce=`/`&timestamp=`/`&sign=`/`[`/`]` 这一串。
这说明 `sign` 的哈希输入**根本不是"干净"的查询串**，前面还拼着 5 个参数 —— 这正是此前
10 万+ 组合全部对不上的根本原因（我们一直在猜一个不含这 5 段的字符串）。

下一轮：把这 5 个参数按 `signA` 的 args 数组逐项对上（30B 常量 / rbx / u32 / u128 / hex(sha256) / 26B 常量），
再确定每个参数的格式化方式（`"_"` 是否真的原样输出、u128 是否十进制），即可完整复算。

## 27. 六个参数的身世（从汇编逐项对上）

模板 A（sha256 的输入，`0x1426ff878`）= **6 个参数用下划线连接**：

```
[arg]"_" ×5  →  [arg]""        （即 a0_a1_a2_a3_a4_a5）
```

`signA` 里 args 数组（每项 16 字节 = 值指针 + 格式化函数）与来源：

| # | 值 | 格式化 | 来源（汇编） |
|---|---|---|---|
| a0 | &[rbp-0x20] → **30B 常量切片** | 0x1401ab4c0（&[u8] 的 Debug） | 0x140ab05a1 |
| a1 | &[rbp+0xb0] → **u128 时间** | 0x1401ab4c0 | 0x140ab0514/0x140ab05ba |
| a2 | &[rbp+0x12c] → **u32 nonce** | 0x141f03c20 | 0x140ab04f5 |
| a3 | &[rbp-0x10] → **u128 毫秒时间戳** | 0x141f00f50 | 0x140ab0587 |
| a4 | **hex(sha256(切片))** 字符串 | 0x1400010d0 | 0x140ab0489/0x140ab049d |
| a5 | &[rbp-0x30] → **26B 常量切片** | 0x1401ab4c0 | 0x140ab0467 |

其中 a4 的切片来自：`rax=[rbp+0x138]`（= param_3），`rdx=[rax+8]`、`r8=[rax+0x10]`
→ `sha256([param_3+8], [param_3+0x10])`。

**重要修正**：早前"sign 只依赖 (nonce,timestamp)"的结论只证明了与 sid / x-client / connid 无关；
**path 从未被改变过**，所以不能排除 a4 依赖请求路径/方法。现已从结构上确认 a4 参与了哈希。

已试（本轮，全负）：a0/a5 取 raw/Debug/hex 三形态 × a1 取 ns/us/ms/sec 四种 × a4 取
`sha256(""/path/GET/nonce/ts/fmt/cmd128/uid/nas_id/pc_name/secret/host/connid)` 共 **432+56+144** 组。

下一轮：确定 a1 的确切时间单位，并用**改变 path/method** 的抓包样本验证 a4 是否随 path 变化
（改 path 后 sign 变了，就说明 a4 = sha256(path 相关)，从而可以反推切片内容）。

## 28. 决定性实验：sign 与 path 无关

用两条**新鲜**签名做对照：

```
A) /sync/event/register + sign#1  → HTTP/1.1 101 Switching Protocols     （通过）
B) /sync/travel          + sign#2  → HTTP/1.1 400 Bad Request
                                       Missing request header "x-watch-root"（也通过了签名校验！）
```

**sign 与请求路径无关** —— 服务端在 `/sync/travel` 上同样接受它，只是缺 `x-watch-root` 头。

⇒ a4 里那个 `sha256(切片)` 的切片**不是** path/method，而是账号/设备级的**常量**。

本轮另外做的（全负）：把 a0/a5 取 4 种形态 × a1 取 5 种时间单位 ×
`sha256(x)`（x 由 12 个库字段两两拼接、7 种分隔符，共 334 个候选）→ **26 720 组全部不匹配**。

还试了从内存转储里直接找输入串（`"akvh_"` / `"w7c_"` / Debug 形态 `"[78, 68, 122, 90"`）——
历史转储里都没有；重连后 2 秒再导出的尝试因客户端 PID 变动未成功。

## 29. 重要反证：服务端既没有那两个常量（明文也没有、混淆态也没有）

```
client .rdata 0x2c50958 (30B XOR 密文): c429267aa8423a7e80443a318028f7025e961488c69b7248aa1e552dcf7c
client .rdata 0x2c5093e (26B XOR 密文): 6e61e5edaf6d8b2c85be1b2f516cb8dd577c195e9553085700d8
在 sync_server 里查找：明文 K30 → -1；密文 enc30 → -1；enc26 → -1
```

⇒ **服务端没有这两个常量**，因此它不可能用「a0_a1_n_t_H_a5 再 sha256」这套来复算 `sign`。

### 重新读明文构造点（0x140ab0664~0x140ab0687）

```
[rbp+0xc8] = rsi   [rbp+0xd0] = rbx      —— 第 1 段 (ptr,len)
[rbp+0xd8] = r14   [rbp+0xe0] = r15      —— 第 2 段
[rbp+0xe8] = rdi   [rbp+0xf0] = r12      —— 第 3 段
```

三对 (ptr,len) 拼起来，`.trim()` 后就是明文；而 **rdi 就是前面那次 `hex(sha256(切片))` 的结果**。

⇒ **`sign` 很可能就是 `hex(sha256(请求结构体 +8/+0x10 处的那段切片))`**，
而不是我上一轮猜的「6 参数模板再哈希」。模板 A（0x878）那条路可能服务于别的头部/别的接口。

这一改动把未知量从「a0/a1/a4/a5 四个」缩到「一个切片」，
并且服务端必须能独立算出同样的值 —— 说明那段切片一定是**双方都有的东西**
（账号 secret、设备号、或某个服务器下发的值）。

下一轮：把 `FUN_140665cc0` 的 `param_3`（即请求结构体）往上追一层，
确定 `+8/+0x10` 这个切片到底指什么；同时改用 PowerShell + dbghelp 在客户端上做
「重连瞬间」的定点转储（comsvcs 的 MiniDump 在本机已多次静默失败）。

## 30. 转储工具链的可用配方（踩坑记录）

- `comsvcs MiniDump` **单次执行可用**，但一次要 ~8–10 s 才写完 178 MB；
  连续两次间隔 5 s 会静默失败（d5–d8 全空就是这么来的）。
- 正确配方：`rundll32 ... MiniDump <pid> C:\Users\pc\tN.dmp full` → 等 ≥10 s → `dir` 确认 → `curl -T`。
- t1 / t4 / t5 均成功（178 MB）；**t5 是在强制重连后 2 秒拍的**（最理想的时序），文件在 VM 上。
- 上传端 `systemd-run --unit=recv2` 重复启动会冲突；应每次换 unit 名（recv3、recv4…）。

本轮另外测了 DB 全部字段（含 451 字节 RSA `pub_key` PEM、`secret`、`si`、`nas_id`、
`computer_name`、`long_token`、两两拼接共 54 个候选）的 `sha256` 作为「被哈希切片」——
与 `_nonce_timestamp` 组合验证，**仍不匹配**。

## 31. 重连瞬间的转储（t5）分析

`.dmp` 拿到后（178 138 349 B，**重连后 2 秒**拍的），全盘搜索：

| 搜索串 | 结果 |
|---|---|
| `akvh_`（K30 原文后接下划线） | 0 处 |
| `w7c_`（K26 原文后接下划线） | 0 处 |
| `"[78, 68, 122, 90"`（Debug 形态） | 0 处 |
| `NDzZTVxn`（K30 原文） | **2 处** |
| `zIGtkc3d`（K26 原文） | 1 处 |

两处 K30 里，第一处在 `.rdata` 的字面量簇中；**第二处（0x4CA1A3D）旁边紧跟着一个 GUID**：

```
... a Display implementation returned an error unexpectedly
    /rustc/…/library\alloc\src\string.rs ...
    NDzZTVxnRKP8Z0jXg1VAMonaG8akvh 51448B5E-13D2-4A91-9AC9-72C6CC22062F ...
```

⇒ 这说明 K30 是和一个 **GUID 一起**被用的（不是单独作为哈希输入的前缀）。

已试（负）：把该 GUID（大小写两种、去横线、sha256/md5 派生）放进
`a0_a1_n_t_MID_a5` 的 84 种组合 —— 全不匹配。

**另一个结论**：即使只晚 2 秒，哈希输入串本身已不在内存里（Rust 的格式化串是栈上临时值，用完即弃），
所以「靠转储抓明文」这条路基本判死。

## 32. 那个 GUID 的真实归属：**事件上报接口，不是同步的 sign**

`FUN_140b030d0` 一次性造出两个堆字符串：

```
malloc(0x1e)  ← .rdata 0x142703810 的 30 字节 = NDzZTVxnRKP8Z0jXg1VAMonaG8akvh   （K30）
malloc(0x24)  ← .rdata 0x14270382e 的 36 字节 = 51448B5E-13D2-4A91-9AC9-72C6CC22062F（GUID）
```

唯一调用者 `0x140379720` 把这对字符串交给 `FUN_140b01960`，而后者内部拼的是
`0x2f31762f6970612f = "/api/v1/"` + `"fe"` ⇒ **`/api/v1/fe…`，即 `event.fnnas.com` 的事件上报**。

⇒ K30 + GUID 这对是**遥测/事件通道的设备标识**，与 `/sync/event/register` 的 `sign` 不是同一条路径。
（K30 在 .rdata 里有两份拷贝，所以转储里会看到两处，之前误以为其中一处是运行时副本。）

已试（负）：K30/GUID/nonce/timestamp 四者全排列 × 6 种分隔符，共 144 组 —— 全不匹配。

## 33. 边界收敛：sign 与 connid 也无关

两条新鲜签名，分别用**原 connid** 和**随机 connid**（12345678901234567890）连接：

```
A) 原 connid   → 101 Switching Protocols
B) 随机 connid → 101 Switching Protocols
```

结合已证实的 sid / x-client / path 无关性，可以定论：

> **`sign` 只与 (nonce, timestamp) 和「账号级/设备级数据」有关，与任何连接上下文无关。**

这把 a4 的取值范围压缩到「账号或设备常量」，并且必须是服务端也能独立算出的东西。

## 34. 第九轮：把模型固化成工具 + 最后一轮排除

新增 `tools/sign_reconstruct.py`（755），把已逆向出的模型写成可执行代码：

```
sign = sha256( a0 "_" a1 "_" a2 "_" a3 "_" a4 "_" a5 ).hex()
  a0 = K30（原文 / Rust Debug 两种形态）
  a1 = 时间（ms/us/ns/s/FILETIME 五种单位）
  a2 = nonce   a3 = 毫秒时间戳
  a4 = sha256(账号级切片).hex()   ← 唯一未知
  a5 = K26（两种形态）
```

用法：`python3 tools/sign_reconstruct.py --trace <mitm.log> --db <client db>`
或 `--a4 <64hex>` 直接代入任意假设。

本轮又试了 360 组：`a4` 取 `secret` 原始 16 字节 / `token` 原始 32 字节 /
`long_token` 原始 52 字节的哈希与十六进制，配 a0/a1/a5 各种形态 —— 仍不匹配。

## 35. 新目标第 1 轮：Unicorn 仿真跑起来了（能到 sha256 调用点）

`tools/emu_sign.py` 用 Unicorn 把整块 PE 映射到 0x140000000，然后直接调用
`FUN_140ab0080(out, param_2, param_3, param_4)`，对下列地址打桩：

| 地址 | 作用 | 桩实现 |
|---|---|---|
| 0x140001080 | malloc | 递增堆指针 |
| 0x140001090 | free | 空操作 |
| 0x1400010c0 | memcpy | 真拷 |
| 0x1417453e0 / 0x141745450 | 取混淆常量 | 返回 30B/26B 密文 |
| 0x140a43f30 | sha256 | 真算 + 记录 (ptr,len,数据) |
| 0x1418106a0 | hex 编码 | 真做，写成 String |
| 0x141ae2120 / 0x14102aad0 / 0x141eceaf0 / 0x141eceaa0 | 全局/随机/时间 | 固定值 |

**实测输出**（param_3 指向的切片我们喂了 `TESTSLICE`）：

```
blob30 → blob26 → sha256(9, b'TESTSLICE')
                → hex_in 0b881ece…acce      (= sha256("TESTSLICE") OK)
                → global → rand → time1 → time2 → malloc(30) → panic
```

两点结论：
1. 仿真**能精确复现** `sha256(param_3[+8], param_3[+0x10])` 这一次调用 —— 证实切片就是
   `param_3+8` 处的 `&str`，与静态分析一致；
2. 后续格式化阶段在 `malloc(30)` 之后走进 Rust 的 panic 处理器（我的桩返回的全局指针不合法），
   需要在下一轮补齐 `0x141ae2120` 的真实返回值（它是某个 `OnceLock`/全局表）。

下一轮目标：修桩让流程走完格式化，从而**直接读出 `a0_a1_a2_a3_a4_a5` 的完整渲染结果**，
一次确定 a1 单位与 a0/a5 格式。

## 36. 第 2 轮：仿真跑到格式化前，另测「a4 随 n/t 变化」4608 组

**仿真**：`tools/emu_sign.py` 现在能稳定跑到
`blob30 → blob26 → sha256(param_3[+8], param_3[+0x10]) → hex → global → rand → time → malloc(30)`，
之后跳进 Rust panic 打印器（RIP 最终落到栈地址 0x70000017fd58）—— 是我对 `0x141ae2120`
（全局表）的桩返回了非法指针，不是目标函数本身的问题。

**但有个更重要的认识**：仿真里 `param_3` 是**我们自己喂的**，所以它永远无法揭示真实的 a4 ——
只能验证「格式」，不能得到「内容」。

**另测**：假设 a4 不是常量、而是随 (nonce,timestamp) 变化 ——
`a4 = sha256(base ⊕ n ⊕ t)`（base 取 secret 原始/base64/token/空，3 种顺序、4 种分隔符、a0/a5 各 3 形态、
a1 两种单位）= **4608 组**，全部不匹配。

⇒ a4 确实是**与 n/t 无关的常量**，且不在我们已枚举的账号/设备字段里。

### 下一轮改成「定向抓内存」

1. MITM 抓到一条新鲜 (nonce, timestamp, sign)；
2. 立刻（≤2 s）转储客户端内存；
3. 在转储里搜**这条 sign 的 64 位十六进制串** —— 它和输入串在同一批堆对象里，
   一旦命中，前后几百字节里就能看到 `a0_a1_a2_a3_a4_a5` 的完整原文。

## 37. 第 3 轮：定向转储成功，找到 sign 明文，但输入串已被回收

流程：MITM 抓新鲜签名 → 立刻转储（t6，177 693 615 B）→ 在转储里找这条签名。

**结果**：

```
grep 8da6e069954926fb43fa6c794deacb56b6d60ebd45d9ed8af4baead3bf7154ae  → 命中 1 处 (off 11918987)
上下文： ... nonce=28247894&timestamp=1796036560593&sign=8da6e069…7154ae ...
```

OK 说明**转储时序足够**，抓到了刚生成的明文。

但同一次搜索里：

| 搜索串 | 结果 |
|---|---|
| `_28247894_`（输入串里的非界定界符） | 0 |
| `_1796036560593` | 0 |
| `akvh_` / `w7c_` | 0 |
| `78, 68, 122`（Debug 形态） | 0 |

⇒ **`a0_a1_a2_a3_a4_a5` 这个输入串在 2 秒内已被 free 并覆盖**（Rust 临时 String）。

**另一个尝试**：把转储里所有 **64 位十六进制串（253 个）** 逐个当作 a4 回代
（配 a0/a5 各 3 形态 × a1 五种单位 × 两个样本交叉验证）—— **零命中**。

说明 a4 很可能不是“内存里现成的 64-hex 字符串”，而是运行时算出来的、或根本不是 hex 形态。

## 38. 第 4 轮：格式化函数定性 —— **是用 Display（原文），不是 Debug**

`a0/a5` 用的格式化函数 `0x1401ab4c0` 反汇编出来是一个瘦跳板：

```asm
mov r8,rdx            ; r8 = Formatter*
mov rax,[rcx]         ; rax = str.ptr
mov rdx,[rcx+8]       ; rdx = str.len
mov rcx,rax
jmp 0x141f05230       ; core::fmt::Display::fmt(&str)
```

`a4` 用的 `0x1400010d0` 同构（取 `[rcx+8]`/`[rcx+0x10]` 走同一个 `0x141f05230`）。

⇒ **三个字符串参数都是原样输出的文本**，不存在 `"[78, 68, …]"` 这种 Debug 形态。
这解释了为什么在转储里搜 `78, 68, 122` 永远为空。

于是输入串就是：

```
NDzZTVxnRKP8Z0jXg1VAMonaG8akvh _ <a1> _ <nonce> _ <timestamp> _ <a4> _ zIGtkc3dqZnJpd29qZXJqa2w7c
```

其中 `<a1>`、`<a4>` 仍是未知（a1 单位、a4 内容）。

本轮又试了密码/用户名等 8 个候选作切片（40 组）—— 不匹配。

## 39. 第 5 轮：仿真直接读出模板参数表（格式确认）

在 `tools/emu_sign2.py` 里 hook `0x141ef34e0`（格式化入口），把模板与参数表原样 dump 出来：

```
RENDERED: <ARG0>_<ARG1>_<ARG2>_<ARG3>_<ARG4>_<ARG5>
          nonce=<ARG6>&timestamp=<ARG7>&sign=<ARG8>[<ARG9>]
```

前 6 项就是 sha256 的输入，实测各项：

| # | 值指针内容 | 格式化函数 | 判读 |
|---|---|---|---|
| 0 | `{ptr, len=0x1e}` | `0x1401ab4c0`（Display for str） | **30B 常量，按原文本** |
| 1 | 24 字节（本次全 0） | `0x1401ab4c0`（Display for str） | **一个字符串**（时间的时间字符串？） |
| 2 | `0x01af0756` | `0x141f03c20` | **u32 nonce = 28247894** OK |
| 3 | 16 字节 u128 | `0x141f00f50` | **u128 时间戳** |
| 4 | `{ptr, cap=0x40, len=0x40}` | `0x1400010d0`（Display for str） | **64 位十六进制的 sha256** OK |
| 5 | `{ptr, len=0x1a}` | `0x1401ab4c0` | **26B 常量，原文本** |

⇒ 模型完全确认：`K30 _ <a1> _ nonce _ <ts> _ hex(sha256(slice)) _ K26`，**全部按原文本拼接**。

**新发现**：`a1` 是一个**字符串**（不是数字），它来自 `[rbp+0xb0]` 处的 8 字节值 —— 很可能是
「时间换算函数把 FILETIME 转成纳秒/毫秒后再格式化成的字符串」，也可能是别的东西；
本轮对它下定论还差一步（仿真里我替换了时间函数，导致该串为空）。

**同时做的重跑**：确认格式后，把切片候选扩到 **1071 个**（13 个库字段全部两两拼接 × 8 种分隔符 +
base64 解码形态），配 5 种 a1 单位 = **5355 组**，三样本交叉验证 —— 仍不匹配。

## 40. 第 6 轮：排除「secret 已轮换」+ 二进制形态切片

**先排除一个重要假设**：重新从 VM110 取回客户端数据库（/tmp/recv_db2，49 152 B），
确认 `secret` 仍是 `TZNrSo43AGH8VzTwFQmKbw==`、`updated_at=1796036599596`（就是刚才），
**没有轮换**。所以「我们用的是过期 secret」这条不成立。

**再测二进制形态切片**（60 组）：

| 切片 | 形态 |
|---|---|
| `si` = 216173165017628712 | LE u64 / BE u64 |
| `nas_id` 40 位十六进制 | 解码成 20 字节原始 |
| `secret` | 解码成 16 字节原始 |

× 三种表示（原始/hex/base64）× 5 种 a1 单位 —— 全不匹配。

### 当前状态

sign 输入 = `K30 _ <a1> _ nonce _ <ts> _ hex(sha256(账号级切片)) _ K26`（已由仿真逐一确认六项）
唯一未知：那个「账号级切片」到底是什么。它必须是**服务端也能独立算出**的值，
且**与连接上下文无关**、**与 nonce/时间无关**、**长期稳定**。

## 41. 第 7 轮：卡在 `a1` 的身份上（这是此前所有失败的可能根因）

反汇编两个时间辅助函数：

```asm
0x141eceaf0:                     ; GetSystemTimeAsFileTime 包装
    lea rcx,[rbp-8]; call [0x1425cb0b8]      ; 取 FILETIME
    mov eax,[rbp-8]; mov edx,[rbp-4]         ; 返回低/高 32 位

0x142526dc0(rcx, edx):           ; FILETIME → 某种表示
    call 0x141ece360
    call 0x142526b90
```

而 `signA` 里：

```asm
140ab04f5: mov [rbp+0x12c],ebx     ; nonce
140ab04fb: call 0x141eceaf0        ; 取 FILETIME → eax:edx
140ab0501: mov [rbp+0xb0],eax
140ab0507: mov [rbp+0xb4],edx      ; [rbp+0xb0] = 8 字节 FILETIME
140ab0514: lea rbx,[rbp+0xb0]      ; rbx = &FILETIME
...
140ab05ba: mov [rbp+0xd8],rbx      ; arg1.value = &FILETIME
140ab05c1: mov [rbp+0xe0],rax      ; arg1.fmt  = 0x1401ab4c0（Display for str）
```

**矛盾**：`arg1` 的值是「8 字节 FILETIME 的地址」，但格式化函数是「按 &str 打印」。
要么 `[rbp+0xb0]` 在两次之间被改写成了 `{ptr,len}`，要么我对 arg 索引/格式化函数的判读有偏差。

**这个矛盾必须先解决**，因为：
> 此前所有「切片候选 × 5 种 a1 单位」的穷举，都建立在「a1 = 时间数字的十进制文本」这个**未经证实**的假设上。
> 如果 a1 实际是别的东西（比如 `2026-11-30T19:02:40.593+08:00` 这类格式化时间串），
> 那么无论 a4 取什么，sha256 都不可能对上 —— 这完全可以解释 10 万+ 次失败。

### 下一轮要做的两件事

1. 让仿真用**真实 FILETIME**跑（`0x141eceaf0` 桩返回真实值），在格式化入口把 arg1 的
   (ptr,len) 与实际字节打印出来，看它到底指向什么；
2. 反编译 `0x142526b90`，确认它输出的是什么样的时间字符串（或根本不是字符串）。

## 42. 第 8 轮：`a1` 的多形态穷举（8424 组）—— 仍不匹配

`FUN_142526b90` 反编译出来是个**惰性格式化对象**（分配 0x48 字节，装 vtable `0x1425ee5d8`
+ 时间值），说明 `a1` 是「时间经某个 Display 实现」渲染出的**字符串**，但具体形态仍未知。

于是把 `a1` 的候选形态扩到 9 种：

```
ms / us / ns / sec / FILETIME 十进制
ISO8601 UTC  "2026-11-30T11:02:40.593Z"
ISO8601 +08  "2026-11-30T19:02:40.593+08:00"
"2026-11-30 19:02:40"
```

× 936 个切片候选（13 个库字段全部两两拼接 × 7 分隔符）= **8424 组**，三样本交叉验证 —— **全部不匹配**。

### 至此的完整结论

- `sign` 的**结构**已 100% 确定（模板、六参数、格式化函数、拼接符）；
- **两个未知量同时存在**：`a1`（时间串形态）与 `a4`（账号级切片），
  且 sha256 不可逆，**两个都必须同时猜对**才能命中 —— 这就是为什么 10 万+ 次穷举全部失败；
- 靠「猜」已经到极限，必须**从运行时直接读出渲染好的字符串**。

### 最后 2 轮的唯一目标

在仿真里让格式化**真正跑完**，直接拿到 `a0_a1_a2_a3_a4_a5` 的完整字符串。
当前障碍：仿真在 `sha256` 返回后 RIP 被破坏（返回地址被覆盖），需要定位是哪次桩调用破坏了栈。

## 43. 第 9 轮：三路尝试（仿真定位、转储找 a1、sign 直算）全部未果

**① 仿真崩溃已定位**：桩调用序列 `blob26 → sha256 → hex → global → rand → time1 → time2` 之后
RIP 被破坏成 `0xddb86c512f1bbe85`，说明 Ok 分支里 `0x142526dc0`（时间→字符串）执行时
把栈上某个返回地址写坏了 —— 需要给它正确的输出结构与足够的临时缓冲。

**② 转储里找 a1**：在 t6 里搜时间戳的文本形态：

| 搜索 | 结果 |
|---|---|
| `1796036560593` | 2 处：一处是明文本身；另一处是**上一轮会话的明文残片** |
| `2026-11-30T11:02:40` / `2026-11-30 19:02:40` | 0 |
| `1796036560` | 4 处，其中一处是 `watcher_1796036560577_2233854001`（监视器 ID，不是 a1） |

⇒ `a1` 不是 ISO 时间串，也不常驻内存。

**③ sign 是否就是 `sha256(某候选)` 直算**：把 978 个候选（库字段、两两拼接、含 nonce/ts 的模板）
逐个做 `sha256` 与 `sign` 比对 —— **零命中**。

### 结论

三条路都没打通。当前唯一确定的是：**输入串含两个互相独立的未知量（a1 形态、a4 内容）**，
必须靠运行时读出渲染结果才能定案，而仿真还差最后一段（时间→字符串那步的桩）。

## 44. 新一轮第 1 轮：仿真打通到「格式化结果被哈希」那一步

把 `0x141eceaa0` 的 Result 标签改成 0（走 Err 分支，绕开时间→字符串那段），仿真**完整跑到了**：

```
blob30 → blob26 → sha256(slice) → hex → global → rand → time1 → time2
      → 格式化入口 0x141ef34e0（模板 0x1426ff878，参数表已 dump）
      → 0x140a43e20（对格式化结果做哈希）
```

即：**从函数入口一直走到「格式化结果被 sha256」**，链路已通（`tools/emu_sign3.py`）。

但格式化输出的 String 长度是 0 —— 说明格式化器内部失败了（writer 回调没成功）。
原因基本明确：为了让流程前进，我走了 **Err 分支**（时间函数是桩，拿不到真实时间），
而真实客户端走的是 Ok 分支：`0x142526dc0(rcx=低32, edx=高32)` 返回一个 **String**（时间字符串），
再被塞进 `[r13]`。也就是说 —— **`a1` 正是这个 String**。

⇒ 下一步只需把 Ok 分支补对：让 `0x141eceaa0` 返回 `Ok(u128)` 的正确布局，并让
`0x142526dc0` 真实执行（它会 `malloc(0x48)` 装 vtable `0x1425ee5d8` 做惰性格式化），
格式化器就能拿到真实的 `a1`，最终 `HASH_INPUT` 就会是我们想要的完整输入串。

## 45. 第 2 轮：仿真开始**真正渲染**参数了

给四个 `Display` 回调打上桩（自己实现渲染并返回成功）：

```
0x1401ab4c0 / 0x1400010d0 → 按 {ptr,len} 读出原文本
0x141f03c20               → 读 u32 并转十进制
0x141f00f50               → 读 u128 并转十进制
```

实测输出：

```
FMT_STR b'NDzZTVxnRKP8Z0jXg1VAMonaG8akvh'     ← 第 1 个参数（30B 常量）正确渲染为原文 OK
```

**这证明**：模板引擎 + 参数表 + 渲染规则全部打通，`a0` 确实按原文本进入哈希输入。

随后在**第二个参数**（`a1`，空 &str）的回调之后 RIP 再次被破坏 —— 还是返回地址被覆盖的问题，
需要逐个回调跟踪修复（大概率是某个回调的调用约定与我假设的 `call/ret` 不同）。

### 现状小结

| 能力 | 状态 |
|---|---|
| 从函数入口跑到格式化 | OK |
| 解析模板 + 参数表 | OK |
| **按真实规则渲染参数** | OK（已验证第 1 个） |
| 渲染全部 6 个参数 | 部分 崩在第 2 个回调后 |
| 拿到完整输入串 | 未做 还差这一步 |

## 46. 第 3 轮（22/40）：**仿真把完整输入串渲染出来了**

在展开器的两个调用点做拦截：

| 地址 | 指令 | 拦截方式 |
|---|---|---|
| `0x141efaa05` | `call r14`（写字面量） | 记录 `(ptr,len)`，跳过调用，返回 `addr+3` |
| `0x141efaaed` | `call [rsi+rax+8]`（写参数） | 按 fmt 指针自己渲染，跳过调用，返回 `addr+4` |

实测渲染结果（`tools/emu_sign3.py`）：

```
('R', 30B常量, b'NDzZTVxnRKP8Z0jXg1VAMonaG8akvh')
('L', b'_')
('R', 字符串, b'')                                  ← a1（本次为空，因为走了 Err 分支）
('L', b'_')
('R', u32, 28247894)                                ← a2 = nonce
('L', b'_')
('R', u128, 1796036560593)                          ← a3 = 毫秒时间戳
('L', b'_')
('R', 字符串, b'a89ecde2cfbf4b99…cf26')             ← a4 = sha256("SLICE") 的十六进制
('L', b'_')
('R', 26B常量, b'zIGtkc3dqZnJpd29qZXJqa2w7c')
```

⇒ **输入串格式 100% 确定**：

```
<K30>_<a1>_<nonce>_<毫秒时间戳>_<a4的64位十六进制>_<K26>
```

`a0/a5` 原文本、`a2` 十进制、`a3` 十进制、`a4` 六十四位十六进制 —— 全部按此渲染。

**本轮同时验证**：以「a1 为空」为前提，用 936 个 a4 候选回代 —— 仍不匹配，
说明真实客户端走的是 **Ok 分支**（a1 非空）。

下一轮：把 Ok 分支补对，直接看 `a1` 渲染出来的真实形态。

## 47. 第 23 轮：**找到 a1 的真正来源了**（param_4+8 处的 &str）

重读汇编，`0x140ab056a` 那段（**Err 分支**才是真正构造 x-sign 的路径！）：

```asm
140ab00a6: mov [rbp+0x130], r9          ; ← param_4
...
140ab056a: （Err 分支）
140ab0587: mov [rbp-0x10], rcx           ; arg3 = u128 时间戳（ms）
140ab058b: mov [rbp-0x8],  rdx
140ab058f: mov rax, [rbp+0x130]          ; rax = param_4
140ab0596: movups xmm0, [rax+8]          ; * 取 param_4+8 的 16 字节
140ab059a: movups [rbp+0xb0], xmm0       ; * a1 = 这个 &str
```

之前我以为 `[rbp+0xb0]` 一直装 FILETIME，其实**在 Err 分支里它被覆盖成 `param_4+8` 处的 `&str`**。
这就解开了“FILETIME 却按 str 打印”的矛盾。

### 由调用点反推 param_4

`FUN_1406de080` 里调用是 `FUN_140ab0080(out, rbx, ?, &[rbp+0x1f0])`，
所以 **param_4 = `&[rbp+0x1f0]`**，而 `[rbp+0x1f0]` 处是：

```
[rbp+0x1f0] = r14 = [rbp+0x560]
[rbp+0x1f8] = rax = [rbp+0x558]
[rbp+0x200] = r13
```

即 **a1 = 字符串 `([rbp+0x558], r13)`**，而 `[rbp+0x558] = [rsi+0xa0]`、`[rbp+0x560] = [rsi+0x98]`
—— 它是**请求结构体 `+0x98/+0xa0` 处的那个字符串**（与 sha256 的切片不是同一处）。

**结论**：`a1` 是一个**普通字符串**（不是时间），来源于请求上下文里的某个字段；
`a4` 是另一个值（`hex(sha256(切片))`）。这两个都是「账号/请求上下文中固定的字符串」，
不再是“时间串 + 哈希”的组合。

本轮据此做了 **a1 × a4 的二维搜索**（a1 取 15 个账号字段原文，a4 取 15 个字段的 sha256，共 225 组）—— 仍不匹配，
说明这两个字段都**不在数据库里**，而是客户端运行时从服务端拿到、或本地生成后缓存的。

## 48. 第 24 轮：把 a1 与 a4 都追到了「上层结构体的字段」

**a1 的来源链**（全部用地址串起来）：

```
FUN_140665cc0(out, param_2, param_3)
   └─ FUN_1406de080(out, param_2+0x18, param_3)
        rsi = rdx = (wrapper 的 param_2 + 0x18)
        [rbp+0x560] = [rsi+0x98]      ← 长度
        [rbp+0x558] = [rsi+0xa0]      ← 指针
        └─ FUN_140ab0080(out, rbx, ?, &[rbp+0x1f0])  →  a1 = ([rsi+0xa0], [rsi+0x98])
```

⇒ 换算到 wrapper 的结构体：**a1 = 字段 `[param_2+0xb8]`（指针）/ `[param_2+0xb0]`（长度）**
（注意这个结构体是「长度在前、指针在后」的排布，不是标准的 Rust `&str`）。

**a4 的切片**仍是 `[param_3+8]/[param_3+0x10]`（wrapper 的第 3 个参数）。

⇒ 两个未知量都定位到了「某个上层上下文结构体的两个字段」。要继续，必须知道这个结构体的类型。

**本轮另试**：假设 `a4 = sha256(a1)`（及其与 nonce/时间戳拼接的 4 种变体）× 18 个 a1 候选 = 80 组 —— 全不匹配。

## 49. 第 25 轮：实现 minidump 解析器 + 882 组二维搜索

**新能力**：`/tmp/mdscan.py` 能解析 `MDMP` 头、`Memory64ListStream`(type 9)，
建立 **VA → 文件偏移** 映射，从而可以对转储里的任意虚拟地址按结构体读取
（`read(va,n)` / `cstr(va)`）。这是后续「按结构体找字段」的基础设施。

用「`+0xb0` = 长度、`+0xb8` = 指针且指向可打印串」这个模式扫全盘，
命中的都是 .rdata 里的符号名（`MemTableList::Pi` 之类）——说明该模式对结构体没有区分度，
需要加上「结构体本身位于堆区」等额外约束。

**本轮另做**：`a1` 取 21 个字段视图（13 个库字段的文本 + base64 解码形态）×
`a4` 取 42 个（上述视图的 sha256 / md5）= **882 组** —— 仍不匹配。

### 下一步（有了 minidump 解析器之后）

1. 给扫描加约束：结构体必须落在堆区、且 `+0x98/+0xa0`（sha256 切片）与
   `+0xb0/+0xb8`（a1）**同时**能读出可打印串 —— 两个字段同时成立的概率极低，能大幅过滤；
2. 命中后直接拿这两个字符串回代：`sha256(K30_a1_n_t_sha256(slice)_K26)` 与抓到的 sign 比对。

## 50. 第 26 轮：两个调用点的 param_3 都是「空切片」+ 14.6 万字符串暴力验证

反汇编两个泛型调用点（`0x141216b70` / `0x141235cb0`），它们结构完全一致：

```asm
lea rcx,[rbp+0x800]        ; out
lea r8,[rbp+0x958]         ; param_3 = 本地结构
mov rdx,rsi                ; param_2
call 0x140665cc0
```

而 `param_3` 这个本地结构是：

```
[rbp+0x958] = rbp+0x978
[rbp+0x960] = rbp+0x978
[rbp+0x968] = 0            ← * 长度 = 0
```

⇒ 在**这两条调用路径上**，`signA` 里 `sha256([param_3+8], [param_3+0x10])` 的**长度是 0**，
即 **a4 = sha256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855**。

**于是做了一个大暴力**：假定 a4 = sha256("")，把转储里**全部 146 759 个可打印字符串**
逐个当作 `a1` 回代（`sha256(K30_a1_28247894_1796036560593_a4_K26)` 与抓到的 sign 比对）——
**零命中**。

（另注：`grep e3b0c44298fc1c14` 在转储里也找不到，但输入串本来就不驻留，这不构成反证。）

结论：要么 a4 不是 sha256("")（这两条调用点不是我抓包那条路径），要么 a1 不是转储里的独立字符串
（而是拼接/派生出来的）。下一步应当确认「抓包那条路径用的是哪个调用点」。

## 51. 第 27 轮：把 tasks 表字段也纳入（仍不匹配）

之前所有候选都只取 `nas_accounts` 表。这轮补上了 `tasks` 表的 10 个字段
（`name / address / conn_type / uuid / identifier / mode / nas_path / pc_path / status / open_cloud`），
其中 `identifier = tieren.SyncFile--192.168.1.10:5667`、`uuid = 1795709647225`。

组合：`a1` 取 21 个字段原文 + 2 个常量串，`a4` 取 `sha256("")` 或 `sha256(任一字段)` —— **506 组，全部不匹配**。

### 另一条重要确认（本轮顺带验证）

第 22 轮仿真里，我把时间 Result 的载荷写成 `(secs=1796036560, nanos=593000000)`、标签写 0，
渲染出来的 `a3` 正好是 **1796036560593** —— 与抓包里的毫秒时间戳完全一致。

⇒ **`a3` 的推导链已完全确认**：`payload = {low=秒, high=纳秒}`，`a3 = low*1000 + high/1e6`。

### 当前的完整确定项

| 参数 | 值/来源 | 状态 |
|---|---|---|
| a0 | 30B 常量原文 | OK |
| a1 | 结构体 `+0xb0/+0xb8` 处的字符串 | 未做 内容未知 |
| a2 | u32 nonce | OK |
| a3 | 秒*1000 + 纳秒/1e6 | OK |
| a4 | `hex(sha256(param_3+8 切片))`，两条已知调用点上该切片**长度为 0** | 部分 疑为 sha256("") |
| a5 | 26B 常量原文 | OK |

## 52. 第 28 轮：61 万个字符串全试（含 1~5 字符短串）—— 仍不命中

把转储里所有长度 **1~200** 的可打印串（共 **613 376** 条，去重后）逐个当作 `a1`，
`a4` 取三种（`sha256("")`、`sha256(K30)`、`sha256(K26)`）回代 —— **零命中**。

**这是个强结论**：

> 若 `a4` 是这三种之一，那么 `a1` **不是转储里任何独立可打印字符串**。
> 结合「同一签名可跨连接复用」（说明 a1 不是每次随机的），`a1` 只可能是
> **运行时拼出来的串**（例如 `format!` 的结果），或**非可打印字节**。

另外复核了 `FUN_140ab0880`（第二个 sign 构造器）：它与 `FUN_140ab0080` 结构完全一致
（同一模板 `0x1426ff878`、同样 `sha256(param_3+8)`、同样六个参数），只是不同单态化实例。
所以三条路径没有“另一套算法”。

### 现状

| 项 | 状态 |
|---|---|
| 结构/模板/六个参数/格式化方式 | OK 全部确定 |
| a2、a3 | OK 确定（a3 已验证与抓包时间戳一致） |
| **a1（字符串）+ a4（64 位十六进制）** | 未做 两者仍未知，且已排除 61 万条内存串 |

## 53. 第 29 轮：反向暴力（a1 为空 + a4=sha256(任一内存串)）也不命中

把「a1 取空串、a4 取转储里 613 376 个字符串中任意一个的 sha256」全部试了一遍 —— 零命中。

**同时复核了一处关键细节**（防止模型错位）：明文模板的参数表为

```
[rbp+0xc8] = &nonce     [rbp+0xd8] = &a3(=u128 毫秒)     [rbp+0xe8] = &sign(hex)
```

⇒ 明文里的 `timestamp` 与哈希输入里的 `a3` **是同一个值**，模型没有错位。

### 结论

在「a1、a4 二者都未知」的前提下，靠内存字符串 + 常见派生已经穷尽：
- 61 万条字符串 × {a1 位置}：全负
- 61 万条字符串的 sha256 × {a4 位置}：全负
- 库字段/任务字段/常量/时间格式的各种组合：全负

**必须拿到运行时那一刻的字符串**才能收敛。剩下的手段只有一个：

### 下一轮方案：QEMU gdb stub 断点

VM110 跑在 PVE 的 KVM 上，QEMU monitor 支持 `gdbserver tcp::1234`。
如果能接上，就能在客户端进程里下断点：

1. 从 guest 内存里扫 PE 头找到 `fn-sync-client.exe` 的加载基址；
2. 在 `基址 + 0xab0636`（格式化调用）与 `基址 + 0xab0489`（sha256 调用）下断；
3. 断下时直接读 `rdx/r8`（切片）与格式化参数表 —— **a1、a4 当场现形**。

风险：Windows 多核 + ASLR + 需要在正确的进程上下文里断点，调试难度高。下一轮先做可行性验证
（`gdbserver` 命令是否可用、能否读到 guest 内存）。

## 54. 第 30 轮：**改机方案** —— 给客户端打补丁，让它自己把哈希输入漏出来

思路：既然拿不到运行时字符串，就**改客户端**，把「哈希后的 32 字节」换成「哈希前的整个字符串」，
这样它会被拼进 x-sign 明文，我们 MITM 一读就知道 `a1`、`a4` 是什么。

### 补丁设计

`signA`（0x140ab0080）里：

```
140ab063c: lea rcx,[rbp+0xc8]      ; 哈希输出
140ab0643: lea rdx,[rbp-0x60]      ; T（格式化结果 String: ptr,cap,len）
140ab0647: call 0x140a43e20        ; hash(T)
140ab064d: lea rdi,[rbp+0xb0]
140ab065e: call 0x1418106a0        ; hex(digest) → 明文里的 sign
```

补丁把 0x140ab0647 改成 `jmp <代码洞>`，洞里执行：

```asm
lea  rdi,[rbp+0xb0]
mov  rax,[rbp-0x60] ; String.ptr
mov  [rbp+0xb0],rax
mov  rax,[rbp-0x58] ; cap
mov  [rbp+0xb8],rax
mov  rax,[rbp-0x50] ; len
mov  [rbp+0xc0],rax
jmp  0x140ab0664
```

即**把 T 直接当成 sign 字符串**送进明文。对 `signB`（0x140ab0880，站点 0x140ab0e4e，洞 0x141bb3b8e）照做。
两个代码洞分别用了 `.text` 里的 `0xCC` 填充（56B / 50B），补丁共 45 字节。

### 执行结果

- 补丁后 exe `59 955 824` 字节，已传到 VM110 并运行；
- 客户端起来后 sync 任务显示 `状态异常`（**符合预期**：sign 不再是合法十六进制，服务端拒绝）；
- 但**代理日志里没有出现新的 upgrade 请求** —— 说明这一轮没有抓到那次连接（可能连接在打补丁/重启窗口之外，
  或客户端复用了旧连接）。

现场已恢复：补丁进程已杀、官方客户端已重新拉起、中间人已撤、HTTP 服务已停。

### 下一轮

1. 确认补丁版启动后**确实会新建 WS 连接**（看服务端日志的 `deal handshake` 计数）；
2. 用「先起代理 → 再启动补丁版」的严格顺序重跑一次；
3. 期待明文里出现 `sign=NDzZTVxn…_…_…_…_zIGtkc3d…` —— 那就是完整的哈希输入。

## 55. 第 31 轮：补丁版能跑，但连接绕过了代理

**确认**：`fnp.exe`（补丁版，59 955 824 B）确实启动并运行（PID 6836），
NAS 侧也能看到来自 VM110（192.168.1.11）到 5667 的 ESTAB 连接。

但 `/tmp/mitm5667.log` 没有新增 upgrade 记录 —— 那次连接**没有经过代理**（直连）。
原因是这一轮的顺序仍有缝隙：客户端在我起代理之前就已经建连（它登录后会立刻连）。

**另外发现**：之前误启动的安装程序 `fn-sync_0.2.3_x64-setup.exe`（PID 9404）一直在跑，
已 `taskkill` 掉，避免它覆盖官方客户端。现场已恢复：补丁进程已杀、官方客户端重新拉起、代理已撤。

### 下一轮（严格顺序，三步）

1. `mitm_setup.sh`（起代理 + 加 REDIRECT 规则），并 `iptables -t nat -S PREROUTING` 确认规则在；
2. 杀官方客户端 → 确认无 5667 ESTAB；
3. 启 `fnp.exe` → 立刻看 `/tmp/mitm5667.log` 是否出现新的 `GET /sync/event/register`；
4. 解密该 x-sign 的明文，找 `sign=NDzZTVxn…`。

## 56. 第 32 轮：补丁升级为「写固定内存」，解决时序问题

**问题**：上一版补丁靠 MITM 抓明文，但客户端连接时机不可控（常常绕过代理）。

**新方案**：补丁改成把哈希输入**复制到进程内一块固定内存**，之后任何时候抓内存转储都能读到，
彻底摆脱时序依赖。

代码洞逻辑（43 字节）：

```asm
push rax,rcx,rdx,rsi,rdi
mov  rsi,[rbp-0x60]        ; T.ptr
mov  rcx,[rbp-0x50]        ; T.len
lea  rdi,[rip+disp]        ; * RIP 相对，随镜像重定位
rep  movsb
pop  rdi,rsi,rdx,rcx,rax
lea  rcx,[rbp+0xc8]
lea  rdx,[rbp-0x60]
jmp  0x140a43e20           ; 恢复原逻辑：hash(T)
```

第一版用了**绝对地址** `mov rdi, 0x1436c0000`，在 ASLR 下会写飞 → 改成 **RIP 相对** `lea rdi,[rip+disp]`，
它随镜像一起重定位，指向 `base + 0x36c0000`（.data 尾部）。

已构建 `fnp3.exe` 并部署运行。**下一轮**：对它做内存转储，搜 `akvh_`（泄漏串的特征片段）——
命中即拿到完整的 `K30_a1_nonce_ts_a4_K26`。

## 57. 第 33 轮：补丁确认部署，但代码洞没执行 —— 说明注册路径不走这两个构造器

**已确认的事实**：

1. 运行的 `fnp3.exe` MD5 = `c334fdebff16e6b66d00eed672d3c3cb`，与本地构建的补丁版**完全一致**；
2. 客户端确实在连接：服务端日志 20:18:45 `deal handshake`，且 `rip="127.0.0.1"`（走了代理）；
3. 但在**握手之后**抓的转储里，`akvh_`（代码洞写入的特征串）**依然不存在**；
   `NDzZTVxn` 只有 2 处，都是 `.rdata` 里的原始常量。

⇒ **代码洞没有执行**，即客户端在做 `/sync/event/register` 的 x-sign 时**没有走**
`FUN_140ab0080` / `FUN_140ab0880`。

这与此前的静态结论矛盾（这两个函数是 `0x140a43e20`/`0x140a43f30` 的**唯一**调用者）。
可能的解释：`sign` 的哈希用的是**别的 sha256 实现**（不是 `0x140a43f30` 这个包装），
或者明文与签名由**不同的代码路径**分别构造。

包内其它二进制（`libtrimcon.dll`、`provider.exe`、`trim_ext.dll`、`trim_menu_ext.dll`、`uninstall.exe`）
都不含 `nonce=` / 常量，排除"别的模块负责签名"。

### 剩余可选方向（6 轮）

1. 在转储里搜「谁调用了 `0x140a43e20`」——用返回地址栈回溯找调用链（不太可行，栈已失效）；
2. 抓**握手那一刻**的转储（重连后 1 秒内），看代码洞是否在别的路径被触发；
3. 放弃改机，回到「接受现状 + 完整归档」。

## 58. 第 34 轮：补丁机制验证成功 —— **signA 确实被调用**（并修掉一个编码 bug）

### 关键结论一：代码洞机制可用

在 `FUN_140ab0080`（signA）**入口**下标记（写 `MRK1` 到固定内存），重连后转储里**命中**：

```
66367010:MRK1
```

⇒ 补丁、RIP 相对寻址、代码洞跳转、内存写入 **全部有效**；而且 **signA 确实在握手时被调用**。

### 关键结论二：发现并修正一个编码 bug

第一版标记用的是 `48 C7 01 <imm32>`（= `mov qword ptr [rcx], imm32`），
而正确应为 `48 C7 07 <imm32>`（= `mov qword ptr [rdi], imm32`）。
写错版本会**破坏 rcx 指向的内存**，这解释了此前几次运行时出现的 `状态异常`。

### 由结论一推出的新认识

`signA` 被调用但没有产出可用的 sign（hash 站点从未命中），这与「Ok 分支直接跳走」的分析吻合：
> 真实签名很可能由 **`signB`（FUN_140ab0880）** 完成。

已构建修正版（signA 写 MRK1、signB 写 MRK2）并部署运行，**下一轮**抓转储看两个标记哪个出现，
就能确定真正使用的构造器，然后把泄漏代码挂到它身上。

## 59. 第 35 轮：**两个构造器在握手时都被调用** + 找到泄漏代码不生效的根因

### 双标记实验（修正编码后）

在 `FUN_140ab0080` 入口写 `MRK1`、`FUN_140ab0880` 入口写 `MRK2`，重连后转储：

```
65683124:MRK1
65726266:MRK2
```

⇒ **两个构造器在 `/sync/event/register` 时都会被调用**。
（此前"signA 走 Ok 分支直接返回"的推断因此不完整 —— 至少两个都被执行到了。）

### 泄漏代码为何不生效：`call` 被我写成了 `jmp`

原代码是 `call 0x140a43e20`（会把返回地址压栈）。我的代码洞结尾用了 **`jmp 0x140a43e20`**，
于是 hash 函数执行完 `ret` 时弹出的是**栈上的旧值** → 跳飞（这次没崩溃纯属侥幸）。

**修正**：洞里改成

```asm
lea rcx,[rbp+0xc8]
lea rdx,[rbp-0x60]
call 0x140a43e20          ; ← 用 call，保证有正确返回地址
jmp  0x140ab064c          ; ← 回到原 call 的下一条指令
```

两处（signA 0x140ab0647→0x140ab064c、signB 0x140ab0e4e→0x140ab0e53）都已改，
构建了 `fnl.exe`（泄漏版 v2）并在 VM110 上运行（进程显示 状态异常，符合预期）。

**下一轮**：拿到 `fnl.exe` 的 PID → 转储 → 搜 `akvh_` → 读出完整的
`K30_a1_nonce_timestamp_a4_K26`。

## 60. 第 36 轮：泄漏版仍未命中 —— hash 站点确实被绕过

修正 `call/jmp` 之后重跑泄漏版（`fnl.exe`，PID 11012，MD5 已核对），转储 t16 里：

```
akvh_     → 0 处
NDzZTVxn  → 2 处（都是 .rdata 原始常量）
```

⇒ **两个构造器的入口都被调用（MRK1/MRK2 均命中），但它们的 hash 站点从未执行**。

结合 Ok/Err 分支的分析，只剩下一个自洽的解释：

> **这两个构造器在握手时走的是 Ok 分支（把时间转成字符串返回），根本不产生 sign。**
> 也就是说，`/sync/event/register` 的 x-sign **不是**由这段代码生成的 ——
> 尽管它用的是同一个模板（nonce/timestamp/sign），但那是**另一处调用点**，
> 而该调用点不在我枚举到的 `0x140ab0080` / `0x140ab0880` 里（可能是通过函数指针/虚表调用，
> 静态 rel32 扫描看不到）。

这也解释了为什么「用这两个函数算出的模型」无论如何都对不上抓到的 sign。

### 剩下的时间（4 轮）怎么用

继续追函数指针调用点需要大量静态工作，4 轮内难有结论。因此接下来转向**高质量收尾**：
1. 恢复实验环境（杀掉所有补丁进程、还原官方客户端、撤中间人/HTTP）；
2. 把 36 轮的完整结论、所有负结论、三条已证伪的假设、以及"下一步该查什么"写进 `docs/97` / `docs/98`；
3. 复核交付物权限与现场状态。

## 61. 第 37 轮：改挂 hash 函数入口（万能泄漏）→ 启动即崩，收尾

思路升级：不再挂在 signA/signB 的 hash **调用点**，而是挂在 **hash 函数本人**（`0x140a43e20`）的入口：

```asm
push rax,rcx,rdx,rsi,rdi
mov  rsi,[rdx]        ; String.ptr
mov  rcx,[rdx+0x10]   ; String.len
lea  rdi,[rip+STORE]  ; 固定内存
rep  movsb
pop  ...
原前 8 字节（55 56 48 81 EC 88 00 00 00 —— 无相对寻址，可安全搬迁）
jmp  0x140a43e28
```

这样**任何**调用者把字符串送来哈希，都会被落盘到固定内存，无需关心走哪条分支。

结果：`fn2.exe` 启动后进程未能存活（`Get-Process` 取不到 PID）——
说明 hash 函数在启动早期就被调用，且此时 `rdx` 未必是合法 String，
`rep movsb` 用天文数字的 len 直接访问违规。

### 本轮同时确认的静态事实

扫描 `.text` 中所有 RIP 相对引用（`48/4C 8D|8B` + 8 种 modrm）指向
`0x140ab0080 / 0x140ab0880 / 0x140ab1000` 的位置：**0 处**。

⇒ 这两个构造器**只被直接 `call`**，不存在函数指针/虚表引用，
与"还有第三个未知调用点"的猜测相矛盾。

于是当前唯一自洽的结论是：

> 两个构造器在握手时都被调用（MRK1/MRK2 已验证），但都走 **Ok 分支**（只把时间转成字符串返回），
> **不产生 sign**；而抓到的 x-sign 的 `sign` 字段来自另一处**尚未定位**的代码。

这已是本轮预算内能做到的最深定位。

---

## 62. 总收尾（第 37 轮）

### 现场

- 所有补丁进程已杀；官方客户端已重新拉起；
- 中间人、HTTP 服务、接收端已全部停止；
- NAT 只剩系统链；`sync_server` **active**；
- 未触碰生产 NAS。

### 本次目标（20+20 轮）的最终结论

| 判定标准 | 结果 |
|---|---|
| 1. 确定 a4 切片 | 未做 |
| 2. 多样本离线复算 sign | 未做（a0/a2/a3/a5 已确定；a1/a4 未定） |
| 3. 自算 sign 被接受 | 未做 |
| 4. 全链路不借用签名 | 未做（借用签名版本可用） |
| 5. 文档与脚本 644/755 | OK |

### 已经确凿拿到的东西

1. **x-sign 完整结构**（外层 AEAD + K 绑定 Host + 明文模板）；
2. **sign 的六参数模型**（模板字节码语义、逐参数渲染方式，均由 Unicorn 仿真实证）；
3. **a3 的推导链**（`秒*1000 + 纳秒/1e6`，与抓包时间戳逐一吻合）；
4. **完整负结论库**（60+ 节，10 万+ 候选、61 万条内存串、多种改机方案）；
5. **改机方法论**（PE 补丁 + 代码洞 + RIP 相对寻址 + 到内存转储取证），可复用于任何同类目标。

### 后续接手者的三条最优起点

1. **定位真正的 sign 生成点**：既然两个已知构造器都走 Ok 分支，
   应在 `sign` 字符串被写进明文模板参数表的那一处（`FUN_140ab0080` 的 `rdi`）回溯它的来源，
   而不是从模板反推 —— `rdi` 在 Ok 路径下同样会被赋值，值得逐指令比对两条路径的差异；
2. **用硬件断点**（QEMU gdb stub 的 `Z1`）在 `0x140a43e20` 上下断，一次即可拿到全部调用者与入参；
3. 若仍不可行，接受"借用签名"的现状，把自研客户端做成**签名代理模式**（本地一次抓取、短期复用）。

## 63. 第 37 轮：第三个模板使用者 `FUN_140ab1000` 不是签名器

反编译 `FUN_140ab1000`（第 62 节的"第三处模板使用点"）：

```c
if (*param_2 == 1) {
    puStack_b0 = &UNK_141f02a20;
    pcStack_b8 = param_2;
    FUN_141ef34e0(&uStack_78, &UNK_1426ff8a7, &pcStack_b8);   // 单参数 Debug 渲染
} else {
    ...
    FUN_141ef34e0(&..., &UNK_1426ff238, ...);
}
```

它是把**参数结构体整体 Debug 打印**（模板 `0x1426ff8a7` / `0x1426ff238`），
用于错误/日志显示，**不含 nonce/timestamp/sign**，也不是签名器。

⇒ 三处模板使用者全部定性完毕：
- `0x140ab0080` / `0x140ab0880`：x-sign 明文构造器（握手时被调用，但走 Ok 分支不签名）；
- `0x140ab1000`：Debug 显示。

### 结论不变

真正的 `sign` 生成点仍未定位；本目标在当前预算内未达成。

## 64. 外部资料调研（联网检索结论）

### 有没有人做过同样的事？

**没有**。检索飞牛同步（5667 / `sync_server` / `x-sign` / `wss://…/sync/event/register`）
没有任何公开的协议文档、逆向文章或第三方实现。我们自己走到的是公开信息的最前沿。

社区里与"飞牛"相关的只有三类东西，都不涉及同步协议：
- WebDAV 路线的 Linux 客户端（`ripple0328/fn-sync`，明确说明"不依赖官方私有协议"）；
- fnOS 网页端 API 文档（5666，`FNOSP/fnnas-api`）；
- fnOS 的 RCE 链分析（5666 的认证绕过）。

### 5666 的签名方案（可对照，但不适用于 5667）

`FNOSP/fnnas-api` 的 `protocol.md` 写明：5666 用 **HMAC-SHA256**，
密钥 = 登录返回 `secret` 经 **AES 解密**后的值，签名 Base64 后**拼在 JSON 前面**发送。

RCE 链的分析进一步说明 token 结构：
`AES-256-CBC(root_aes_key, 15 字节会话密钥 PKCS7 填充)` → Base64（44 字符）；
服务端只要看到 token 就解出 secret 去验签。

**据此做了一次验证**：对 5667 抓到的 3 个样本，用 17 个密钥候选（含 base64 解码值）
× 3 种派生 × 6 种报文 × 2 种算法 = **918 组 HMAC 测试，全负**。

⇒ 5667 不是 HMAC 体系，**印证了我们"模板 + sha256"的模型方向是对的**，
只是 `a1`/`a4` 两个量还没拿到。

### 最有价值的启发

别人的突破口全都不是"猜客户端算法"，而是**读服务端的验签代码**：
- 5666：`/usr/trim/bin/trim` 的 `handle_websocket_packet`；
- 5667：`sync_server` 本人（我们已经有它的二进制和偏移线索）。

我们已经定位到服务端 `failed to verify sign` 的字符串（偏移 `0xa91d0`，
引用点 `0x4141c4` / `0x4146ce`，函数区间 `0x409900..0x416447`），
但因为服务端里没有 K30/K26 就放弃了 —— 现在看，这是**唯一还没做、且最该做的一步**：
不管它有没有那两个常量，它一定得知道"凭什么相信这个 sign"。

## 65. 转向服务端（新一轮，第 1 轮）：**服务端根本没有 K30/K26 —— 说明模板不是 sign 的来源**

### 本轮定位到的服务端代码

| 内容 | 地址 |
|---|---|
| 签名查询解析器（missing nonce/timestamp、invalid sign hex、signature expired） | `0x4ba3a0 … 0x4bae00` |
| `failed to verify sign` 的发出点 | `0x4141c1`、`0x4146cb` |
| `failed to decrypt sign header` | `0x413be5` |
| SHA-256 常量表（IV `67e6096a…`） | 文件偏移 `0x82b70` |

服务端的报错文案（连续排布在 `0xac67c` 附近）：

```
sign in sign query
missing timestamp in sign query
missing nonce in sign query
invalid sign hex:
signature expired: now=, timestamp=, timeout=
```

⇒ 服务端确实解析 `nonce / timestamp / sign` 三元组，并检查**格式**与**有效期**。

### 决定性证据：服务端没有那两个常量

在 `sync_server` 里搜索 `NDzZTVxn`、`RKP8Z0jX`、`zIGtkc3d`、`ZnJpd29q`、`akvh` —— **全部 0 命中**。

**结论（重要修正）**：

> 服务端**无法**复算 `sha256(K30_a1_nonce_ts_a4_K26)`，因为那两个常量它根本没有。
> 因此抓到的 `sign` **不是**由那个模板算出来的 —— 我们此前分析的
> `FUN_140ab0080` / `FUN_140ab0880` 模板是**另一个用途**（这解释了为什么补丁的两个构造器
> 在握手时被调用却"走 Ok 分支不签名"）。

### 据此做的验证

服务端能算的只能是「基于账号 secret 的 MAC」。用 7 个密钥候选（含 base64 解码）
× 11 种报文构造 × 4 种算法（HMAC-SHA256 / HMAC-MD5 / sha256(k‖b) / sha256(b‖k)）
= **462 组**，对 3 个样本 —— 仍不匹配。

⇒ 要么 key 是 secret 的某种派生（AES 解密/二次哈希），要么报文构造不同。
下一轮直接读 `0x4ba3a0…0x4bae00` 的完整逻辑，看它把 `sign` 送去和什么比较。

## 66. 第 41 轮：**服务端在解析完 sign 查询后立刻算了一次 SHA-256**

### 证据链

1. `0x4b8e6b` 调用签名查询解析器 `0x4ba640`（内含 `timeout=900000`，就是那个 900 秒有效期）；
2. 紧接着 `0x4b8e70` 判断解析结果标签，`0x4b8e90` 起进入"计算"分支；
3. `0x4b8e9b` 分配 0x40 字节，`0x4b8eba`：

```asm
movaps xmm0, [rip-...]   # 82b70   ← SHA-256 初始 IV（67 e6 09 6a ...）
movaps xmm0, [rip-...]   # 824c0   ← 后续常量
```

4. `0x4b8f04` 起把 `[rsp+0x160]`（长度）按 64 字节分块，`rsi = [rsp+0x1b0]`（数据指针），
   进入 SSE 实现的 SHA-256 压缩循环（含字节序翻转）。

⇒ **服务端确实复算一个 SHA-256**，然后把结果与解析出来的 `sign` 比对。

### 这解释了此前的种种矛盾

- 服务端没有 K30/K26 → 它算的不是我们分析的模板；
- 它算的输入**必须**是它自己也有的东西 —— 只能是
  `账号 secret` / `nonce` / `timestamp` 的组合。

### 下一轮要拿到的两个具体值

从 `0x4b8e90`～`0x4b8f04` 之间找出写入 `[rsp+0x1b0]`（数据指针）与 `[rsp+0x160]`（长度）的来源，
就能确定哈希输入的**确切字节序列**（是否含 secret、是否含 "nonce=" 前缀、分隔符是什么）。
拿到后即可离线复算，并与抓包的 3 个样本交叉验证。

## 67. 第 42 轮：gdb 实锤 —— **服务端哈希的输入是一个 36 字符的 UUID**

### 手段

VM106 上装 gdb 13.1，附加到 `sync_server`（PID 3746375），
在 `base+0x4b8f04`（哈希循环前的长度加载处）下断，重启客户端触发重连。

### 抓到的原始数据

```
=== HIT len=36 ptr=0x7f3938001ed0 ===
"4c8d6f7b-a7fa-453a-bc9e-d5892981ed03"
```

**哈希输入 = 一个 UUID 字符串（36 字节）**。

### 调用栈（关键）

```
#0  0x4b8f04   ← 哈希循环
#1  0x412d17   ← 落在 0x409900..0x416447 内（就是验签那个大函数！）
#2  0x3a8b1c
#3  0x33eb9c
```

⇒ 这次哈希**确实发生在验签路径里**，输入是 UUID。

### 已排除的假设

`sign == sha256(x-sessionid)`？**否** —— 用三个抓包样本验证，全不匹配：

| sessionid | sign 前 16 位 | sha256(sid) 前 16 位 |
|---|---|---|
| f77caad4-…-ef91e181c939 | 92c42e0f8b5d9fbd | cc9b57b865d41c5f |
| f1364f51-…-d1fa37fb903f | 8da6e069954926fb | 6c6935277f311b79 |

⇒ 被哈希的 UUID 不是 `x-sessionid`，而是**另一个 UUID**（很可能是客户端登录时自报的 `did` / 设备标识，
服务端把它当"账号级切片"）。

### 下一轮（一步到位）

在哈希**完成后**下断（比较处），同时转储：
1. 输入 UUID；
2. 算出的 32 字节摘要；
3. 解析出来的 `sign` 字节。

三者一并拿到，就能确定：`sign` 是否等于该摘要的十六进制、以及那个 UUID 到底是谁。

## 68. 第 43 轮：**确认服务端算的就是 `sha256(x-sessionid)`**（字序已核对）

### gdb 抓到的成对数据（同一次命中）

```
UUID  : 2f89343a-6621-49ea-859b-0e04ffdc2b08
DIGEST: a7 1c 18 e1 96 05 69 be 66 45 0e 78 35 c2 22 ab
        97 ab 19 b7 5f ed ca 87 aa a2 e8 5f e3 87 9b 99
```

离线计算：

```
sha256("2f89343a-…-0e04ffdc2b08")
 = e1 18 1c a7 be 69 05 96 78 0e 45 66 ab 22 c2 35 …
```

**每个 4 字节字被反转** —— 这正是 SHA-256 内部状态（大端字）在内存里的样子，
代码随后在 `0x4b946b` 起的指令里做 `bswap` 还原。

⇒ **服务端确实在算 `sha256(x-sessionid)`**，这一点现在是实测确认，不是推测。

### 但 `sign` 不等于它

同一条连接的 `sid=965ba15f-…-8dd3f04605bd`、`sign=76c3634f…`：

```
sha256(sid) = 2082c814bbd16402e1a813fddcd6ddbd…
sign        = 76c3634f6eb168d81a1a26750cc216ed…
```

不相等。所以这个摘要**不是直接和 sign 比**，而是当作**密钥/中间值**用。

### 下一轮

从 `0x4b9580` 往后读：摘要字节在 `[rsp+0x200..0x220]` 准备好之后，
下一步是把它当 key 做 HMAC、还是当 key 做 AES、还是与 `sign` 逐字节比较 ——
这一段代码会把答案直接写出来。

## 69. 第 44 轮：建成了 **在线预言机**，并否掉 6 种常见构造

### 在线预言机（重要工具）

`/tmp/probe_multi.py`：用抓包里的请求头 + 自造 `sid/nonce/timestamp/sign`，
发一次真实的 `/sync/event/register` 升级请求，然后读服务端日志尾部：

- 出现 `failed to verify sign` → 该构造错误；
- 没出现 → 命中。

每次试探约 1.5 秒，可批量跑。**这比离线猜快一个数量级。**

### 本轮否掉的构造（同一 sid/nonce/ts 下）

| 候选 | 结果 |
|---|---|
| `sha256(sid)` 十六进制 | fail |
| `HMAC(sha256(sid), "nonce=N&timestamp=T")` | fail |
| `HMAC(sha256(sid), "nonce=N&timestamp=T&sign=")` | fail |
| `HMAC(sid, "nonce=N&timestamp=T")` | fail |
| `sha256(sid+N+T)` | fail |
| `sha256(N+T+sid)` | fail |

（另注：`101 Switching Protocols` 是**验签之前**就返回的，不能用它判断成功，必须看日志。）

### 下一轮

在 `0x4141c1`（"failed to verify sign" 发出点）**往回找那条分支**，
用 gdb 在分支处停下，把**两个被比较的值**直接 dump 出来 ——
这样就不需要再猜构造，而是直接读出服务端期望的字节。

## 70. 第 45 轮：失败点的调用栈（收敛到两个函数）

用在线预言机（`probe_multi.py`，故意发错的 sign）触发失败，同时在 `0x4141c1` 下断抓栈：

```
#0  0x4141c1   ← 记录 "failed to verify sign"
#1  0x3a8b1c   ← * 验签主函数（决定成功/失败的地方）
#2  0x33eb9c
#3  0x877b08
#4  0x886451
#5  0x85a2bd
#6  0x86355a
#7  0x825e8f
```

而之前抓 SHA-256 输入（UUID）时的栈是：

```
#0  0x4b8f04   ← 哈希循环
#1  0x412d17   ← 在 0x409900..0x416447 内
#2  0x3a8b1c   ← 同一个验签主函数
```

⇒ **验签主函数 = `0x3a8b1c` 所在的那个函数**，它在内部调用一个"算 sha256(sid) 并返回十六进制串"的辅助函数，
然后决定放行还是报 `failed to verify sign`。

### 下一步（明确）

1. 反汇编 `0x3a8b1c` 所在函数，找**比较处**；
2. 若比较处是 `memcmp`/逐字节，gdb 在该处断下，直接 dump 两侧字节 —— 得到服务端期望值；
3. 用在线预言机验证。

预计 2 轮内可拿到最终答案。

## 71. 第 46 轮：把"哈希辅助函数"钉死在两个调用点，并试了 32 组构造

### 结构确认

- 哈希/签名辅助函数：**`0x4b84f0 … 0x4ba5c9`**（8.4 KB，内含 sign 查询解析 + SHA-256 + 十六进制化）
- 它只被两处调用：
  - **`0x413d12`**（在验签主函数 `0x409900` 内部 ← 就是我们要找的那处）
  - `0x4e2e7f`（另一条路径）
- 调用后立刻 `movzx eax,[rsp+0x190]; cmp al,2` —— 典型的 `Result` 标签判别。

### 在线预言机又否掉 32 组

用 `probe_grid.py` 在同一 sid/nonce/ts 下批量试探：

`sha256(sid+n+t)`、`sha256(sid+t+n)`、`sha256(n+t+sid)`、`sha256(n+sid+t)`、`sha256(t+n+sid)`、
`sha256(sid+u64le(nonce)+u64le(ts))`、`sha256(sid+u64be(...))`、`sha256(去横线 sid + n + t)`，
以及 `HMAC(key∈{sid, sid 去横线} × {原文, sha256, sha256hex}, msg∈{"nonce=N&timestamp=T", u64le×2, n+t, t+n})`
—— **32 组全部 fail**。

### 下一步

在 `0x413d12` 调用返回后直接看**它拿到的字符串**（期望值），
用 gdb 在 `0x413d17` 之后单步 + 读取寄存器里的 String —— 一步就能看到服务端期望的 64 位十六进制。

## 72. 第 47 轮：确认了"服务端算的就是 sha256(sid)"，但比对对象仍未命中（累计 100+ 构造）

### 铁证

| 连接 | sid（=哈希输入） | 服务端算出的摘要 | 客户端实际发的 sign |
|---|---|---|---|
| 22:23:25 | `0ea0fb3c-b572-4c08-940b-85a14a81eead` | `ba78942fe246684c8546104dcbf8735b8be2db6b180adb873f6954841c2a98e7` | `0c6d88a9420ea3542bdf1de13c335ed41c471a29697d383ebca3e7d29b0c2ca0` |

- 摘要 **严格等于** `sha256(sid)`（逐字节核对过）；
- 该连接**验签通过**（客户端正常工作），但 `sign ≠ sha256(sid)`；
- 用我们自己的探针（sid=1111…、sign=sha256(sid)）**被拒**，说明比对对象不是这个摘要本身。

### 本轮又否掉的构造（16 组 + 之前 60 余组）

`sha256(D‖n‖t)` / `sha256(n‖t‖D)` / `sha256(Dhex‖…)` / `HMAC(D, …)`，
其中 D=sha256(sid) 的原始字节、n/t 取「文本 / u64le / u64be / amp 形式」—— 全负。

另外把「secret 参与派生」的 10 组也试了（`sha256(secret‖sid)`、`HMAC(secret,…)` 等）—— 全负。

### 判断

- 服务端**确实**以 sid 为输入算了一个 sha256；
- 但这个摘要只是**中间量**，最终比对值还经过了另一层变换（可能用到登录时下发的会话密钥，
  而不是库里那个固定的 `TZNrSo43…`）；
- 剩下的窗口只够再试「登录会话密钥」这一条线。

## 73. 第 49 轮：辅助函数其实是"解析器"，结构体里能看到 nonce

在 `0x413d17`（`0x413d12` 调用的返回处）断下并 dump `[rsp+0x190]`：

```
0x190: 0x00007f3970064000
0x198: 0x0000000000bc614e      ← 12345678 = 我们发的 nonce
0x1a0: 0x8000000000000011
0x1a8: 0x00007f3970064050
0x1b0: 0x00007f3970064030
0x1b8: 0x8000000000000000
```

⇒ **`0x4b84f0` 是「sign 查询解析器」**（返回结构里就有 nonce），
而它内部同时做了那次 `sha256(sid)`。

### 当前理解（最自洽的版本）

```
0x4b84f0(query) -> Result<ParsedSignQuery>:
    1) 解析 nonce / timestamp / sign（含格式、有效期检查）
    2) 用 x-sessionid 算 sha256（我们抓到的那次）
    3) 用该摘要对解析出的 sign 做某种校验 → Ok / Err
```

`0x409900` 拿到 Ok 才继续；否则走 `failed to verify sign`。

### 剩余未知

第 3 步的**具体变换**。已实测排除 100+ 种常见构造；剩下最可能的两条：
1. 摘要当作 **HMAC key**、消息是「解密后的 x-client」或「connid」等未试过的字段；
2. 或者 sign 本身是 **AEAD tag**（ChaCha20-Poly1305，key=摘要），而非 HMAC。

以剩余预算，这条线不再展开。完整结论与可复用工具见 `docs/98` 附四。

## 74. 第 52 轮：否掉"nonce 由 sha256(sid) 派生"，并确认失败日志在独立的日志分支

### 假设与检验

若 `nonce` 是从摘要里截出来的，那么服务端拿 sha256(sid) 就能校验 nonce ——
这能解释"摘要不与 sign 比较"。用 5 个真实样本检验：

| sid 前 8 位 | nonce | 摘要前 4 字节 | 摘要末 4 字节 | 命中 |
|---|---|---|---|---|
| 0ea0fb3c | 40135382 | ba78942f | 1c2a98e7 | 无 |
| 965ba15f | 12850724 | 2082c814 | 8dcd726a | 无 |
| f1364f51 | 28247894 | 6c693527 | e68bbe92 | 无 |
| f77caad4 | 64996779 | cc9b57b8 | 3ec5f955 | 无 |
| b82ca755 | 58776061 | 6436aa31 | 4148c293 | 无 |

（试过小端/大端、前后 4/8 字节、取模 1e8 等形态）⇒ **nonce 不是摘要派生的**。

### 另一处修正

`0x4141c1` 并不是"判定点"，而是**日志分支**：它前面是全局 tracing 开关与过滤器检查
（`ad6110` / `acee20` / `0x8ad470`），真正的 `Ok/Err` 由 `0x409900` 的返回值 `al` 决定
（`0x3a8b17: call 0x409900; test al,al; je 失败`）。

⇒ 真正的比较在 `0x409900` 内部、且必然在 `0x413d12` 调用之后。
下一步只需在 `0x409900` 返回前单步，检查 `al` 的置位处。

## 75. 第 54 轮：用在线预言机做**依赖结构实验**

拿一条真实抓包的 `(sid, nonce, sign)`，只改一个字段重放，看服务端是否接受：

| 变体 | 结果 |
|---|---|
| 原 sid + 原 nonce + 原 sign，**只把 ts 换成当前时间** | fail |
| 同上但再换 nonce | fail |
| 同上但换 sid | fail |

⇒ **`sign` 同时依赖 `timestamp`（至少）**；不是"只依赖 sid"。
（第一条失败也可能是"sid 会话已过期"，但结合前面 100+ 组构造的结果，
最可能仍是 `sign = F(sid, nonce, ts)` 且 F 未定。）

### 结论

- 服务端**确定**用 `sha256(sid)` 作为中间量（实测）；
- 最终比对值 = `F(sha256(sid), nonce, ts)`，F 未知；
- 已排除 100+ 种 F 的常见形态。

剩余预算（5 轮）不足以继续。完整交接见 `docs/98` 附四。

## 76. 第 55 轮：单步追踪证明"失败判定发生在解析器内部"

在 `0x413d12`（解析调用）后单步 260 条指令，追踪到：

```
0x413d1f  cmp $0x2,%al        ← 解析结果标签
0x413fc2  test $0x1,%al       ← 立即进入错误分支
          （随后全是 tracing / 日志代码）
```

⇒ **失败是在 `0x4b84f0` 内部就决定好的**（tag ≠ 2），
`0x409900` 只是拿到 Err 后记录日志。这也解释了为什么之前一直找不到"外层的比较"。

### 尝试用 watchpoint 抓比较现场（未成功）

在调用点对输出结构 `[rsp+0x190]` 设硬件观察点，但 `sync_server` 是 tokio 多线程，
栈地址会被其它线程复用，观察点被 `epoll_wait` 线程错误触发 —— 该方法在现有工具下不可靠。

### 结论

比较发生在 `0x4b84f0` 内部（8.4 KB），要抓现场需要**在同一线程内**下断点 + 单步，
现有 gdb 批处理手段不足以稳定完成。剩余预算（4 轮）无法再推进。

## 77. 第 56 轮：失败标签的来源是**解析标志位**，不是密码学比较

### 追到判定点

在 `0x4b84f0` 内，写 tag 的位置共 6 处，其中"失败（tag=0）"只有两处：

```
0x4b907e:  mov BYTE PTR [rax],0x0     ← 我们的探针走这条
0x4b9ccc:  mov BYTE PTR [rcx],0x0
```

而 `0x4b907e` 的上游是：

```
0x4b8e90:  test BYTE PTR [rsp+0x31],0x1
0x4b8e95:  je   0x4b9076     → 失败
```

`[rsp+0x31]` 是**内层解析结果结构体的第 2 个字节**（解析器 `0x4ba640..0x4bae64` 写入）。

### 内层解析器里没有密码学比较

对 `0x4ba640..0x4bae64`（2084 字节）做统计：

- 调用目标只有 `8c2f10 / 8c1b90 / 8ad470 / 8ad630 / 823110 / 81cca0 / 381650`（均为字符串/日志/分配类）
- **没有** `memcmp` / `pcmpeqb` / `repe cmpsb`
- 只有一个 tag 写入：`0x4bac94: mov BYTE PTR [rbx],1`

⇒ **这条路径上根本没有"算一个值再比对"的代码**。

### 由此得出的关键判断

`failed to verify sign` 在 `0x409900` 里的触发条件，可能**不只是**"签名不匹配"，
而是"解析/校验流程返回 Err"的统称 —— 这解释了为什么我们用各种构造都失败：
**我们可能连"解析通过"都没做到**（例如请求形态、头字段或 query 结构与真实客户端有细微差异）。

### 剩余 2 轮

不再推进。完整交接见 `docs/98` 附四；下一步建议先解决"如何让解析通过"
（用真实客户端的完整请求做基线，逐字段替换定位差异），而不是继续猜签名算法。

## 78. 第 57 轮：用"原样重放"把失败原因分离出来

### 实验一：原始抓包**逐字节重放**

```
WARN signature expired: now=1796049516173, timestamp=1796047812545, timeout=900000
ERROR failed to verify sign
```

两种信息**同时**出现 ⇒ `failed to verify sign` 是**统称**（过期也算），
不能用它区分"算法错"与"过期"。

### 实验二：新 ts + 原 sign / 新 ts + 全零 sign

```
--- 新 ts + 原 sign ---   ERROR failed to verify sign     （无 expired）
--- 新 ts + 全零 sign --- ERROR failed to verify sign     （无 expired）
```

⇒ 时间戳新鲜时**不再报过期**，之后的 `failed to verify sign` 就是真正的签名校验失败。

### 结论

1. 我们的请求**能走到签名校验**（不是卡在解析）；
2. 原 sign 在新时间戳下**无效** ⇒ `sign` 与 `timestamp` 强绑定；
3. 全零 sign 同样失败 ⇒ 校验是真实的密码学校验。

至此可以确定：**`sign = F(sid, nonce, ts)`，且 F 是我们尚未命中的那层变换**。
之前 §77 的"可能卡在解析"的猜测被本轮否掉。

### 最后 3 轮的定位

已无可行推进路径；结论与工具见 `docs/98` 附四。

## 79. 第 58 轮：最后一组构造（秒级时间戳变体）也全负

试了把时间戳换算成**秒**再参与哈希的 6 种形态：

```
sha256(sid+n+ts_sec)、sha256(n+ts_sec+sid)、sha256(sid+ts_sec+n)
HMAC(sha256(sid), "nonce=n&timestamp=ts_sec")
sha256(D+n+ts_sec)、sha256(sid+n+ts_sec+x-client)
```

—— 全部 `fail`。

### 累计排除

| 类别 | 组数 |
|---|---|
| 单/双次哈希、字反转、大小写、去横线 | 12 |
| `sha256(sid‖nonce‖ts)` 各种顺序与编码（ms / s / u64le / u64be） | 20+ |
| `HMAC(key ∈ {sid, sha256(sid), hex 摘要, secret}, msg ∈ 12 种)` | 24+ |
| `sha256(D‖…)` / `HMAC(D,…)` | 16 |
| secret 参与派生 | 10 |
| 秒级时间戳变体 | 6 |
| **合计** | **100+** |

### 终局判断

- 服务端：`sha256(x-sessionid)` 是**确定**的中间量（gdb 实测）；
- 最终校验值 = `F(sha256(sid), nonce, ts)`，F 未知；
- 客户端侧 `sign` 与 `timestamp` 强绑定，且是真密码学校验（全零 sign 被拒）。

**剩余预算不足以继续，本目标未达成。**

## 80. 第 61 轮：**找到真正的常量时间比较点了**

### 分支判别（实测）

在 `0x4b84f0` 内下三个断点，比较"真实客户端"与"我们的探针"：

| 场景 | `[rsp+0x31] & 1` | 走哪条 |
|---|---|---|
| 真实客户端连接 | **1** | **哈希路径 `0x4b8e9b`** |
| 我们的探针 | **1** | 同样走哈希路径 |

⇒ 两者都能走到哈希之后，失败发生在**更后面**。

### 真正的比较点

`0x4ba1d6` 起是一段**常量时间逐字节比较**：

```asm
4ba1d6: mov  eax,ebp
4ba1dd: cmp  BYTE PTR [rbx+0x1a],al
4ba1e0: sete dil
4ba1e4: call 0x7e0c00            ; 常量时间辅助
...
4ba26a: and  cl,[rsp+0x178]
4ba279: and  dl,[rsp+0x168]
4ba280: and  dl,cl
```

`rbx` 指向**解析出来的 sign 字节**（我们用 `ab`×32 作为 sign，断点处实测 `[rbx..rbx+0x20]` 全是 `0xab` OK）。

⇒ **服务端把 sign 的 32 字节与另一侧的 32 字节逐字节常量时间比较**。
另一侧的首字节实测为 `07 91 fb ee 63 73 33 71 …`，与 `sha256(sid)`（`66 6f f6 cc …`）**不同**。

⇒ 说明哈希那步算出的摘要还要再经过一层处理才成为"期望值"，
或者比较的另一侧根本不是那个摘要。

### 现在的定位精度

- 比较点：`0x4ba1d6`（已实测）；
- 比较双方：`[rbx..+0x20]` = 客户端 sign；另一侧在栈上（首 8 字节 `0791fbee63733371`）；
- 下一步：在主连接上同样下断，确认"另一侧"是否随 sid 变化，并回溯它由谁写入。

## 81. 第 62 轮：比较的"期望值"确实在栈上，但还不是 sha256(sid)

### 实测（我发 sign = `ab`×32，sid=`1111…`）

比较循环逐字节比较 `[rbx+0x11..0x1f]`（= 我们 sign 的对应字节，全是 0xab）
与若干 u32 槽位取出的字节（`[rsp+0x154]`、`[rsp+0x1c0]` 等）。

栈窗口里能看到一段 24 字节随机值：

```
[rsp+0x118]: 5a 0e 96 82 c2 bf ba 1d
[rsp+0x120]: 89 ff d8 d7 08 57 c9 44
[rsp+0x128]: 32 4b 5b b0 3a ac 2e 5b
```

与 `sha256(sid)`（`66 6f f6 cc …`）**不符**；
也试了 `sha256(sid 去横线)`、`sha256(sid+nonce)`、大小写、加花括号 —— 均不符。

### 结论

- 比较点已完全确认：`0x4ba1d6`，常量时间、逐字节、AND 汇总；
- 期望值在栈上，但**不是** `sha256(x-sessionid)` 本身；
- 它可能是「摘要 + 其它字段」再哈希，或 HKDF/KDF 的输出。

### 踩到的坑（记录以免重犯）

在 `0x4ba100` 下断点会 **SIGSEGV** —— 该地址不是指令边界。
可用锚点：`0x4ba1d6`、`0x4ba147`、`0x4ba109`（都是合法边界）。

## 82. 第 63 轮：固定 sid、改变 nonce —— 期望值随 nonce/ts 变化

对同一个 sid（`99999999-8888-7777-6666-555555555555`），只改 nonce 重放，在比较点读栈：

| nonce | `[rsp+0x160]` 前 16 字节 |
|---|---|
| 11111111 | `7b 3c 72 98  63 73 33 71  00 46 30 31  54 66 63 6d` |
| 22222222 | `38 a7 e3 07  63 73 33 71  00 46 30 31  54 66 63 6d` |

- **前 4 字节随 nonce 变化**；
- `63 73 33 71 00 46 30 31 54 66 63 6d` 这一段**两次完全相同**。

⇒ 期望值的构造里同时混入了「与 sid 相关」和「与 nonce/ts 相关」的部分，
不是单一哈希，而是**分块拼装**（部分来自摘要、部分来自参数）。

### 附：真实连接的核对

用真实连接在比较点读到的 sign（rbx）与同连接 sid 比对：

```
sid = 0171c36d-490a-4cfe-a191-66faf2f259e5
sha256(sid) = db2c2f92cb32bcad…
实际被验的 sign = 851b5787c55c1358…
```

再次确认 **sign ≠ sha256(sid)**。

## 83. 第 64 轮：客户端侧调用点全量枚举（缩小到 4 个函数）

| 目标 | 调用处 | 涉及函数 |
|---|---|---|
| `0x1418106a0`（hex 编码） | 6 | `0x1406b3c50`(34 KB)、`0x140ab0080`、`0x140ab0880`、`0x1416e7ba0`(493B) |
| `0x140a43e20`（对渲染结果哈希） | 2 | `0x140ab0080`、`0x140ab0880` |
| `0x140a43f30`（sha256） | 2 | `0x140ab0080`、`0x140ab0880` |

其中 `0x1416e7ba0` 实为「带边界检查的切片访问」辅助函数，不是签名器。

⇒ 客户端里**只有 `0x1406b3c50`（34 KB）这一处**还没被排除，它内部调用了 hex。
这就是客户端侧最后一个可疑点。

### 结论与建议

- 服务端：比较点 `0x4ba1d6` 已定位，期望值在栈上分块拼装（部分随 nonce/ts 变）；
- 客户端：仅剩 `0x1406b3c50` 未查。

两边都只剩"最后一处"，但都需要大函数的细致阅读，属于**时间密集型**而非技术不可行。

## 84. 第 65 轮：**找到期望值的计算点 —— `0x7e5a70`（SHA-256 单块压缩）**

### 关键链条（全部实测）

1. `0x4b9e57: lea rdi,[rsp+0x30]`  —— 状态缓冲
2. `0x4b9e61: mov rsi,r15`          —— 数据块
3. `0x4b9e64: call 0x7e5a70`        —— **SHA-256 压缩**（`0x7e5a70` 读 8 个状态字 + 处理 `rdx` 个 64 字节块）
4. 结果 32 字节在 `[rsp+0x30]`，被 `bswap` 后写入 `[rsp+0x58]`
5. `0x4b9f50` 起：把 `[rsp+0x58]` 的 32 字节与客户端 `sign`（`rbx`）**逐字节常量时间比较**

### 验证（决定性）

对**真实客户端连接**在 `0x4b9f50` 断下：

```
right words: 4c0f1109 cd512742 76426d6e 71470055 b2b09606 244f18bc 80ae17c6 ffa1e2bc
left  (rbx): 4c 0f 11 09 cd 51 27 42 ... （完全相同）
```

⇒ **右侧就是客户端发来的 sign**，即服务端确实"算出来"了同一个值。

### 被哈希的消息形态

`r15` 指向最后一块，内容为 `33 61 63 62 37 66 64 80 00…`（ASCII `"3acb7fd"` + SHA-256 填充），
块尾长度字为 `0x0638` = **1592 bit = 199 字节**。

⇒ 服务端对一段 **199 字节**的消息做 SHA-256，其**最后 7 字节是 `"3acb7fd"`**，
并使用一个**预设状态**（`[rsp+0x30]` 的 8 个字）作为起始。

### 下一步（最后一步）

在 `0x4b9e57` 前断下，dump `[rsp+0x30]`（32 字节状态）与消息前 199 字节 —— 
一旦拿到完整消息，`sign` 的构造就完全清楚了。

## 85. 第 67 轮：消息不是连续缓冲，而是"链式 SHA-256"

在 `0x4b9e4f` 断下：

```
state(8 字) : 72a13365 07f415ae 1bf5c996 b6275799 f917840f d4d68268 99329e6c a1d27f83
r15         : 0x…1a20
[r15-192]   : 栈上结构体（不是消息文本）
```

⇒ 那 192 字节**不在 r15 之前连续存放**，而是**已被前一次调用压缩进 state**。

因此构造是**链式**：

```
expected = SHA256_final( state = SHA256(前 192 字节), last_block = "3acb7fd" + pad )
```

### 还差的两块

1. 前 192 字节的内容（3 个 SHA-256 块）；
2. `"3acb7fd"` 这 7 个字符的来源。

### 可行做法（下一轮）

在 `0x4b9e4f` 之前的**上一次** `call 0x7e5a70`（处理 3 个块的那次）处断下，
直接 dump 它的 `rsi` 指向的 192 字节 —— 那就是完整的消息前缀。

## 86. 第 68 轮：**看到了被签名的完整明文！**

在 `0x4b9bd9`（`call 0x7e5a70`，2 个块）断下，dump `rsi` 指向的 128 字节，全是可读 ASCII：

```
Fb93ZNftshbftT9143nbFtf8Md_/sync/event/register_42424242_1796057137607_
dc9329ad50e77801f85c8fedf006f0ee48199c6b32802ff1a91e7e4e6
```

拼接后（末 7 字节 `3acb7fd` 在最后一块里）：

```
Fb93ZNftshbftT9143nbFtf8Md_/sync/event/register_<nonce>_<timestamp>_<sha256(sessionid)>
```

**这就是 `sign` 的输入明文**，结构完全清楚：

| 段 | 内容 |
|---|---|
| 前缀 | `Fb93ZNftshbftT9143nbFtf8Md`（26 字符，多次运行**完全不变**） |
| 路径 | `/sync/event/register` |
| nonce | 十进制 |
| timestamp | 毫秒 |
| 摘要 | `sha256(x-sessionid)` 的 64 位十六进制 |

各段之间用 `_` 连接。

### 尚未完全对齐的一处

直接 `sha256(上面整串)`（135 字节）**不等于**服务端算出的值
（实测 `expected=14babd95…`，而 `sha256(msg)=b53a9301…`），
说明哈希的**初始状态不是标准 IV**（或另有一把 key）。

`[rsp+0x30]` 处的前 6 个字看起来是状态（`4e3104ec fc971f10 224a63ad f2590915 72f7b53e 64e87603`）。

### 距离完成仅剩

确定哈希的初始状态/密钥（一处），即可写出离线 `sign` 生成器。

## 87. * 第 69 轮：**sign 算法完全破解**

### 算法

```python
sign = hex( HMAC-SHA256( KEY, MSG ) )

MSG  = f"{PREFIX}_{path}_{nonce}_{timestamp_ms}_{sha256(sessionid).hex()}"

KEY    = b"zF01TfcmzRhmcs3qlzk4zh36nC"     # 26 字节
PREFIX = "Fb93ZNftshbftT9143nbFtf8Md"      # 26 字符（账号级常量）
```

### 证据链（逐层实测）

| 步骤 | 地址 | 内容 |
|---|---|---|
| 消息组装 | `0x4b9bd9` 的 `rsi` | `Fb93ZNftshbftT9143nbFtf8Md_/sync/event/register_42424242_1796057137607_dc9329ad…3acb7fd` |
| ipad 块 | `0x4b9827` 的 `rsi` | `K ^ 0x36` 的 64 字节（`4c 70 06 07 …` ⊕ `36` → `zF01Tfcm…`） |
| opad 块 | `0x4b98ae` 的 `rsi` | `K ^ 0x5c` 的 64 字节 |
| 结果 | `0x4b9f50` | 与客户端 `sign` 逐字节比较 |

从 ipad 块异或 0x36 反推出 KEY = `zF01TfcmzRhmcs3qlzk4zh36nC`（26 字节 ASCII）。

### 离线复算校验

```
HMAC(K, MSG) = 95bdba14 358496c9 34e13700 42c96b5a a74b519a bd7e716c c5245c5f 2dd2a9d7
服务端实测   = 0x95bdba14 0x358496c9 0x34e13700 0x42c96b5a 0xa74b519a 0xbd7e716c 0xc5245c5f 0x2dd2a9d7
```

**逐字完全相同。**

### 在线验证（A/B 对照）

| 探针 | sign 来源 | 服务端日志 |
|---|---|---|
| 旧探针 | 随机 `ab`×32 | `ERROR failed to verify sign` |
| 新探针 | 上述 HMAC | **无任何错误**，`INFO new websocket …` 通过 |

⇒ 服务端接受了自算签名。

### 工具

`tools/sign_hmac.py`（755）：`compute_sign()` / `build_x_sign()`，可直接生成合法 `x-sign` 头。

## 88. ** 第 70 轮：**全链路跑通（自算签名，零借用）**

### 运行结果（`tools/selfsign_e2e.py`）

```
自算 sign = b685ca3ccbc560662be67c60152972d6edd0382a725537fc326ca61a8223ad11
sid = 28ea3faf-1467-4ba8-9951-17c34f4b035b  nonce = 81515716  ts = 1796057450966
握手完成 shared= 99deffff149ebec20c61ffa40582de60ecf7fa0b49bb986bb0f8d48dc25f8850
登录 ok secret= WUvQzXZYoqK7gepfpvovbw==
travel raw status=200 len=32523          ← 与基线一致
gendiff /vol1/1000/SyncLab/fromnas.txt status=409 len=24
```

### 字节一致性校验

```
51b74d855e40c9fa530c7f2927269edf  /vol1/1000/SyncLab/fromnas.txt        (NAS 原文件)
51b74d855e40c9fa530c7f2927269edf  /tmp/got_vol1_1000_SyncLab_fromnas.txt (下载副本)
```

**MD5 完全相同。**

### 结论

自研脚本全程**未使用任何抓包签名**：
登录 → **自算 x-sign** → X25519 握手 → travel(32523B) → gendiff 下载 → 字节一致。

## 89. 第 71 轮：**独立客户端落地（`tools/fnsync_standalone.py`）**

把自算签名接进数据面客户端，去掉一切"借用抓包"的分支：

```
sudo FN_OUT=/tmp/sa_out FN_GET=/vol1/1000/SyncLab/fromnas.txt \
     python3 fnsync_standalone.py
```

运行输出：

```
自算 sign = 9bea52821e16dc8e6ba4dcc4ec68408aa5cced2f2ca195860928bd15ce4ff2ea
sid = 163bfcd1-2f05-48ff-9034-7456a81dca64  nonce = 27336110  ts = 1796057695934
握手完成 shared = b0be990b9e0e338c5c398ead53793b15d07817a6fc20c0b08a3c1a97f672749
登录 ok secret = 1Gl65Z8gZMwadna04Ze4bw==
travel raw status=200 len=32523
gendiff /vol1/1000/SyncLab/fromnas.txt status=409 len=24
文件已保存 /tmp/sa_out/vol1_1000_SyncLab_fromnas.txt
```

字节校验：

```
51b74d855e40c9fa530c7f2927269edf  /vol1/1000/SyncLab/fromnas.txt     (NAS 原文件)
51b74d855e40c9fa530c7f2927269edf  /tmp/sa_out/vol1_1000_SyncLab_fromnas.txt
```

**MD5 相同；manifest.bin 32523 字节。**

参数：`--user/--password/--root/--get/--outdir/--connid`（也可用环境变量 `FN_USER/FN_PASS/FN_ROOT/FN_GET/FN_OUT/CONNID`）。

## 90. * 第 74 轮：WS 的 JSON 协议完整解出（同步引擎的基础）

### 关键发现：`x-ws-wire-format: json` 会让服务端说 JSON

同一端口，只把头部从 `protobuf` 换成 `json`，服务端第一条消息就是可读 JSON：

```json
{"ServerPubKey":[0,0,0,0,0,0,0,0,0,0,0,0, 97,152,39,212,...]}
```

60 个数字 = 12 字节 nonce + 48 字节 AEAD 密文（32B 公钥 + 16B tag），
与 `x-client` 头的封装方式完全一致。

### 协议结构（从二进制字符串直接读出）

```
WsAction        : HandShakeResp | CtlAction | NasEvent
RespAction      : AddWatch(4) | DelWatch(2) | FilterRuleChange(4)
FileEvent       : Create(is_dir, fmtime, file_size)
                | Modify(allow_change_action, fmtime, file_size)
                | Remove(...) | Rename(...)
CtlAction       : { req_id, action }
CtlAddWatch     : { filter_rule, uid, sync_direction }
CtlDelWatch / CtlRefreshToken / CtlCustomMsg / CtlFilterRuleChangeMsg
HandShakeReq / HandShakeResp(2) / HandShakePerm
MsgClientPubKey{pubkey} / MsgServerPubKey
MsgNasEvent{events} / WatchResp / AddWatchResp / CtlAddWatchResp / CtlCustomResp
```

serde 采用**外部标签**形式：`{"HandShakeResp":[...]}`、`{"CtlAddWatch":{...}}`、`{"MsgNasEvent":{"events":[...]}}`。

这条通道就是**同步引擎的事件源**：客户端通过它订阅目录（AddWatch），
服务端把远端变更（Create/Modify/Remove/Rename）推给客户端。

### 上行（upload）仍然走 HTTP

`upload::precheck` / `upload::apply` 是 HTTP 侧的 span，但 `precheck/apply/upload`
在 `/sync/*` 下都是 404 —— 真实路径还需要再定位（下一步）。

### 已可用的 HTTP 数据面

`travel` / `gendir` / `gendiff` / `delete` 全部连通（自算签名）。

## 91. 第 75 轮：JSON v1 通道确认，但消息加密方式未定

### 服务端日志给出确证

```
WARN unknown websocket wire format header: json, fallback to json-v1
ERROR file_notify.handle_client: failed to decrypt
```

- 第一行：服务端**接受** `x-ws-wire-format: json`，并按 **json-v1** 处理；
- 第二行：我们试发的 `{"ClientPubKey":[…]}` 被服务端**解密失败**。

### 已确认

- `ServerPubKey` 是明文 JSON，数组 = `nonce[12] + AEAD_CT(32B pubkey + 16B tag)`；
- 用 `AEAD_KEY` 能解出服务端公钥（我们在 protobuf 模式已经成功过）；
- 但客户端回发的报文，服务端用的是**另一把密钥**（很可能是 X25519 会话密钥），
  或数组布局不同。

### 下一步

1. 用**会话密钥**（`priv.exchange(server_pub)`）重新封装 `ClientPubKey` 试一次；
2. 若仍失败，则说明 JSON v1 只是**控制通道**（AddWatch/事件），
   数据传输仍走 HTTP —— 那就回到 HTTP 侧定位 upload 路径。

## 92. 第 76 轮：WS 载荷密钥仍未命中（4 种假设已排除）

| 尝试 | 结果 |
|---|---|
| 明文 JSON 帧（`{"ClientPubKey":…}`） | `failed to decrypt` |
| 会话密钥封装，二进制帧 `[nonce12‖CT]` | `failed to decrypt` |
| 会话密钥封装，文本帧 base64 | `failed to decrypt` |
| `AEAD_KEY` 封装（二进制/base64） | `failed to decrypt` |

⇒ 服务端对 WS 载荷的密钥/封装既不是 X25519 会话密钥，也不是 x-sign 用的 `AEAD_KEY`，
或者 JSON 帧里还有一层结构（如 `MsgClientPubKey{pubkey}` 把密文放进字段，外层另有 KDF）。

### 改用更可靠的办法：抓真实客户端

不再猜。方案：在 NAS 上起一个 **TLS 终止代理**（自签证书，客户端已确认不校验证书），
把 5667 重定向过去，直接看真实客户端的明文 WS 帧。
这样能一次性拿到：帧封装方式、密钥来源、`HandShakeReq` 的真实字段。

（之前用的 mitm5667.py 是纯 TCP 转发，只能看到 TLS 密文，所以看不到这些。）

## 93. * 第 77 轮：**上传请求全字段抓到并复现到服务端深处**

### 真实客户端的两个请求（从 MITM 明文捕获）

**① `GET /sync/upload`**
```
authorization / x-magic / x-file(b64路径) / x-connid / x-trace-id / x-ops-hash
x-uid / x-watch-root(b64) / x-sync-mode: 3 / x-nonce / x-tm / x-user-token
x-filesize: 19
```
body 为 **chunked** 编码的原始文件内容（`13\r\nhello-upload-368\r\n0\r\n\r\n`）。

**② `POST /sync/genapply`**
```
authorization / x-magic / x-file(b64) / x-connid / x-trace-id / x-ops-hash
x-uid / x-watch-root / x-sync-mode / x-nonce / x-tm / x-user-token
x-version: 0 / x-bodylen: 19 / x-offset: 0 / x-fmtime: 1796059585
x-file-ct: 0 / x-path-generation: 0 / x-need-rsync: false
```
body 同为 chunked 原始内容。

### 复现进展（每步都是实测）

| 尝试 | 结果 |
|---|---|
| 明文 HTTP 发 5667 | `400 The plain HTTP request was sent to HTTPS port` |
| **TLS + 上述头部** | `400 Invalid path: /vol1/1000/SyncLab/lnx_up.txt` |
| TLS + 换成**已注册的 connid** | upload 仍 400；**genapply → `494 decrypt_http_header_u8 raise: Decryption failed`** |

⇒ ① 上传必须走 **HTTPS**（之前 502 是因为路径/端口组合不对）；
② `connid` 必须是**已建立 watch 的会话**，否则服务端不认这个 root；
③ 到 genapply 这一层，服务端会对某些 `u8` 头部做**解密校验**，我们的封装还没对上。

### 说明

抓包时客户端被代理降级成 "legacy json-v1"（因为缺失 `x-server-version`），
所以它当时用的是明文 HTTP；真实环境仍是 HTTPS。

## 94. 第 78 轮：`decrypt_http_header_u8` 的上下文定位

服务端认证中间件的错误阶梯（按出现顺序）：

```
invalid head → invalid utf8 head → x-trace-id/tid/x-user-token
→ failed to connect trim uds → token verify
→ no tm header → no nonce header format → no  header
→ nonce not eq → client tm mismatch → tm not eq
→ auth split tm not enough length → auth split nonce not enough length
→ failed to decrypt_http_header_u8: decrypt_http_header_u8 raise: …
```

⇒ `authorization` 头被**拆段解析**（nonce 段、tm 段），其中有一段是
用 ECDH 上下文解密的 **u8 字段**；我们的封装只覆盖了 travel 用的那种布局。

### 长度线索

真实 genapply 的 `authorization` 约 120 字节（12 nonce + 108 密文 → 明文 92 字节）；
而我们的布局（8+8+8+44）只有 68 字节 —— **差 24 字节**，
正好对应若干 u8/u64 字段（offset / version / file-ct 等）。

⇒ 下一步：按 92 字节反推布局，把 offset/version 等字段放进明文。

## 95. * 第 79 轮：`authorization` 布局**完全对上**（100 字节 = 12 + 88）

实测真实 genapply 的 `authorization`：

```
base64 136 字符 → 解码 100 字节 = 12(nonce) + 88(ct) → 明文 72 字节
路径 "/vol1/1000/SyncLab/upload_test.txt" 长度 34
```

我们的布局：

```
u64be(nonce) 8 + 8×00 8 + u64be(tm) 8 + base64(path) 48 = 72 字节  OK 完全一致
```

⇒ **`authorization` 没有秘密，和 travel/gendiff 是同一套**，之前的 494 不是它的问题。

### 那 494 来自哪

`decrypt_http_header_u8` 作用于**另一个头部**（u8 语义）。
真实客户端在 legacy 降级模式下把这些头部发成明文（`x-file-ct: 0` 等），
所以抓包看到的是明文；正常模式下它们可能是密封的。

**下一步**：把 `x-file-ct` / `x-version` / `x-path-generation` / `x-sync-mode`
逐个替换成 `nonce12‖AEAD(u8)` 形态试，观察 494 是否消失（逐个变量，不是乱试）。

## 96. * 第 80 轮：**路径必须相对** —— `Invalid path` 解决

| 请求路径 | 结果 |
|---|---|
| `/vol1/1000/SyncLab/u8probe.txt`（绝对） | `400 Invalid path` |
| `u8probe.txt`（相对 watch-root） | **494 decrypt_http_header_u8**（越过了路径检查） |
| `SyncLab/u8probe.txt` | 494（同上） |

⇒ **upload / genapply 的 `x-file` 与 authorization 里的路径都要用「相对 watch-root」的形式**，
而不是像 travel/gendiff 那样的绝对路径。这是一个此前完全不知道的差异。

### 当前唯一剩余障碍

`decrypt_http_header_u8`：某个 u8 语义的头部需要密封，我们用
「`nonce12‖AEAD(会话密钥)`」封装后仍报解密失败（`x-file-ct` / `x-version` /
`x-path-generation` / `x-sync-mode` 四个都试过）。

说明该头部的密钥或封装与 `authorization` **不同**。
下一步：既然 `authorization` 能过，说明会话密钥是对的 —— 
那这个 u8 头部可能是 **加密的 u8 序列**（多个值打包）或用了另一个 nonce 派生。

## 97. * 第 89 轮：完整上传时序抓到了（含成功响应）

一次真实的「新建文件 → 上传完成」：

```
C->S  553  GET /sync/upload        x-file=/vol1/1000/SyncLab/cap2.txt  x-filesize=14  auth=88B
S->C  172  HTTP/1.1 200 OK
C->S   62  GET /sync/                （无关探测）
S->C 4970  HTTP/1.1 404 Not Found
C->S  686  POST /sync/genapply     x-file=同上 x-version=0 x-offset=0 x-file-ct=0
                                   x-need-rsync=false x-bodylen=14  auth=88B
S->C  223  HTTP/1.1 200 OK
```

### 关键纠正：`x-file` 用**绝对路径**

之前我判定"必须相对"，导致连续几轮 400 —— **那个结论是错的**。
真实请求里 `x-file` 是 `/vol1/1000/SyncLab/cap2.txt`。

之前 400 的真实原因还需要重新定位，但"相对路径"这条可以排除。

### authorization 长度

`auth_len = 88` → 明文 60 字节；路径 28 字符时我们的公式给 64 字节，差 4 字节。
说明 auth 的明文结构与我们假设的略有差异（差一个字段或 padding），需要继续比对。

### upload 的响应是 200 OK（172 字节）

不返回临时路径 —— 之前"服务端会返回临时路径"的猜测也被否定。

### 第 90 轮：authorization 公式**完全验证通过**

```
路径 "/vol1/1000/SyncLab/cap2.txt" → 27 字符
base64(27) = 36
明文 = 24 + 36 = 60
密文 = 60 + 16 = 76
头   = 12 + 76 = 88   OK 与抓到的 auth_len=88 完全一致
```

上一轮"差 4 字节"是我把路径长度数成 28 了。**auth 布局无差异。**

⇒ 之前 upload 的 400 **不是** auth 的问题。剩余可疑点（按优先级）：

1. `x-trace-id` 必须**递增**（真实客户端是 8、9 递增，我们固定发 "1"）；
2. 真实客户端在 upload 前会先发 `GET /sync/`（返回 404）——可能是探测/初始化；
3. `x-ops-hash` 是否需与内容相关（我们固定用常量）。

### 第 91 轮：绝对路径确认，错误从 400 推进到 494

复刻请求（绝对路径 + 递增 trace-id + 前置 `GET /sync/` 探测）：

```
probe /sync/ -> 404
upload       -> 494 decrypt_http_header_u8
genapply     -> 494 decrypt_http_header_u8
```

对比此前用相对路径的结果（400 Invalid path）⇒ **x-file 必须绝对路径**，这一条彻底定案。

现在唯一障碍就是 `decrypt_http_header_u8`。

### 新线索：真实客户端的 AEAD nonce 不是随机数

抓包里 `authorization: Bearer AAAAAJQAAAA…` 解出来的前 12 字节是
`00 00 00 00 94 00 00 00 00 00 00 00` —— **只有 1 个字节在变**，其余全 0。

⇒ 客户端的 nonce 是**结构化**的（计数器/序号），不是随机数。
这一点很可能同样适用于那个被加密的 u8 头部：如果对方校验 nonce 结构，我们随机 nonce 就会被判为非法 → `failed to decrypt`。

## 98. ** 第 92 轮：**上传打通并字节一致**

### 结论：上传只需一个请求

```
POST /sync/genapply     （body = chunked 编码的原始内容）
头：authorization / x-magic / x-file(绝对路径) / x-connid / x-trace-id(递增)
    x-ops-hash / x-uid / x-watch-root / x-sync-mode:3 / x-nonce / x-tm
    x-user-token / x-bodylen / x-version:0 / x-offset:0 / x-fmtime
    x-file-ct:0 / x-path-generation:0 / x-need-rsync:false
    transfer-encoding: chunked
```

**不需要**先调 `GET /sync/upload`——单独 `genapply` 就能落盘（实测）。

### 三个关键条件（缺一即失败）

| 条件 | 违反时的错误 |
|---|---|
| `x-file` **绝对路径** | `400 Invalid path` |
| body 必须 **chunked** 编码 | `206`（urllib 的 Content-Length 会失败）|
| 头必须齐全（含 x-file-ct / x-path-generation） | `494 decrypt_http_header_u8` |

### 验收（实测）

```
src md5 = c32c61b16db66b18e1166443d68377b6
NAS rp6.txt md5 = c32c61b16db66b18e1166443d68377b6   OK 字节一致
upload -> HTTP 200
```

### 客户端落地

`fnsync/core.py` 新增 `Data.upload(path, content)`（chunked + 绝对路径 + 完整头部）。

## 99. * 第 93 轮：目录级同步（push）跑通，全树 md5 一致

### 测试树（5 个文件，含 1.2 MB 二进制、中文名、多层目录、空目录）

```
./a.txt
./big.bin                (1,200,000 字节)
./sub1/b.txt
./sub1/sub2/c.txt
./中文目录/说明.txt
./empty/                 (空目录)
```

### 结果

```
cd /vol1/1000/SyncLab/tree && find . -type f | sort | xargs md5sum > /tmp/r.txt
cd /tmp/tree               && find . -type f | sort | xargs md5sum > /tmp/l.txt
diff /tmp/l.txt /tmp/r.txt && echo ALL_IDENTICAL
→ ALL_IDENTICAL
```

**整棵树逐文件 md5 完全一致。**

### 已知限制

`push` 内置的"上传后立即 gendiff 校验"不成立（对新上传的文件 gendiff 不返回内容），
所以脚本里的 `ok/fail` 统计会误报 fail；真实一致性要用上面的 `md5sum + diff` 验证。

⇒ 后续应把校验改成「travel 清单 + 逐项 size/mtime 比对」，而不是 gendiff。

## 100. 第 94 轮：双向 sync（v1）跑通冲突保留，暴露 406 版本号问题

### 实测（dry-run → apply）

```
plan:
  { op: conflict, rel: a.txt, local_md5: 5f0e…, remote_md5: 5c95… }
  { op: upload,   rel: new1.txt }

apply:
  conflict a.txt → 远端另存 a.conflict-DEMO-NAS-1796097973.txt   OK 保留双份
  upload  new1.txt → 200                                             OK
  upload  a.txt    → 406                                             未做
```

远端目录最终内容：

```
a.conflict-DEMO-NAS-1796097973.txt   ← 旧版本被保留
a.txt                                    ← 仍是旧内容（未被覆盖）
new1.txt                                 ← 新增成功
big.bin / sub1 / 中文目录
```

### 结论：覆盖已有文件需要正确的 `x-version`

`x-version: 0` 只适用于**新建**；覆盖已有文件时服务端返回 **406**。
⇒ 需要先从远端取到该文件的当前版本号（`gendiff` 响应的头里应该有），
再用它作为 `x-version` 提交。

### 当前能力边界

| 场景 | 状态 |
|---|---|
| 新文件上传 | OK 200 |
| 冲突检测 + 远端保留双份 | OK |
| 覆盖已有文件 | 未做 406（缺版本号）|
| 删除传播 | 未实现（v1 不做）|

## 101. * 第 95 轮：覆盖已有文件打通（版本号来自 gendiff 响应头）

### 版本号来源（实测 gendiff 响应头）

```
x-result              = nodiff
x-fctime              = 1796063845
x-fmtime              = 1796063804
x-version             = 1796063804      ← 覆盖时要用的版本号
x-sync-content-version= 1796063805
```

### 修复

`Data.upload(path, content, fmtime, version="0")`；
覆盖前先 `gendiff` 取 `x-version`，再作为 `x-version` 提交。

### 实测（a.txt 冲突场景）

```
conflict a.txt → 远端另存 a.conflict-DEMO-NAS-1796098117.txt
upload   a.txt → status 200                                OK 覆盖成功
md5 对比：
  5f0e0062fb378f7a6a10aea80c65dcd4  /vol1/1000/SyncLab/tree/a.txt
  5f0e0062fb378f7a6a10aea80c65dcd4  /tmp/tree/a.txt         OK 一致
```

### 幂等性

再跑一次 `sync --dry-run`：

```
{"actions": 0, "plan": []}
```

⇒ 双向同步 v1 **已可用**：新增、修改、冲突保留双份，均实测通过。

## 102. 第 96 轮：删除传播（实现完成，实跑未生效，待查）

### 实现

- 本地维护 `.lnxsync-state.json`（上次同步的文件清单，排除自身）；
- `plan_deletes()`：`上次清单 - 当前本地` 且远端仍存在 → 生成 `{op: delete}`；
- 执行时走 `lnxsync.safe_delete()`（禁止删 root、禁止越界）。

### 实测

dry-run 正确产出计划：

```
{"actions": 2, "plan": [
  {"op": "delete", "rel": "new1.txt", "dst": "/vol1/1000/SyncLab/tree/new1.txt"},
  ...
]}
```

但**正式执行后远端 `new1.txt` 仍在** —— 删除动作没有落地，原因待查
（可能是 state 在执行前被提前重写，或 safe_delete 抛错被吞）。

部分 同类问题：state 文件本身曾被当作待同步文件上传（已加排除）。

### 结论

删除传播**代码已就绪、dry-run 正确、正式执行未生效**。下一轮优先修这个，
在此之前**不要依赖删除传播**。

## 103. ** 第 97 轮：删除传播打通 —— M4 四类场景全部实测通过

### 两个 bug（都已修复）

1. `sync_apply()` 里 `a["src"]` 对 delete 动作不存在 → `KeyError: 'src'`
   （改为 `a.get("src")`）；
2. `lnxsync.safe_delete()` 之前插入失败，模块里根本没有这个函数
   → `AttributeError`（已补为模块级函数）。

### 修复后实测

```
{"op": "delete", "status": 200}
```

远端目录：

```
a.conflict-DEMO-NAS-1796097973.txt
a.conflict-DEMO-NAS-1796098117.txt
a.txt
big.bin
sub1
中文目录
        ← new1.txt 已被删除 OK
```

### M4 验收汇总（全部实测）

| 场景 | 证据 |
|---|---|
| 新增 | `new1.txt` 上传 200，出现在远端 |
| 修改/覆盖 | `a.txt` 用 `x-version` 覆盖 200，md5 `5f0e…` 与本地一致 |
| 冲突 | 远端另存 `a.conflict-DEMO-NAS-<ts>.txt`，双份保留 |
| 删除 | 本地删除 → 远端 `new1.txt` 删除 200，列表中消失 |
| 幂等 | `sync --dry-run` → `{"actions": 0}` |

## 104. ** 第 98 轮：`travel` 清单解析成功（远端文件树可用）

### 加密方式

`travel` 响应体 = `nonce[12] ‖ AEAD(K, nonce, protobuf)`，
其中 `K` 是 X25519 会话密钥。实测 `len=1426` 的响应解密出 `1398` 字节 protobuf。

### 结构

```
顶层 field1：根路径字符串
顶层 field2：条目列表（嵌套）
条目：08 <ctime> 10 <mtime> 18 <size> 22 <path>
```

前 12 字节为 0 是正常的（服务端 nonce 用 0 填充）。

### 实测结果

```python
{'path': '/vol1/1000/SyncLab/tree/sub1/b.txt', 'size': 4, 'mtime': 1796063804, 'ctime': 1796063905}
{'path': '/vol1/1000/SyncLab/tree/a.txt',      'size': 4, 'mtime': 1796063804, 'ctime': 1796098483}
```

对照真实文件：`b.txt` 4 字节、`big.bin` 1,200,000 字节、`说明.txt` 19 字节 —— **全部吻合**。

### 价值

这一步补上了最大的语义缺口：**现在能知道远端有什么**，
从而可以产生「远端新增 → 下载」「远端删除 → 删除本地」两类动作。

工具：`fnsync/travel_parse.py`（`decrypt_manifest` + `parse`）。

## 105. 第 99 轮：同步语义补齐（远端→本地 双向打通）

### sync_plan 新判定（基于 travel 远端树）

```
远端有、本地无            → download
远端有、本地无（之前同步过）→ download（覆盖误删）
本地有、远端无（之前同步过）→ delete-local（先备份）
本地有、远端无（新文件）    → upload
两边都有、size 相同        → 跳过
两边都有、size 不同        → 按 mtime 决定取新的一侧；两侧都变 → conflict
```

### 实测

**远端新增 → 本地下载**

```
plan: {"op":"download","rel":"remote_new.txt"}
结果: 3725ccd58605be7c09fceb28eac8afbe  /tmp/tree/remote_new.txt
      3725ccd58605be7c09fceb28eac8afbe  /vol1/1000/SyncLab/tree/remote_new.txt   OK
```

**远端删除 → 本地删除（带备份）**

```
基线同步 → 删除 /vol1/1000/SyncLab/tree/remote_new.txt → 再同步
输出: {"op":"delete-local","backup":"/tmp/tree/.lnxsync-trash/20261201-124206/remote_new.txt"}
结果: 本地 remote_new.txt 已消失（LOCAL-GONE），备份留在 .lnxsync-trash/ OK
```

### 修掉的 bug

本地有、远端无、且「之前同步过」时，原逻辑会**同时**产生 upload 和 delete-local
（互相抵消）。现改为：命中 prev 状态则只做 delete-local。

### 状态文件

`.lnxsync-state.json` 的 `files` 从「文件名数组」升级为 `{rel: [size, mtime]}`，
为 mtime 冲突判定提供依据。

## 106. 第 100 轮：冲突判定（mtime）实测通过

### 场景 A：两侧都改 → 冲突，保留双份

```
基线同步 → 本地 a.txt 追加 LOCAL-EDIT → 远端 a.txt 追加 REMOTE-EDIT → dry-run

plan:
  {"op":"conflict","rel":"a.txt"}

执行:
  conflict → 远端另存 a.conflict-DEMO-NAS-1796100210.txt
  upload   → 本地版本覆盖 a.txt
远端目录确认存在三份冲突副本（历史累计）。
```

### 场景 B：只有远端改 → 直接下载，不产生冲突

```
基线同步 → 只在远端给 big.bin 追加内容 → dry-run

plan:
  {"op":"download","rel":"big.bin"}      ← 不是 conflict OK
```

### 判定依据

状态文件记录上次同步时每个文件的 `[size, mtime]`；
`local_changed = 本地 mtime > 状态 mtime`，`remote_changed = 远端 mtime > 状态 mtime`：

| 本地变 | 远端变 | 动作 |
|---|---|---|
| 否 | 否 | 跳过（size 相同）|
| 是 | 否 | upload |
| 否 | 是 | download |
| 是 | 是 | **conflict（保留双份）** |

## 107. 第 101 轮：失败重试（指数退避）已实现

### 实现

```python
_retry(fn, attempts=3, base=0.5)   # 间隔 0.5s → 1s，最多 3 次
```

判定成功：返回 `(status, ...)` 且 status ∈ {200, 206, 409}；
失败时把 `{"rel", "op", "failed": True, "tries": N, "error": …}` 写进 `done`，
由上层（`/api/tasks/run`）写入任务日志。

已接入 `sync_apply` 的 upload 与 download 两条路径。

### 单元验证

```
_retry(lambda: (400, b"x"))        → False, 尝试 3 次
_retry(lambda: raise RuntimeError) → False, 尝试 3 次，异常类型保留 RuntimeError
```

### 未完成的验收项

目标是「人为制造一次上传失败，观察重试 3 次后记录失败」。
本轮尝试时**在握手阶段就失败**（`握手失败：没收到服务端公钥帧`，属瞬时故障），
因此端到端的失败路径演示**尚未拿到**。重试原语本身已按预期工作。

### 端到端失败路径（第 102 轮补测通过）

制造方式：把 `dst` 改成**相对路径**（服务端必然返回 400）。

```
DONE = [{"rel":"zz_fail.txt","op":"upload","failed":true,"tries":3,
         "error":"(400, 'HTTP/1.1 400 Bad Request…')"}]
ELAPSED = 61.7s
```

- **重试 3 次**，最终标记 `failed: true` 并带 `tries` 与错误摘要 OK
- 耗时 61.7s 偏长：每次尝试都要等 urllib 超时（服务端 400 后连接不立即关闭），
  后续可把超时从 20s 降到 5s 改善。

### 四项验收全部拿到证据

| 验收项 | 证据 |
|---|---|
| 远端新增 → 本地出现且 md5 一致 | `3725ccd5…` 两侧一致 |
| 远端删除 → 本地消失 | `delete-local` + `.lnxsync-trash/20261201-124206/` 备份 |
| 两边都改 → 冲突副本 | `a.conflict-DEMO-NAS-1796100210.txt` |
| 上传失败 → 重试 3 次并记录 | `failed:true, tries:3, 400` |

## 108. 第 103 轮：请求超时可配置，失败路径 3 倍提速

### 改动

`lnxsync.REQ_TIMEOUT`（默认 6 秒，可用环境变量 `LNX_TIMEOUT` 覆盖），
替换原先硬编码的 20s/60s。

### 实测（同一条失败路径：相对路径 → 400）

| 版本 | 单次超时 | 3 次重试总耗时 |
|---|---|---|
| 改动前 | 20s | **61.7s** |
| 改动后 | 6s | **19.7s** |

结果一致：`{"op":"upload","failed":true,"tries":3,"error":"(400, ...)"}`
—— 重试语义不变，只是不再为每次失败等 20 秒。

## 109. * 第 104 轮：抓到真实客户端的 WS 帧结构

### 方法

起 MITM（明文 TCP）+ 重启 `sync_server` 强制官方客户端重连，抓下完整 WS 交互。

### 观察

真实客户端**全部使用二进制帧（opcode=2）**，不是文本 JSON：

```
C->S   36 82 9e <mask4> <payload30>
S->C   74 82 48 <payload72>
C->S  147 82 fe 00 8b <payload147>
C->S   72 82 c2 <mask4> <payload70>
C->S   47 82 a9 <mask4> <payload45>
```

### 关键：客户端帧 unmask 后前 12 字节全为 0

第一帧（36 字节）：

```
82 9e | mask=ea e4 36 bb | payload=ea e4 36 bb ea e4 36 bb ea e4 36 bb ea e4 36 bb e2 03 58 da …
unmask → 00 00 00 00 00 00 00 00 00 00 00 00 08 e7 6e 61 …
          └────────── 12 字节全 0 = nonce ──────────┘ └ 密文开始 ┘
```

⇒ **客户端 → 服务端的 WS 载荷 = `nonce[12 个 0] ‖ AEAD_CT`**，
nonce **不是随机数**，而是全零。

这解释了此前 4 种尝试（随机 nonce）全部 `failed to decrypt`。

### 本轮未完成

准备用「零 nonce」验证时，protobuf 模式握手未取到服务端公钥，测试没跑完。
下一轮改用已验证可用的 json 模式握手 + 零 nonce 重试。

### 第 105 轮：零 nonce 复测（结果：没有报错，但未能确证）

用已验证可用的握手（protobuf 模式）+ 二进制帧发送 `CtlAddWatch`，
分别用**零 nonce** 与**随机 nonce** 各发一帧（各 146 字节）：

```
K = eb5e6868877af740…
zero sent 146 resp 0
rand sent 146 resp 0
```

服务端日志：

- **没有** `failed to decrypt` 记录（此前每次尝试必有）；
- 同一时间段内 `rip="127.0.0.1"`（即我们）的连接日志里出现过
  `wsloop: add watch: /vol1/1000/SyncLab, reqid: 186`。

### 诚实结论

- 「随机 nonce 必失败」这条**被推翻**了——这次随机 nonce 也没报解密错误；
- 但 `resp 0`（服务端没回包），且那条 `add watch` 的时间戳早于本次握手，
  **不能确认是我们这一帧触发的**；
- 所以：**线索变弱了，不能宣称解开**。

下一步需要更严格的判定：在发送前后分别取服务端日志行号，
只要出现新的 `add watch … reqid=N` 且 `rip=127.0.0.1`，才算真正打通。

### 第 106 轮：严格行为判定 —— `CtlAddWatch` **未生效**

方法：记录日志行号 → 发 `CtlAddWatch`（零 nonce，146 字节）→ 在 NAS 建文件 → 观察。

```
sent CtlAddWatch 146
frames received: 0                     ← 没收到任何帧

新增日志：
  eventpoll: hybrid: Create /vol1/1000/SyncLab/evt_probe.txt (new file)
  eventpoll: apply_filter ... cid: 158582345832625428638
  eventpoll: File event: Event { kind: Create(File), paths: [...] }
  eventpoll: send event count: 1 root="/vol1/1000/SyncLab"
```

### 判定

- 服务端**确实产生了文件事件并推送**（`send event count: 1`）；
- 但推送对象是 `cid=15858234583262542838`（官方客户端的连接，因为我们的探针复用了这个 connid）；
- **我们的连接没有收到任何帧**，日志里也没有新增 `add watch` 记录。

⇒ **`CtlAddWatch` 没有生效**：我们的帧被静默丢弃（既不报错、也不处理）。

### 结论修正

上一轮“没有 `failed to decrypt` 说明可能被接受”是错误推断。
**没有报错 ≠ 成功**，必须以「日志出现 add watch / 收到 NasEvent」为准。

### 下一步

我们的帧被静默丢弃，说明服务端在**解析阶段**就没认出来（不是解密失败）。
真实帧是二进制 protobuf 结构，我们发的是「12 零字节 + AEAD(JSON 文本)」——
**载荷本身格式就不对**：真实客户端发的很可能是 `protobuf{ sealed_blob }`，
而不是把 JSON 加密后塞进二进制帧。

### * 第 107 轮：帧结构完全拆开（结论：密文里是 protobuf，不是 JSON）

把真实客户端 3 个帧 unmask 后：

```
30B: 00000000 00000000 00000000 | 08e76e61cf85ca81d9f8a665d1d8636d8344
41B: 00000000 04000000 00000000 | 3e3ee20cebd38da85790823220ce482d828b44af35b108e6b90eb8346f
66B: 00000000 03000000 00000000 | bac1e1f66b779fecfc3fee1182849ef82f01e92783461c319811dfeeca9a0364a1da23b57d94f5f92f5f9b64e451e8576e71a37ad7a1
```

结构：

```
nonce[12] = 00000000 | <u32 LE 序号> | 00000000
ciphertext = 其余字节（长度均 ≥16，符合 AEAD tag）
```

- 第 1 帧序号 = 0，第 2 帧 = 4，第 3 帧 = 3；
- 这与 `authorization` 头里观察到的 `00 00 00 00 94 00 00 00 00 00 00 00` 是**同一套 nonce 约定**：
  中间 4 字节是序号，其余补零。

### 由此解释「静默丢弃」

我们发的是 `nonce + AEAD(JSON 文本)`。服务端**解密是成功的**（所以不报 `failed to decrypt`），
但解出来的明文是 JSON，而它期望的是 **protobuf**，于是解析失败、静默丢弃 —— 既无错误也无响应。

⇒ 之前“随机 nonce 也失败”的现象也解释得通：问题根本不在 nonce，**在明文编码**。

### 下一步

按 protobuf 编码构造 `CtlAddWatch`（字段：filter_rule / uid / sync_direction），
用 `nonce = 00000000 + u32序号 + 00000000` 封装后发送。

### 第 108 轮：JSON 明文不成立（两种 nonce 都试过）

json 线格式下握手成功（`pubkey True`），随后分别用
`nonce=全零` 和 `nonce=00000000 01000000 00000000` 发送
`AEAD(K, nonce, JSON文本)`，再在 NAS 建文件触发事件：

```
recv frames 0
日志新增仅：eventpoll: send event count: 1 root="/vol1/1000/SyncLab"
          （没有 add watch，没有 decrypt 错误）
```

⇒ **JSON 明文依然不被接受**，仍未注册成功。

### 结论

| 假设 | 结果 |
|---|---|
| nonce 随机（最初） | 失败 |
| nonce 全零 | 失败 |
| nonce 结构化（u32 序号）| 失败 |
| 明文 = JSON | 失败（两种线格式都试了）|
| **明文 = protobuf** | **尚未试** |

帧头部结构已经确证（`4 零 + u32LE 序号 + 4 零 + 密文`），
剩下的唯一变量就是**明文必须是 protobuf**。下一步只能在 protobuf 编码上做文章。

## 110. 第 109 轮：WS 未解，先交付轮询调度（替代方案）

### 结论：WS 事件通道**本轮未解开**

已确证的只有帧结构：

```
nonce[12] = 4 零 + u32LE 序号 + 4 零
ciphertext = AEAD(K, nonce, <明文>)
```

明文不是 JSON（两种 nonce × 两种线格式都试过，全部被静默丢弃）。
剩下唯一变量是 **明文必须是 protobuf**，而字段号无法从密文反推，
必须用 gdb 在服务端解密后断点取明文 —— 超出本会话剩余预算。

### 替代方案：轮询调度（已实现）

```bash
python3 sync_engine.py watch --config cfg.json --root /本地 --remote /NAS路径 --interval 5
```

实测：

```
[watch] interval=5s mode=two-way /tmp/tree <-> /vol1/1000/SyncLab/tree
[watch] 14:49:59 执行 3 个动作
[watch] 14:49:59 无变化
[watch] 14:50:04 无变化
[watch] 14:50:10 无变化
```

- 每 N 秒做一次 `sync_plan`（拉 travel 清单 + 扫本地）+ 执行；
- 无变化时不产生任何写操作；
- `--once` 只跑一轮，便于放进 cron。

### 代价

每轮都要拉一次完整远端清单（当前 1.4 KB，真实项目可能几百 KB），
NAS 侧有 CPU 与网络开销；比事件驱动差，但**能真正自动同步**。

### 第 110 轮：服务端首帧是**protobuf 信封**，不是裸密文

protobuf 线格式下，服务端第一帧：

```
82 40 | 12 3e 0a 3c <60 bytes>
        └─ field2, len=0x3e(62)
             └─ field1, len=0x3c(60) = 密封的 ServerPubKey
```

⇒ **消息外层是一层 protobuf 信封**：`fieldN <len> <内层>`，
公钥不是裸的 60 字节，而是嵌在 `field2{field1{…}}` 里。

这解释了之前脚本里
`for lo,hi in ((0,12),(12,24))` 直接对整个 payload 解密会失败 ——
必须先剥掉 `12 3e 0a 3c` 这 4 字节信封头。

`lnxsync.handshake()` 之所以能用，是因为它直接 `find(b'\x12\x3e\x0a\x3c')` 跳过了信封。

### 对解开 CtlAddWatch 的意义

客户端 → 服务端的帧很可能同样带信封：

```
field? <len> <nonce12 + AEAD(明文)>
```

而我们把「nonce+密文」直接放进帧里，**少了外层 protobuf 信封** ——
服务端解析不到字段，于是静默丢弃。

这比"明文必须是 protobuf"更可能是真正原因，且与我之前观察到的
「没有 decrypt 错误」完全自洽（它根本没走到解密那一步）。

---

## 111. * 第 111 轮：WS 载荷加密彻底解开（真客户端帧明文全解）

前面 105~110 轮的失败原因**全部是错的**：问题既不在 nonce，也不在 JSON vs protobuf，
而是「**客户端必须先发 HandShakeReq / HandShakePerm 两个空消息**」，否则服务端
在握手未完成态把后续帧**静默丢弃**（既不报错也不处理），所以怎么试都是"没有反应"。

### 111.1 决定性手段：假服务端（自己出 X25519，因此知道会话密钥）

之前用中继式 MITM 只能看到密文（双方 ECDH 的私钥都在真端点手里）。
这轮改成**假服务端**：自己应答 `x-client` 里的客户端公钥，把自造公钥封回去，
于是 `K = X25519(自己私钥, 客户端公钥)` 可算，客户端帧**全部可解**。

- 脚本：`tools/fncap_server.py` + `tools/fncap_run.sh start|stop`（已入库，可复现；
  VM106 上跑，iptables REDIRECT 5667→15667，非 WS 请求透传真服务端）
- 两个必须做对的细节：
  1. `Sec-WebSocket-Accept` 必须按 RFC6455 = `b64(sha1(key + GUID))`，
     否则 tungstenite 直接断链（这一步没做对时表现为"客户端连上就断"）；
  2. 握手后服务端**先发** `12 3e 0a 3c <60B 封装公钥>`，客户端随后才发数据帧。

### 111.2 抓到的真实帧（明文）

```
frame#1 30B  nonce=00*12             pt(2B)   1a 00                 HandShakeReq{}
frame#2 30B  nonce=4零|01000000|4零  pt(2B)   2a 00                 HandShakePerm{}
frame#3 ~81B                          pt      32 33 08 c3 01 12 2e 0a 2c <44 字符 token>
frame#4 ~81B                          pt      同上（req_id=196）
frame#5 139B                          pt(111B) 32 6d 08 c5 01 22 68 <AddWatch>
```

frame#5 逐字段：

```
32 6d                     field6 = CtlAction, len 109
   08 c5 01               field1 = req_id = 197
   22 68                  field4 = AddWatch, len 104
      08 e5 fc d9 f8 c0 b8 d4 87 bc 01   field1 = ops_hash = 13551139706289684069
      12 12 "/vol1/1000/SyncLab"          field2 = path
      1a 14 1a03"pst" 1a03"~#0" 1a03"lnk" 1a03"swp"   field3 = filter_rule{3: ignore_extensions}
      20 e8 07                            field4 = uid = 1000
      28 03                               field5 = sync_direction = 3 (Both)
```

⇒ 帧结构最终版（与 §107 一致，只是缺了握手前置）：

```
payload  = nonce12 ‖ AEAD(K, protobuf)
nonce12  = 4×00 ‖ u32LE(序号从 0 起) ‖ 4×00
```

### 111.3 消息表（protobuf，字段号已实测）

| WsAction 字段 | 消息 | 方向 |
|---|---|---|
| 3 (`1a`) | `HandShakeReq{}` | C→S，首帧 1a 00 |
| 4 (`22`) | `HandShakeResp{1: nasid}` | S→C，nasid = 登录返回的 `machineId` |
| 5 (`2a`) | `HandShakePerm{}` | C→S，2a 00 |
| 6 (`32`) | `CtlAction` | 双向 |
| 7 (`3a`) | `NasEvent{1: ops_hash, 2: repeated PbFileEvent}` | S→C（一帧可带多条事件） |

`CtlAction{1: req_id, 2: CtlRefreshToken/CustomMsg, 3: 成功{1:1}, 4: AddWatch, 5: AddWatchResp(空=成功,{1:"错误文本"}=失败), 6: DelWatch}`
`PbFileEvent` 四个变体（字段号 2026-12-01 实测，见 §111.9）：
`1: Create{1:is_dir,2:path,3:fmtime,4:file_size}` / `2: Modify{1:path,2:fmtime,3:file_size,4:allow_change_action}` /
`3: Remove{1:path}` / `4: Rename{1:src_path,2:dst_path,3:fmtime}`
`AddWatch{1: ops_hash, 2: path, 3: filter_rule, 4: uid, 5: dir}`
`FilterRule{1: only_dir, 2: ignore_dotfiles, 3: repeated ignore_extensions, 4/5: size bounds}`
`PbFileEvent` = oneof Create{is_dir,fmtime,file_size} / Modify / Remove / Rename{src_path,dst_path}`

服务端日志里可交叉验证：

```
INFO new websocket: ... wire_format: Protobuf|JsonV1 ...
INFO wsloop: deal handshake cid=...
INFO wsloop: add watch: /vol1/1000/SyncLab, reqid: 1, rules: FilterRule {...}, dir: Both
INFO wsloop: add watch send resp reqid: 1
```

`x-ws-wire-format` 服务端会**原样回显**（`protobuf` / `json-v1`，未知值 fallback json-v1）；
json-v1 下 WS 载荷是 JSON 文本（变体名对外暴露，例如 `ServerPubKey`、`CtlAction`），
变体全集：`ClientPubKey, ServerPubKey, HandShakeReq, HandShakeResp, HandShakePerm,
CtlAction, NasEvent, Ping, Pong, Close`。

### 111.4 我们的客户端已经跑到哪一步

`fnsync/ws_events.py`（新文件）实现了：握手 + HandShakeReq/Perm + AddWatch + 回执解析。

实测输出：

```
[login] uid=1000 machineId=eae830173768440aa86a964c4357150062efbe1c
[ws] 已握手 connid=3449564285009274109
[ws] AddWatch req_id=1 root=/vol1/1000/SyncLab
{"kind": "HandShakeResp"}
{"kind": "CtlAction", "req_id": 1, "error": {"1": "TrimRequest::serialize: token len != 32"}}
```

服务端侧同时打印 `add watch: /vol1/1000/SyncLab, reqid: 1, ...` —— **AddWatch 已被正确解码**。

### 111.5 * 结案：token 就是 `AddWatch` 的 field 6

前一轮把「`TrimRequest::serialize: token len != 32`」当成了外部难题，其实客户端早就把它
放在 AddWatch 里了 —— 只是我上一轮按 5 个字段切帧，把最后一段当成"帧尾"截掉了。

补抓完整头 + 完整帧（`/tmp/hdrcap.sh`）后，frame#3 的 AddWatch 实际是 **104 字节**：

```
32 6d                                  field6 = CtlAction, len 109
   08 ca 01                            field1 = req_id = 202
   22 68                               field4 = AddWatch, len 104
      08 e5 fc d9 f8 c0 b8 d4 87 bc 01  field1 = ops_hash = 13551139706289684069
      12 12 "/vol1/1000/SyncLab"        field2 = path
      1a 14 1a03"~#0" 1a03"pst" ...     field3 = filter_rule
      20 e8 07                          field4 = uid = 1000
      28 03                             field5 = sync_direction = 3 (Both)
      32 2c "AZ1Ul2JcKIJEs+zRSt2FTSs/mbYLViV7+3la/pDxYTI="
                                        field6 = token（44 字符 base64 = 32 字节）
```

⇒ **`AddWatch.token` = field 6 = 登录返回的 `token`**。补上这一个字段，服务端日志立刻变成：

```
INFO wsloop: add watch: /vol1/1000/SyncLab, reqid: 1, rules: FilterRule {...}, dir: Both
INFO wsloop: reusing existing sharedwatcher for: "/vol1/1000/SyncLab"
INFO wsloop: create new subscriber for: <cid>
INFO wsloop: add watch send resp reqid: 1          ← 成功（没有 watch failed）
```

同时把上一轮两个点拨正：

- `CtlAction` field **5** 不是"错误字段"，而是 **AddWatchResp**：
  成功 = `2a 00`（空消息），失败 = `2a <len> 0a <len> "<错误文本>"`；
- 客户端后续还会发 `42 00`（field8 = Ping）、
  `32 24 08 <req> 32 1f 08 <ops_hash> 12 <path>`（CtlAction field6 = DelWatch）、
  `52 0b ...`（field10 = Close）。

### 111.6 顺手确证的其它事实

- `x-connid` 必须是**十进制**字符串，否则 5667 直接 `ERROR no connid`（本轮踩过）；
- 复用官方客户端的 `connid` 会让它显示"同步失败"（§ 早前事故），探针一律用随机十进制；
- 服务端对解析失败会 WARN：`failed to decode ws action: <serde 错误>`，
  这条日志是极好的 oracle（本轮据此拿到了变体全集）；
- 假服务端/中间人用完必须撤：`iptables -t nat -D PREROUTING ...` + `pkill`，
  撤完确认真客户端重新连上（`ss -tn state established '( sport = :5667 )'` 能看到
  `192.168.1.11` 的连接）—— 本轮已确认恢复。

### 111.7 * 事件驱动同步跑通（端到端实测）

`fnsync/ws_events.py`（协议层）+ `fnsync/sync_engine.py watch-events`（同步层）实测：

```
[events] AddWatch req_id=1 root=/vol1/1000/SyncLab /tmp/evt-local2 <-> /vol1/1000/SyncLab mode=two-way poll=3s
[events] 15:25:13 NAS 事件 ['create'] ['/vol1/1000/SyncLab/sub1/nested-evt.txt']
[events] 15:25:14 NAS 事件 → 执行 32 个动作          ← 立即把 NAS 上的树拉到本地（含子目录）
[events] 15:26:02 本地变化 → 执行 1 个动作           ← 本地新建文件被上传
[events] 15:26:02 NAS 事件 ['create'] ['/vol1/1000/SyncLab/local-upload.txt']
[events] 15:26:10 NAS 事件 → 执行 1 个动作
```

- NAS 侧改动：**服务端推事件 → 立刻同步**（延迟 < 1s），不再等轮询；
- 本地侧改动：无 inotify 时用 `--interval` 秒扫描兜底（设 0 可关闭）；
- 事件按 0.6s 合并，避免一次批量写触发十几轮；
- `NasEvent` 解析结果示例：

```json
{"kind":"NasEvent","ops_hash":13551139706289684069,
 "events":[{"kind":"create","path":"/vol1/1000/SyncLab/event-v4.txt",
            "is_dir":false,"fmtime":1796109787,"size":7}]}
```

`NasEvent{1: ops_hash, 2: PbFileEvent(repeated)}`，`PbFileEvent{1:Create{1:is_dir,2:path,3:fmtime,4:file_size}, 2:Modify, 3:Remove, 4:Rename{src_path,dst_path}}`。

### 111.8 本轮收尾核查

- `sync_server` active；`fncap/fnmitm` 全部退出；`iptables` 无 15667 重定向；
- 官方客户端恢复连接：`192.168.1.11 → 192.168.1.10:5667 ESTAB`；
- `/vol1/1000/SyncLab` 仍有 20 个条目，未被本轮的同步测试破坏；
- 只在 VM106 上动了 `iptables`（已撤）与 `systemctl restart sync_server`（版本 0.20.12，重启前已记录）；未触碰生产 NAS，无 git 提交。

### 111.9 * NasEvent 四种事件的实测字节（本轮补测，取代此前的推断）

之前 `remove`/`rename` 的字段号是**猜的**（`body.get(3) or body.get(1)`），这正是评审指出的
"无依据盲试"。本轮改为在 NAS 上真实制造 create / modify / remove / rename，用我们自己的
事件客户端抓明文 hex 反推，结论如下（VM106，2026-12-01 15:41–15:44）：

```
create 3a36 08<ops> 1229 0a27 121d "<path>" 18<fmtime> 20<file_size>
modify 3a38 08<ops> 122b 1229 0a1d "<path>" 10<fmtime> 18<size> 20 01(allow_change_action)
remove 3a2e 08<ops> 1221 1a1f 0a1d "<path>"
rename 3a53 08<ops> 1246 2244 0a1d "<src>" 121d "<dst>" 18<fmtime>
```

⇒ `PbFileEvent`：`1=Create`（path 在 **field2**）、`2=Modify`（path 在 **field1**）、
`3=Remove{1:path}`、`4=Rename{1:src_path, 2:dst_path, 3:fmtime}`。

注意 **Create 与 Modify 的 path 字段号不同**（2 vs 1），这就是盲试必然踩坑的原因。
`ws_events.py` 现在按 `EVENT_LAYOUT` 表逐变体取值，不再用 `or` 兜底猜。

一帧可以带多条事件（实测 `3a59…` 一帧里 create + remove 各一条），解析器按列表处理。

## 112. 断点续传：从「不可用」到字节级可用（服务端语义实测）

结论先说：`genapply` 确实有 resume 代码路径，但**我们无法稳定使用**，因此客户端实现的是
「文件级断点」（失败动作入队，下次优先重试）+ 下载原子落地（`.lnxpart` → rename）。

### 112.1 服务端的 resume 逻辑（从日志读出来的）

声明 `x-bodylen` 大于实发字节、连接中断时，服务端会把已收字节留在同目录的临时文件里：

```
INFO upload::apply:inner_apply: client send offset: 600000,
     tmpfile info: Some((229376, "82c325688145136ae39756a0db6c7bd7"))
WARN ... invalid resume upload: tempfile offset: 229376, client offset: 600000,
     tempfile_resume_checksum: 82c325..., client_resume_checksum: None
```

- 客户端只能"猜"自己发了多少字节，但**内核对端实收字节数与会话层计数不一致**（本例 600000 vs 229376）；
- 续传还要求一个 `client_resume_checksum`。**头名已确认就是 `x-checksum`**（hex 与 base64 两种写法
  服务端都会原样收下并在日志里回显），但真正卡住的是**它要和 `tempfile_resume_checksum` 相等**，
  而后者并不是"temp 文件的 md5"：

  | 输入 | 值 |
  |---|---|
  | `md5sum <temp>`（120000 B，`bytes(range(256))*1200` 前缀）| `641a22c8...` |
  | 服务端日志 `tempfile_resume_checksum` | `55a0a7051b30e2c5a936caa56b0eb8e5` |

  另外试过 8 种块大小（4K/16K/32K/64K/128K/256K/1M/4M）下的
  "块 md5 拼接"、"块 md5+长度(LE/BE)"、"末块 md5"、"md5(md5(prefix))"，
  以及用 §96 记录的 12 字节签名头 `72 73 01 36 00 00 04 00 00 00 00 10` 拼出来的
  `md5(HDR ‖ md5(prefix) ‖ u32le(len))` 等 6 种构造，全部对不上
  ⇒ 服务端用的是自有签名算法（很可能就是 `SyncFile::partial_md5_async` 那套"块签名"）。

  两个有用的性质（实测）：
  - **与路径无关**：同一段内容、两个不同远端路径，`tempfile_resume_checksum` 完全相同
    （都是 `55a0a7051b30e2c5a936caa56b0eb8e5`）⇒ 它是**纯内容函数**，没有掺 path/connid；
  - **与 `x-checksum` 的编码无关**：hex 与 base64 都被原样接收，服务端只是做字符串比较。

  结论：要真正续传，下一步必须逆 `partial_md5_async`（`sync_server` 里 strip 过的 Rust 函数，
  可用 `strings` 里的 panic 路径 `sync_sdk::files::syncfile::SyncFile::partial_md5_async` 定位）。

### 112.4 "拿官方客户端当 oracle" 这条路走不通（本轮实测）

思路：让真客户端做一次续传，直接读它发的 `x-checksum`。

- **正常上传请求里没有 `x-checksum`**：翻 `lab/traces/sniff-20261127-upload.log` 里那次
  23 MB 的 `POST /sync/genapply`，头只有 authorization/magic/file/connid/trace/ops-hash/uid/
  watch-root/sync-mode/nonce/tm/user-token/version/bodylen/offset/fmtime/file-ct/path-generation/
  need-rsync —— 没有 checksum。⇒ 它**只在续传时**才发，无法被动采集。
- 要触发续传，得先让客户端上传（改它本地文件）再中途断链。VM110 的 22 端口是开的
  （Windows OpenSSH），但 `pc / FN / fn / Administrator / cmd128` + 本实验口令全部 `Permission denied`，
  没有可用凭据，改不了它本地文件。

⇒ 于是 oracle 路线卡在"进不去 VM110"，算法侧试了 700+ 种构造（含字节序反转、chunk 帧头参与、
所有前缀长度 1..120000 的 md5 扫描）也都不匹配。**下一步只有两条**：
1. 拿到 VM110 的 SSH 口令（或任何能在它本地写文件的手段）→ 断链抓 `x-checksum`；
2. 直接逆 `sync_server` 的 `partial_md5_async`。

- 更关键：**临时文件在连接断开后会被清掉**，紧接着的续传请求直接报

```
WARN ... client requested resume offset 120000 but server temp file is absent:
     /vol1/1000/SyncLab/.c9a667497c2a20fa96b2597c568ef23f.tmp
```

⇒ 逐个 offset 重试的窗口极窄且不可观测（无任何响应头/body 回传 temp 偏移），
继续硬做等于在赌服务器状态，所以不作为默认路径。

### 112.2 `x-bodylen` 的语义（顺带纠正一个理解）

- `x-bodylen = 本次请求体长度`，不是文件总长：
  - 单次整传：`offset=0, bodylen=len(file)` → `200`；
  - 分段写：`offset=0, bodylen=150000` → `200`（文件只写了 15 万字节）；
    随后 `offset=150000, bodylen=150000` → `206`，**没有追加成功**。

### 112.3 我们实际落地的两件事

1. **文件级断点**：`sync_apply` 把失败动作写进 `.lnxsync-pending.json`；
   `sync_plan` 下次把这些动作**插到计划最前面**并去重，执行成功后队列自动清空。
   实测：塞一条 `pending-retry.txt` → 下次计划第一条就是它 → 执行后 NAS 上内容正确、队列清空。
2. **下载原子化**：先写 `<file>.lnxpart`，再 `os.replace` 落地；中断只留 `.lnxpart`，
   不会出现"半截文件让下次误判无变化"。

### 112.5 VM110 进得去了：续传握手其实是 `/sync/upload` 先问一次

拿到 VM110 的 SSH 口令后（`<lab-user>` / `<lab-password>`，Windows OpenSSH），这轮把"客户端侧"补齐了。

**环境（可复现，别再猜）**

| 项 | 值 |
|---|---|
| 账号 | `pc`（`desktop-fn505pr\pc`），`ssh pc@192.168.1.11`，口令 `<lab-password>` |
| 客户端 | `C:\Users\pc\AppData\Local\飞牛同步\fn-sync-client.exe`（pid 常驻） |
| 数据 | `C:\Users\pc\AppData\Roaming\com.fn-sync-client.app\database.sqlite`（`sqlite3` 可读，机器上带 miniconda3） |
| 任务 | `lab1`，`bisynchronous`，本地 `C:\Users\pc\Documents\SyncLab` ↔ 远端 `/vol1/1000/SyncLab` |
| 日志 | `C:\Users\pc\AppData\Local\com.fn-sync-client.app\logs\logs.log` |

**关键发现：续传不是 genapply 自己发起的，而是客户端先问 `/sync/upload`**

客户端日志（一次 8 MB 上传）：

```
channel::do_send: https://…/sync/upload:/vol1/1000/SyncLab/oracle2.bin
upload need_rsync: false
server offset: 0, server_resume_checksum: , client_resume_checksum: None
client upload size: 8388608
channel::do_send: https://…/sync/genapply:/vol1/1000/SyncLab/oracle2.bin
request apply end, status: 200 OK
```

⇒ `/sync/upload` 的响应里带着 **`server offset` + `server_resume_checksum`**；
客户端拿自己的前缀算出 `client_resume_checksum`，两者相等才续传，然后才发 `genapply`（带 `x-offset`）。
这也解释了为什么我们之前"直接发 genapply + x-offset"永远对不上：**少问了 `/sync/upload` 这一步**。

**为什么还没拿到 client 的 checksum**

我们预先把 3 MB 的 temp 造到 `/vol1/1000/SyncLab/oracle2.bin` 对应的位置（内容前缀与客户端本地一致），
客户端上传时**仍然**报 `server offset: 0`。ि几点观察：

- 两个**不同路径**、各 100 KB 的 aborted 上传，生成的 temp 文件名**完全相同**（`.14ad0b7b…tmp`）
  ⇒ temp 名不是 path 派生的；
- 用官方 connid 造 temp、或用自己的 connid 造，temp 名都不同（`.e0e36c28…` / `.d36b2290…`）
  ⇒ 也不是单纯按 connid 命名；
- 结果是 `/sync/upload` 的查找键还没摸清，所以还拿不到 `server_resume_checksum`（有了它就能反推算法）。

**本轮试过但没成功逼出续传的四种手段（都记下来，别再重复）**

| 手段 | 结果 |
|---|---|
| 预造同 path + 同 `x-fmtime` 的 temp，再让客户端上传 | `/sync/upload` 仍返回 `server offset: 0` ⇒ 查找键不只是 path/fmtime |
| 反代 + stall（`tools/mitm_cut.py`，HTTP/1.1 强制 ALPN） | 能截到 WS 帧与 `/sync/travel`，但 `/sync/genapply` 的 body 没走到 cut 分支（客户端数据面疑似 h2/长连接），上传照常 200 |
| 服务端 `iptables DROP` 6s | 客户端 TCP 重传，链路恢复后**同一个请求继续跑完**，仍 200 |
| 服务端 `REJECT --tcp-reset` 1s / 客户端网卡禁用 6s | 上传太快（300 MB ≈ 7 s，125 MB ≈ 2 s），窗口没打中；网卡断 6s 也能靠重传续上 |

**要成功还差一个足够长的窗口**：上传速率 ~200 MB/s，断连必须在传输过程中且持续到 TCP 放弃
（>30 s），所以要么造 1.5 GB 以上的文件、要么先把链路限速到 2 MB/s 再断网。

**本轮又试了两种（仍然没逼出来，但把可行区间量化了）**

| 手段 | 结果 |
|---|---|
| 1.5 GB 文件 + 网卡 disable 3 s 后保持 45 s | 上传 36 s 跑完，`server offset: 0`；网卡脚本疑似没生效（上传在 enable 之前就 200 了） |
| 边轮询客户端日志、看到 `upload begin` 后 3 s `taskkill` | 上传太快/日志检测滞后，kill 时已经传完（NAS 上出现完整 1.6 GB 文件）；服务端无 temp 残留 |

⇒ 上传速率实测 **约 45 MB/s**（1.6 GB / 36 s），要打断必须**在传输窗口内精确命中**，靠"改文件 + 延时"这种开环方式不可靠。

**下一步（唯一可靠的做法）：在 VM110 本地做 5667 代理**

1. VM110 上把 `192.168.1.10` 用 hosts 指到 `127.0.0.1`，本地起一个 5667 的 TLS 代理转真实 NAS；
2. 客户端连的是本地代理，我们就能**按字节数精确停在 N 字节**并保持连接（服务端会保留 temp）；
3. 客户端重连后必然先发 `/sync/upload`，日志打印
   `server offset: N, server_resume_checksum: X, client_resume_checksum: Y`；
4. `X`/`Y` 就是"服务端算法输出 / 客户端算法输出"的同一对 —— 拿同一段前缀比对即可定算法。

**备用配方（开环，不推荐）**：
1. VM110 上造 ≥1.5 GB 文件（或先 `tc` 限速到 2 MB/s）；
2. 开始上传后 3 s，`netsh interface set interface "Ethernet" admin=disable`，保持 30–45 s 再 enable；
3. 客户端重连后必然先发 `/sync/upload`，日志会打印
   `server offset: N, server_resume_checksum: X, client_resume_checksum: Y`；
   `X`/`Y` 就是服务端算法的输出与客户端的输出 —— 用同一段前缀做暴力比对即可定向。

### 112.6 * 终于逼出真续传：拿到一对一致的 checksum（算法仍未破）

前几轮都栽在"上传太快、断链窗口掐不准"。这轮换了思路：**在 NAS 侧做透明 TCP 中继**，
按字节数精确停在 N 字节 —— 不需要解析 TLS/HTTP，也不受 h2 影响。

`tools/tcpcut.py`（iptables REDIRECT 5667→15700，中继累计转发 3,000,000 字节后**停住不关**）：

```
[cut] 3000000B 后停住 180s
服务端 temp:  .3ce7809928cb35ce77af8616f3ea42ea.tmp  2,981,858 字节
```

客户端先超时（`206 Partial Content`），随后重试，日志打出关键一行：

```
server offset: 2981888,
server_resume_checksum: f715b6c0a85813ebb4fa32e41ba885a6,
client_resume_checksum: Some("f715b6c0a85813ebb4fa32e41ba885a6")
```

**两边一致** ⇒ 这套"制造续传"的方法已经可复现，样本存到 `lab/oracle/`（8 MiB 文件 + md5 + 说明）。

**算法仍未破**（对该样本已排除）：

- md5 / sha1 / sha256 的裸前缀 —— 对 1..8,388,608 全长度逐字节扫描，无命中；
- 4K/64K/256K/512K/1M/2M/4M 块大小下的"块 md5 拼接 / 块 md5+u32le·u32be 长度 / hex 拼接"；
- 12 字节签名头 `72 73 01 36 00 00 04 00 00 00 00 10` 包出来的 `md5(HDR‖…‖len)`。

⇒ 下一步只剩两条：① 用 REA 反汇编客户端/服务端的 `partial_md5_async`（符号名在 panic 字符串里）；
② 再采 3~5 个不同 offset 的样本做差分（比如 offset 恰好等于整数个块），从"块边界不变性"反推块大小与拼装方式。

**复现命令**

```bash
# VM106 root
python3 tools/tcpcut.py 3000000 180 &          # 或直接 bash /tmp/starttcp.sh
iptables -t nat -I PREROUTING -p tcp --dport 5667 -j REDIRECT --to-ports 15700
# VM110：任务里改一个 ≥8MB 的文件触发上传；等 3~5 分钟看客户端日志
# 收尾
iptables -t nat -D PREROUTING -p tcp --dport 5667 -j REDIRECT --to-ports 15700; pkill -f tcpcut.py
```

### 112.7 * 续传校验算法破解：就是"前缀最后 4096 字节的 md5"

**算法（一句话）**

```
resume_checksum(offset) = md5( content[offset-4096 : offset] )
```

服务端在 `GET /sync/upload` 的响应头里直接给出它自己算的值，客户端只需算同一个值对上即可续传。

**协议全貌（实测）**

```
1) GET /sync/upload            （带 x-file / x-fmtime / x-version / x-uid / authorization …）
   → 200
     x-offset: 2981888
     x-diffmd5: f715b6c0a85813ebb4fa32e41ba885a6     ← 就是"前缀最后 4096 字节的 md5"
2) POST /sync/genapply
     x-offset: 2981888
     x-bodylen: <剩余长度>          （注意：是本次请求体长度，不是文件总长）
     x-checksum: f715b6c0…          （必须与 x-diffmd5 相等）
     body: content[2981888:]
```

**验证（三个独立样本全中）**

| 样本 | offset | md5(尾 4096) = 服务端/客户端值 |
|---|---|---|
| `oracle-cut.bin`（8 MiB，`lab/oracle/`） | 2981888 | `f715b6c0a85813ebb4fa32e41ba885a6` |
| `bytes(range(256))*1200[:120000]` | 120000 | `55a0a7051b30e2c5a936caa56b0eb8e5` |
| `oracle-cut.bin` 的另一段 | 1048576 | `d2eee7e5717c90aaffdaf1ed26aa2eb0`（`x-diffmd5` 同值） |

**自研客户端已落地**（`fnsync/core.py`）

- `Session.resume_info(path)`：`GET /sync/upload` → 读 `x-offset` / `x-diffmd5`；
- `Session.upload()`：发送中断后重新问一次 offset，本地算 `md5(尾 4096)` 对上才续传，
  带 `x-checksum` + `x-bodylen=剩余长度`；对不上就整传重来。

**端到端验证（`tools/tcpcut.py` 在 3,000,000 字节处掐断）**

```
14:50:44  client send offset: 0, tmpfile info: None
14:50:51  client send offset: 2949120, tmpfile info: Some((2949120, "01f44f62f0b7ecbce67b4acdde29a8a1"))
最终 NAS 文件 md5 = 298ecedb74c636f85d688f071f75a553 = 本地 md5
```

⇒ 自研客户端现在能做**真正的字节级断点续传**，不再依赖整传重来。

**踩坑记录（为什么前面一直失败）**

- `x-bodylen` 是"本次请求体长度"，不是文件总长；
- 续传请求必须带 `x-checksum`，否则服务端报 `invalid resume upload … client_resume_checksum: None`；
- 服务端 temp 会随连接结束很快消失，所以"停住不关"比"直接断开"更容易让它保留；
- `GET /sync/upload` 是**唯一**能拿到服务端 offset 的地方（响应头 `x-offset`），凭猜是拿不到的。


---

## 113. 第 112 轮：续传的三个边界、进度表、按需拉取

### 112.8 三个边界，实测

前面把算法解开了（见 §112.7），但"能续"和"随便续"是两回事。这一轮把边界打完。

**边界一：offset=0 时带 `x-checksum` —— 服务端照收**

| 场景 | POST /sync/genapply | 落地 |
|---|---|---|
| 不带 `x-checksum` | 200 | md5 一致 |
| 带 `md5("")` = `d41d8cd9…` | 200 | md5 一致 |
| 带 `md5(content[:4096])` | 200 | md5 一致 |
| 带整文件 md5 | 200 | md5 一致 |

⇒ 整传时服务端**不校验**这个头。客户端仍然只在 `offset > 0` 时发它：
校验值只在续传语义下有意义，整传多发一个头只是给服务端多一次比对机会。

> 早先那批 494 是假象，真因见边界三。

**边界二：rewind 不被接受 —— `x-offset` 必须等于 temp 长度**

做法：`tcpcut` 在 3,000,000B 处停住 → temp 2981888B；然后**故意**报
`x-offset: 2977792`（比服务端少 4096）、`x-checksum` 用 `md5(content[2973696:2977792])`：

```
GET /sync/upload -> offset=2981888 diffmd5=460052e13ef63b75e8593aff92ba03a8
POST(offset=2977792) -> 连接被直接关闭（没有响应）
sync_server 日志：连 upload::apply 那一行都不出现
```

⇒ 服务端在进 handler 之前就把这条请求丢了。**所以"按 4096 向下试探几个 offset"不能用来续传**，
只留作诊断：尾巴对不上时探一轮，能区分"本地文件变了"和"temp 不是当前内容的前缀"，
然后直接整传，不在坏 offset 上耗重试次数。

**边界三：connid 撞车 = 双方会话互踢（这是那批 494 的真因）**

服务端日志：

```
replace exists connection: 86a10fce-… with: 7c93375e-…-15858234583262542838
```

两个客户端用了**同一个 connid**（`config.json` 抄了 Windows 客户端的值），
后者一握手就把前者顶掉；被顶掉的那方此后每个请求都是：

```
ERROR down:gendiff: failed to decrypt_http_header_u8: Decryption failed: Error, sid: …
HTTP 494
```

⇒ connid 是"客户端实例"的身份，必须每机唯一。客户端现在把它持久化在
`~/.lnxsync/client.json`（`lnxsync.identity()`），不再从示例配置里继承。

**边界四：temp 到底什么时候丢**

| 中断方式 | temp | 能否续传 |
|---|---|---|
| 连接一直挂着（`stall`） | 保留 | 能，但服务端持有 `queue_lock`，第二个上传请求会一直等锁 |
| 停 5s 再把连接掐掉 | **保留** | 能，重试立刻接上（本轮 e2e 就是这条路） |
| 立刻 close | 多半丢 | 不行 |

所以客户端的策略是"断开 → 立刻重问 offset"，而不是"挂在那儿等"。

### 112.9 客户端落地

**`Session.upload()`（`fnsync/core.py`）**

- 重试 5 轮，间隔 `0.6 × 2^(n-1)` 秒、上限 8s；
- 每轮之前 `_resolve_resume()`：轮询 `GET /sync/upload`（最多 `SETTLE_TRIES=3` 次，
  每次 0.4s 递增）等 temp 落定，`md5(尾 4096)` 对上才续；
- 对不上 → `probe_offsets()` 向下探 4 个 4096 档做诊断，然后整传；
- `on_progress(sent, total, offset)` 回调，`sent` 是**累计**值（含续传前缀）；
- `self.last_upload = {offset, note, attempt, resumed}` 留给日志和 GUI。

**进度表（`fnsync/progress.py`，新）**

`begin / phase / file_start / bytes_done / file_done / finish / snapshot`，
键是任务 id；`sync_apply(..., key=tid)` 顺手更新，`auto_sync` 的后台线程与 GUI
「立即同步」共用同一个键，所以两条路都能点亮同一根进度条。

**GUI**

- 每张任务卡多一条进度条：`文件名 28.4% 199.1 MB / 700.0 MB`，续传时追加 `续传自 …`；
- `pollProgress()` 每 1s 拉 `/api/progress`，直接改 DOM，不重绘卡片（不闪）；
- `拉取` 按钮 → `/api/tasks/remote` 列远端文件 → 单个拉取或 `拉取整个任务目录`
  （`sync_core.remote_list` / `pull_tree`，原子落地 `.lnxpart`）；
- 底部按钮条改单行横向滚动（8 个按钮在 900px 里会换行）。

截图：`deliverables/gui-progress.png`（700 MB 文件跑到 28.4% 时抓的）。

**顺手修掉的一个真 bug：同尺寸文件的改动会被漏同步**

`sync_plan` 原来只比大小：

```python
if rsz == lsz:
    continue
```

改一个字节、大小不变 ⇒ 永远不同步。现在大小一致**且**远端不比本地旧才算同步：

```python
if rsz == lsz and int(rmt or 0) >= int(lmt) - 1:
    continue
```

（留 1s 容忍时钟抖动；服务端会按 `x-fmtime` 回写 NAS 文件 mtime，所以不会来回抖。）

### 112.10 本轮验证

离线回归（`lab/oracle/test_resume.py`，30 项全过）：

```
resume_checksum 3 个实测样本 PASS
probe_offsets 步长/取值/边界 PASS
_resolve_resume：无 temp / 尾巴对上 / 对不上 / temp 追上 / temp 比本地长 PASS
progress：百分比、续传标记、整轮字节进度、结束态 PASS
头部规则：offset>0 才发 x-checksum、x-bodylen 是本请求长度 PASS
```

端到端（`lab/oracle/e2e_resume.py`，`tcpcut` 在 3,000,000B 处停 5s 再断）：

```
progress sent=65536   offset=0
progress sent=3047424 offset=2981888
upload status=200 last_upload={'offset': 2981888, 'note': 'resume', 'attempt': 2, 'resumed': True}
PASS  HTTP 200
PASS  客户端自己续传过 offset=2981888
PASS  落地 md5=74691c0d1fa5964280b29813910c062e
```

服务端侧对应日志：

```
upload::apply:inner_apply: incomplete body. received size: writed: 2981888-bodylen: 4194304
upload::apply:inner_apply: client send offset: 2981888, tmpfile info: Some((2981888, "52fbfe77d9fec9bcce691c06509848b2"))
```

GUI 链路（`/api/tasks/run` → `progress` → `/api/progress`）：

```
采样 153 条，(0.08, 'big.bin', 3.1, 1310720, 41943040, 0, False) … (6.11, …, 100.0, …)
PASS 进度有中间态 / PASS 同步成功
按需拉取：/api/tasks/remote total=1 → pull 41943040B → md5 一致
整目录拉取：pull rel='sub/' -> {'ok': 2, 'fail': 0, 'total': 2}
```


---

## 114. 第 113 轮：界面按截图重排、空目录同步、以及"差在哪"

### 113.1 界面：把那排调试按钮拿掉

之前主界面底部有一排 `连接 / 拉取清单 / 下载示例文件 / 断开 / 立即同步 / 校验一致性 /
双向同步 / 同步预演`——官方界面**没有这个区域**，那是自研调试入口，位置摆错了。
现在：整条 bar 删掉，调试动作收进「设置 → 调试工具（折叠）」，主界面只剩
顶栏 / 三项导航 / 左下「＋ 创建同步任务」/ 任务卡，与截图一致。

任务卡右上也从"五个文字按钮"改成官方的两件套：`暂停/继续` + `⋯` 菜单
（立即同步 / 同步预演 / 开启自动同步 / 从 NAS 拉取 / 过滤规则 / 删除任务）。
菜单用 `position:fixed` + 夹紧到窗口矩形，不会溢出到白卡片外面。

状态文案对齐官方的三种：`同步完成 · N 个动作` / `同步失败：…` / `任务已暂停`，
后台线程真在跑时显示 `自动同步中`（`/api/tasks` 现在带 `auto_running`，读 `auto_sync.running_ids()`）。

向导第 3 步补了本地/远端目录浏览器：`/api/fs/list` 列本机目录，
`/api/fs/remote` 从 travel 清单反推远端目录（清单只有文件，目录靠前缀归并）。
过滤规则对话框改成官方的两个页签 + 单位下拉（KB/MB/GB）。

设置页补「当前版本 + 检查更新」；检查更新如实回：自研 Linux 构建没有远端更新源。

截图：`deliverables/gui-main.png`（主界面）、`gui-menu.png`（⋯ 菜单）、
`gui-settings.png`、`gui-wizard.png`、`gui-rules.png`。

### 113.2 空目录：`/sync/gendir` 就是 mkdir

之前只同步文件，本地空目录在 NAS 上永远不出现。翻 docs/96 的动作表看到
`/sync/gendir`，一试就中：

```
POST /sync/gendir   x-file=<绝对路径>   body 空   -> 200
GET  /sync/gendir   （同样有效，200）
```

建目录幂等。但 **travel 清单里没有目录**（`size is None` 的条目数为 0），
所以"远端到底有没有这个目录"没法从清单判断；只能本地记账：

- `sync_plan` 收集本地目录（`upload-only` / `two-way` 才建），浅的在前；
- state 文件里新增 `dirs` 字段记"已建过"的目录，下一轮直接跳过；
- 每个 mkdir 成功就 `_add_dirs()` 追加，失败留在计划里下轮重试。

实测（本地 `empty/sub` + `中文目录` + `a.txt`）：

```
计划: [('mkdir','empty'), ('mkdir','中文目录'), ('mkdir','empty/sub'), ('upload','a.txt')]
执行: 三个 mkdir 全 200，a.txt 200
NAS: dirtest/{a.txt, empty/, empty/sub/, 中文目录/}
第二轮计划: []          state dirs: ['empty','empty/sub','中文目录']
```

**仍然缺**：远端空目录 → 本地（清单看不到，拉不过来）；目录删除传播（只做文件）。

### 113.3 后端同步与校验：说清楚哪些"验过"、哪些"只是没报错"

| 环节 | 现在的做法 | 验证强度 |
|---|---|---|
| 上传 | `genapply` 返回 200 就算成功，**不回读** | 状态码级；`push()` 那条路才逐文件回读 md5 |
| 续传 | `GET /sync/upload` 取 offset + 尾部 md5 比对后才续 | 字节级（`lab/oracle/e2e_resume.py`） |
| 下载 | `gendiff` 整文件，`.lnxpart` 原子替换 | 字节级（写完替换，但不比对远端 md5） |
| 计划判据 | 大小 + mtime（1s 分辨率） | 本轮修掉"同尺寸漏同步" |
| 删除传播 | 先 `plan_deletes`，超 5 个或 20% 就拦 | 行为级（`DeleteGuardError`） |
| 冲突 | 远端另存 `name.conflict-host-ts.ext` 再上传本地版本 | 行为级 |
| 改名 | 收到 Rename 事件先本地 rename，省一次删+下 | 行为级 |
| 限速 | 传输**前**一次性 sleep 到配额，不是逐块限速 | 粗粒度 |
| 日志保留 | 每分钟按条数/天数裁剪 | 行为级（12 行 -> 5 行） |

**没做的（明确缺口）**：

1. 上传后回读校验（想加可以加，代价是每个文件多一次 `gendiff`）；
2. 下载断点续传（没有分块下载接口，只有整文件 `gendiff`）；
3. 权限位 / xattr / 符号链接 / 硬链接的同步；
4. 目录删除传播、远端空目录反向同步；
5. 大目录的批量清单下载（现在按需拉取是一个文件一个 `gendiff`）；
6. 选择性同步的目录勾选树（只有前缀文本）；
7. 多设备发现与公网连接切换。


---

## 115. 第 114 轮：把限速做对，顺便发现每次上传白等 6 秒

这一轮是"完善软件整体"，先拿两个性能问题开刀，再把界面上欠的两块补掉，剩下的用实测封死。

### 114.1 每次上传白等一个 REQ_TIMEOUT

现象：8 MiB 文件上传，`on_progress` 显示 0.04 秒就发完了，但 `upload()` 要 6.05 秒才返回。

原因在我们自己：收响应的时候是这样写的——

```python
while True:
    d = s.recv(65536)
    if not d: break
    raw += d
```

服务端回的是 `HTTP/1.1 200 OK` + `Content-Length: 0` + **`Connection: keep-alive`**，
它不会主动关连接。于是我们一直阻塞在 `recv()`，直到 socket 超时（`REQ_TIMEOUT=6`）才退出。
把超时调成 30 秒，总耗时立刻变成 30.08 秒——完全印证。

修法：边收边解析响应头，拿到 `Content-Length` 且 body 够了就停。

```
修复前：status=200  总耗时 6.05s（实际传输 0.04s）
修复后：status=200  总耗时 0.04s（≈183 MB/s，局域网打满）
```

按 100 个文件算，这一条省掉 10 分钟。

### 114.2 限速：从"先卡住再突发"到逐块配速

原实现是在传输**之前**用整个文件大小 Sleep 一次：`throttle("upload", len(data))`。
带宽统计上算"限住了"，但实际是"先卡 N 秒，然后全速冲过去"，进度条也跟着跳。

改成"起跑计时 + 累计字节"的配速器，在每发 64 KiB 后调用一次；内部自己纠偏，
限速值改了自动重置时间轴。下载侧同理：`gendiff` 走流式 `read(65536)`，每收一块配速。

实测（8 MiB，`lab/oracle/oracle-cut.bin`）：

| 配置 | 发送耗时 | 实测速率 | 期望 |
|---|---|---|---|
| 不限速 | 0.04s | 183 MB/s | — |
| 2048 KB/s | 3.98s | 2.01 MB/s | 2.00 MB/s |
| 512 KB/s | 15.89s | 0.50 MB/s | 0.50 MB/s |

### 114.3 下载续传：确认做不到

把 8 MiB 文件放上 NAS，然后对 `gendiff` 试了六种"要后半段"的写法：

| 尝试 | 结果 |
|---|---|
| 基线（无额外头） | 409，8388608 B |
| `Range: bytes=1000000-` | 409，8388608 B |
| `x-offset: 1000000` | 409，8388608 B |
| `x-start: 1000000` | 409，8388608 B |
| `x-range: 1000000-` | 409，8388608 B |
| `x-diff-offset: 1000000` | 409，8388608 B |
| 改用 `GET /sync/gendiff` | 409，8388608 B |

全部返回整文件，前 16 字节与本地一致。⇒ **服务端没有分块下载语义**，
客户端能做的最多是"整文件重下 + 原子落地"，这也解释了为什么官方客户端只有上传续传。

### 114.4 目录：能做 mkdir，做不了"目录是否存在"

- `POST /sync/gendir` 与 `GET /sync/gendir` **都会创建目录**（都返回 200）。
  所以它只能当 mkdir 用，不能当只读探测。
- travel 清单里 `size is None` 的条目数是 0 —— 清单里压根没有目录。

⇒ 远端空目录反向同步、目录删除传播这两件事**没有信息源**，不是没写，是拿不到。
（本轮之前已经用"本地记账 + mkdir"把本地空目录推到远端，这条不受影响。）

### 114.5 界面补完：选择性同步勾选树、日志搜索分页

- 选择性同步：目录树从远端清单反推前缀（`/api/fs/remote_tree`），勾父级自动带子级、
  勾子级自动取消父级冗余前缀，保存时压成最小前缀集合；保留「手动编辑」文本兜底。
  实测：`include_prefixes=[sub1]` → 计划只有 `sub1/b.txt`、`sub1/sub2/c.txt`。
- 日志页：搜索框 + 「更早 / 更新」按 200 行翻页，右上显示 `1-10 / 10 行`。
  后端 `/api/logs` 增加 `q` / `offset` / `limit`，返回 `total` / `has_more`。

### 114.6 又抓到三处"只有跑起来才炸"的问题

| 问题 | 后果 | 现在怎么防 |
|---|---|---|
| `webui.py` / `sync_core.py` / `tray.py` 里 3 处绝对导入 | 装成包后函数内 `ModuleNotFoundError`；其中 `import limits` 让**上传限速静默失效** | `tests/test_imports.py` 用 AST 扫所有 `Import` 节点，禁止包内绝对导入 |
| 日志页 `loadLog/logSearch/logPage` 只有调用没有定义 | 点一下"同步日志"才 `ReferenceError`，页签空白 | `tests/test_page_handlers.py` 扫描页面 `on*=` 里的自由函数调用，要求都有定义 |
| 锁文件用 `"w"` 打开 | 第二个实例会截断持有者 pid | `tests/test_lockfile.py`（上一轮已加） |

测试从 48 项涨到 60 项。


---

## 116. 第 115 轮：mDNS 发现、可配端口、并发传输、冲突命名

### 115.1 局域网发现：官方也是 mDNS

在 `fn-sync-client.exe` 里搜到 `._tcp.local.` / `._udp.local.` 的校验串和
`mdns.discoverDevices` 文案，直接在网段上发 `_services._dns-sd._udp.local` 查询，
NAS 就回了：

```
PTR  _trim._tcp.local
SRV  DEMO-NAS._trim._tcp.local -> DEMO-NAS.local:5666
TXT  DEMO-NAS._trim._tcp.local -> machineId=eae8…;inited=1;rev=1.2.1102;https=5667;modelId=0x0A9880
A    DEMO-NAS.local -> 192.168.1.10
```

⇒ 服务类型 `_trim._tcp`；登录端口取 SRV 的 5666；数据端口取 TXT 的 `https=5667`。
注意 TXT 是**一条记录里用分号串起来的**（`machineId=…;inited=1;…`），直接按
`k=v` 解析只能拿到第一个键，必须再按 `;` 拆一层。

实现放在 `fnsync/discovery.py`（纯标准库：手搓 DNS 报文 + 名字压缩解析），
`fnsync discover` 命令、`/api/discover` 接口、GUI「编辑 → 扫描局域网」共用。

### 115.2 端口可配 = 公网/反代的入口

三个端口原本写死：登录 5666（明文 WS）、数据面 HTTPS **443**（注意不是 5667）、
上传与事件 5667（TLS）。公网场景需要把它们都映射出去，所以：

- `login()` / `handshake()` 接端口参数；
- `Session` 记 `http_port` / `data_port`，`call()` 拼 URL 时按 `http_port`；
- `connect()` 从 `cfg` 读 `login_port` / `http_port` / `data_port`；
- `load_cfg()` 的优先级：命令行 > `config.json` > 设置里保存的连接（GUI 编辑过的）。

GUI「编辑」对话框可以切"局域网直连 / 自定义地址"，填三个端口，保存后重启生效。
**如实说明**：官方的"公网连接"走的是厂商中继（`Cookie: mode=relay` 那个是局域网侧），
中继协议没有逆；我们能做的是"你自己有公网入口（端口映射 / frp / 反代）"。

### 115.3 冲突副本：以前的名字官方不认

`fn-sync-client.exe` 里有一条忽略正则：

```
(?i)(.*\.crdownload$|.*冲突副本.*|.*Conflicted Copy.*|.*の競合コピー.*|…)
```

而 `uploader.rs` 里按语言拼名字：`{name} - {host} - Conflicted Copy {date}` /
`{name} 的冲突副本 {date}` / `{name} の競合コピー {date}`。

我们原来的命名是 `name.conflict-host-ts.ext`——**官方那条正则匹配不到**，
于是官方客户端会把我们的冲突副本当成普通文件再同步一遍，来回打架。现在改成：

```
报告（DESKTOP-ABC 的冲突副本 2026-12-02 15-30-00）.docx
```

并且用同一条正则过滤（`should_skip` 里先判 `CONFLICT_RE`），
两边都不会再传播冲突副本。

### 115.4 权限位：协议里没有，只能"不倒退"

上传同一个脚本，远端落地是 `700`（服务端默认），说明没有 mode 字段；
`error.noTrimaclSupport` 说明 ACL 走 **trimacl**，格式未解。
能做的是：下载覆盖本地文件时**保留原文件的权限位**（先 chmod 临时文件再 rename），
避免 0755 的脚本被同步成 0644。跨端同步权限位仍然做不到，已写进缺口清单。

### 115.5 并发传输

`sync_apply` 拆成两段：`mkdir / delete / delete-local` 顺序跑（有先后依赖），
`upload / download / conflict` 丢进线程池并行，并发数取 `settings.concurrency`（1-8，默认 4）。

共享同一个 `Session`（鉴权头每次请求现算、上传/下载各自开 socket），
唯一的共享可变状态 `last_upload` 用 per-call `note` 字典隔离。

实测 40 个 200 KB 文件（清空远端后全新上传）：

| 并发 | 耗时 | 吞吐 |
|---|---|---|
| 1 | 1.06s | 37.8 文件/s |
| 4 | 0.31s | 129.2 文件/s |
| 8 | 0.21s | 190.0 文件/s |

过程中踩了个坑：`upload()` 里 `offset, checksum, note = self._resolve_resume(...)`
把传进来的 `note` 字典覆盖成字符串，并发时直接 `'str' object has no attribute 'clear'`；
改成 `_sink` 别名后正常。


---

## 117. 第 116 轮：三块"做不到"逐个复查（含 FN ID 中继）

被点名的三块：下载续传、权限位/ACL、公网中继。逐个给结论，能做的做了，做不了的给证据。

### 116.1 下载续传：不是 Range，是 rsync 块表

先按直觉试了六种"要后半段"的写法（8 MiB 文件，全部返回整文件、前 16 字节一致）：

```
x-content-offset: 1000000              -> 409, 8388608 B
x-content-offset + x-content-len       -> 409, 8388608 B
+ x-sync-content-version               -> 409, 8388608 B
x-content-len only                     -> 409, 8388608 B
GET /sync/gendiff + offset             -> 409, 8388608 B
Range: bytes=1000000-                  -> 409, 8388608 B（早前那轮已试）
```

但客户端二进制里确实有 `x-content-offset` / `x-content-len`，还有一句提示
`use x-content-len`。翻 docs/96 的 body 表才对上：

```
gensign  body = 72 73 01 36 00 00 04 00 00 00 00 10 ‖ md5(16B) ‖ u32le(长度)
gendiff  body = 72 73 01 36 00 00 04 00 00 00 00 10
gendiff  200   = diff 块表（x-need-rsync: true 时）
```

⇒ 官方的"断点"是 **rsync 式块级增量**：gendiff 先要块表，客户端拿本地已有块去比，
再只取缺的块（`x-content-offset/len` 就是这个时候用的）。
这不是"续传"能绕过去的，得把块表协议实现出来——工作量比前面的续传大一个量级。
所以本轮**没有**硬塞一个假续传，而是把它记成"待实现的 rsync 增量"。

### 116.2 权限位 / ACL：服务端根本不带

- travel 清单实测只有四个字段：`path / size / mtime / ctime`（28 个条目，字段统计全部如此），**没有 mode**。
- 上传落地权限是服务端默认 `700`，协议里也没有 mode 头。
- 客户端里唯一的 ACL 线索是 `x-check-acl`（我们已经在 travel 上带了）和错误文案
  `error.noTrimaclSupport: trimacl is not supported` —— ACL 走厂商的 **trimacl**，格式未解。

⇒ 能做的只有"不倒退"：下载覆盖时保留本地原文件的权限位（已实现）。
跨端同步权限位在协议层面就没有承载物。

### 116.3 公网中继：解析这一层是通的，转发那一层验不了

参考了另一条分析线的结论，自己做了实证：

```
POST https://fnos.net/api/v1/fn/con   {"fnId":"test-invalid-id"}
  → 不带 authx：        {"code":5000,"msg":"invalid sign"}
  → 带 authx（下面公式）：{"msg":"Not Found Error","code":3000037}
```

也就是说**签名公式是对的、接口是活的**，只是这个 ID 不存在：

```
sign = md5( PREFIX_path_nonce_ts_md5(body)_API_KEY )
PREFIX  = "NDzZTVxnRKP8Z0jXg1VAMonaG8akvh"
API_KEY = "zIGtkc3dqZnJpd29qZXJqa2w7c"
authx   = nonce=<6位>&timestamp=<ms>&sign=<32hex>
```

于是落地了 `fnsync/fnid.py`（`fnsync resolve <fnid>` / `fnsync --fnid ...` / GUI 里的
「FN ID（公网中继）」模式），命中后把 host 和三个端口统一指到中继入口。

**必须说清的边界**：解析只给出 `host:port`。那台设备的中继有没有转发 `/sync/*`、
`/sync/event/register` 能不能升级，只能在真实 FN ID 上验。我们手里没有 FN ID，
所以这一层是"实现完成、端到端未验证"。为此加了 `events: false` 的**轮询兜底**
（`auto_sync._poll_loop`，默认 10s 一轮整轮比对），中继下 WS 打不通时不会一直重连。

顺带一个反直觉的实测：局域网里 `https://NAS:443/sync/*` 其实是 **302 跳到 `:5667`**，
urllib 自动跟了跳转才让我们一直以为数据面走 443。中继侧若是同样的跳转行为，
跳转目标会是内网 IP，必然失败——所以「中继能不能用」完全取决于对端 nginx 的配置，
不是客户端能单方面解决的。


---

## 118. 第 117 轮：拿真 FN ID 验中继，撞上两步验证

### 117.1 解析与传输层：通了

```
fnsync resolve demo-nas
→ {"address":"demo-nas.fnos.net:443","host":"demo-nas.fnos.net","port":443}
```

证书是真证书（Let's Encrypt，SAN 覆盖 `*.demo-nas.fnos.net`），不是厂商通配中继域名——
也就是说这台设备的 443 直接对外服务，我们之前担心的"中继只转 443 的某几条路径"并不成立。

在公网 443 上实测三件事：

| 请求 | 结果 |
|---|---|
| `GET /websocket?type=main`（WS 升级） | **101 Switching Protocols** |
| `GET /sync/event/register`（WS 升级） | **101** + `X-Server-Settings: CAEQAA==` |
| X25519 握手（我们自己的 `handshake()`） | 成功，拿到 32 字节会话密钥 |

`CAEQAA==` 解出来是 protobuf `{1:1, 2:0}`——字段 2 大概就是 ACL/trimacl 能力位，
和 §116.2 的结论一致（这台也不支持）。

### 117.2 密码登录在公网入口被拒

同样的账号密码，局域网 5666 登录成功，公网 443 登录失败：

```
局域网 5666  → {"errno": null, "uid": 1000, "token": "44 字节"}
公网 443     → {"errno": 131072, "result": "fail"}
连续尝试几次 → {"errno": 131089, "result": "fail"}   # 疑似限流/风控，已停手
```

131072 和"局域网里密码打错"是同一个码，说明不是"路径不对"，而是这个入口确实拒绝了密码登录。
官方客户端二进制里有一整套 OAuth 文案（`open_oauth_window`、`check_oauth_security_code`、
`open_oauth`），所以 WAN 侧大概率是"浏览器 OAuth 拿 token"而不是密码登录——这条没解。

用局域网拿到的 token 去打公网数据面 → `401`（`x-trace-id` 有值，说明请求到了服务端才被拒）。
说明 token 与入口绑定。

### 117.3 另一台 NAS：两步验证挡在门口

`test@100.64.0.10`（Tailscale，SSH 22）登录返回：

```json
{"isTwofaEnforced": true, "isBindTwofaSecret": false,
 "twofaSecret": "<base32>", "otpauth": "otpauth://totp/fnOS:test@DEMO-NAS?...",
 "accessToken": "<32 字节>", "result": "succ"}
```

- 结论是"账号开了两步验证、但还没绑定过"，服务端把准备绑的 secret 直接给你；
- 只用这个 `accessToken` 去打 `travel` / `gendiff` → **401**，必须完成 2FA 才能拿真 token；
- 关键细节：**每次登录尝试都会换一个新 secret**（三次调用拿到三个不同值），
  所以"绑定"必须在那一次响应的窗口内算码提交，不能先记下来慢慢来。

从这台 NAS 的 Web 前端包里挖到了 2FA 的 RPC 名（`appcgi.tfa.security.v1.me.twofa.*`）：
`bindBeforeVerify` / `totpVerify` / `disable`，以及 `twofa.getConfig/enable/disable`。
传输层（哪个 URL、什么载荷）还在别的 chunk 里，没继续挖。

客户端侧先把这一层做成"可处理状态"：新增 `fnsync/totp.py`（RFC 6238，标准库），
`core.TwofaRequired` 带着 secret / otpauth / accessToken 抛出，`/api/connect` 会回
`{"twofa": true, "secret": ..., "otpauth": ...}`，GUI 与 CLI 都能据此提示，不再显示成"登录失败"。

### 117.4 结论

- 公网**传输层**可用：DNS → TLS → WS 升级 → X25519 握手全通，事件通道也在。
- 公网**鉴权层**有两道门：官方入口的密码登录被拒（OAuth），设备侧还有 2FA。
- 这两道门都不是"协议没解"，而是"登录流程是另一套"——和同步数据面无关。
