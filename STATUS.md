# STATUS · 飞牛同步逆向（分会话）

> 更新：2026-12-02　｜　路径：`<repo>`
> 会话范围：**飞牛同步（fnOS Sync）逆向**，"谁删了文件"的归因在主会话（见 `docs/50`）。

## 一句话

**握手已经打通**：自研脚本用自己的 X25519 密钥对完成 `/sync/event/register` 握手，
算出的会话密钥就是 **X25519 共享秘密本身**，并用它跑通 `travel → gendiff → 文件下载`
（下载内容与 NAS 原文件 **字节一致**），**全程不调用 `fnsync_keygrab.py`**（见 `docs/97` §15）。

**唯一没解的是 x-sign 里的 `sign` 字段**（HMAC 的输入与密钥），所以目前 x-sign 仍是
"抢客户端新鲜签名"而非自算；其余全部可复现。


## * 2026-12-01 更新：WS 事件通道已解开（剩 trim token 一处）

| 能力 | 状态 | 证据 |
|---|---|---|
| WS 客户端帧**解密/加密**（知道 K 后逐帧明文可读） | OK 中间人实测 | `docs/97` §111 |
| 帧结构：`nonce12(4零+u32LE序号+4零) ‖ AEAD(K, protobuf)` | OK | 同上 |
| 握手三连：`HandShakeReq(1a00)` → `HandShakeResp` → `HandShakePerm(2a00)` | OK | 同上 |
| `CtlAction{6}` / `AddWatch{...}` 字段号与编码 | OK 服务端日志确认 `add watch: ... reqid:1` | 同上 |
| 自研实现 | OK `fnsync/ws_events.py` | 实测输出见 §111.4 |
| watch 真正挂上（`AddWatch.field6 = 登录 token`） | OK 服务端 `add watch ... create new subscriber` | §111.5 |
| 收到并解析 `NasEvent`（create/modify/remove/rename） | OK 实测 | §111.7 |
| **事件驱动同步端到端**（`sync_engine.py watch-events`） | OK NAS→本地 <1s、本地→NAS | §111.7 |

**踩过的坑（关键）**：不做 `HandShakeReq/HandShakePerm` 时，服务端把后续帧**静默丢弃**，
表现就是"发了没反应"，此前 6 轮都栽在这里；`Sec-WebSocket-Accept` 算错则客户端连上即断。


## * 2026-12-01 第二轮：code review 整改（P0/P1/P2 全跑完）

| 项 | 改动 | 证据 |
|---|---|---|
| P0 半帧丢弃 | `ws_events._FrameBuf`：残余字节挂在实例上，超时只返回不丢帧 | 代码 `ws_events.py:196` |
| P0 无重连 | `watch_events` 断线退避重连（1→2→4…→30s）并重新 AddWatch | 重启 sync_server 后日志：`连接断开…重连` → `已连接 AddWatch req_id=1` |
| P0 不回 Pong | WS ping→pong；protobuf `42 00`(Ping)→`4a 00`(Pong) | 代码 `recv_loop`；**未被服务端触发过，仅防御** |
| P0 state 不落盘 | 每轮 `_save_state(_snapshot_local())`，与 `sync_plan` 同形状 | `/tmp/p0-sync/.lnxsync-state.json` 28 条，含新下载文件 |
| P1 dry 是空开关 | `sync_apply(dry=True)` 真拦截；GUI `/api/tasks/run` 支持 `dry` | 预演返回 5 条 `[dry] …`，本地目录零变化 |
| P1 删除无闸 | `plan_deletes` 超 `max(5, 记录数×20%)` 抛 `DeleteGuardError` | 10/10 场景被拒：`删除闸：本轮想删 10/10 … 拒绝执行` |
| P1 rename/remove 靠猜 | 四种事件字段号全部实测（见 docs/97 §111.9），按 `EVENT_LAYOUT` 逐变体取值 | create/modify/remove/rename 四条 hex 反解全对 |
| P2 密钥四份重复 | 新增 `fnsync/sign.py` 唯一来源；lnxsync/ws_events 改为 import | `grep Aef72m9S13 *.py` → 只剩 sign.py |
| P2 死代码 | 删 `Path_is_post`+空 if、`sync_engine.diff`、`open_browser` 参数、`pb_decode` 死条件、`idle` 死参数；`--raw` 改印明文 hex | `webui` 启动 + `/api/tasks` 200 |
| P2 文档不一致 | README 目录树补 `fnsync/`、`§111.3` 表与 §111.7 对齐、`docs/99` 进度表、`travel_parse` 注释 | — |
| P2 MITM 不可复现 | `tools/fncap_server.py` + `tools/fncap_run.sh start|stop` 入库 | docs/97 §111.1 已指向 tools/ |

### 追加（同日）：GUI 自动同步 + rename 跟改

| 项 | 改动 | 证据 |
|---|---|---|
| GUI「自动同步」自动 | `fnsync/auto_sync.py` 管理器；任务卡 自动 → `/api/tasks/auto`；暂停/删除联动停线程；GUI 重启恢复 | 任务日志 `[auto] 自动同步已启动` → `NAS 事件 → 执行 28 个动作`；重启后 `[webui] 恢复了 1 个自动同步任务` |
| rename 跟改 | `sync_engine.apply_remote_rename()`：收到 Rename 先把本地文件改名，再跑全量计划 | `NAS 改名 → 本地已跟随：/tmp/auto-test/GUI-auto.txt -> …-renamed.txt`，随后 `无变化`（没有重下载） |
| 顺手修 | `tasks.update()` 白名单漏了 `auto`/`rules`/`on_demand`，导致开关不落盘 | 修后 `persisted auto = True` |

### 第三轮：按需/选择/断点/限速/自启 + 结构拆分

| 项 | 改动 | 证据 |
|---|---|---|
| 选择性同步 | `rules.include_prefixes` / `exclude_prefixes`，本地与远端清单都过 `should_skip` | 同一根下只同步 `sub1` = 2 条动作，全部 = 31 条 |
| 按需同步 | `on_demand` 任务拒绝后台自动同步；新增 `/api/tasks/pull` 单文件拉取 | 日志"该任务是按需同步，不启动后台自动同步" |
| VM110 访问 | `<lab-user>` / `<lab-password>` 可 SSH；客户端数据与任务库路径已写入 docs/97 §112.5 | `ssh pc@192.168.1.11` 实测；`database.sqlite` 读到任务 lab1 |
| 续传握手 | 客户端**先问 `/sync/upload`**，响应给出 `server offset` + `server_resume_checksum`，再发 genapply | 客户端日志 `server offset: 0, server_resume_checksum: , client_resume_checksum: None` |
| **续传校验算法** | OK 破解：`resume_checksum = md5(前缀最后 4096 字节)`；服务端 `GET /sync/upload` 用 `x-offset` + `x-diffmd5` 给出 | `fnsync/sign.py:resume_checksum`；`lab/oracle/samples.jsonl` 三个样本 3/3 通过 |
| **字节级断点续传** | OK 落地并端到端验证 | 中继在 3,000,000 字节掐断 → 客户端 `GET /sync/upload` 得 offset 2949120 → `x-checksum` 对上 → 续传完成，NAS md5 = 本地 md5（docs/97 §112.7） |
| 断点续传（文件级兜底） | `.lnxsync-pending.json` 队列 + 计划优先重插；下载 `.lnxpart` 原子替换。字节级已可用（见上两行），文件级只作最后一道保险 | `pending-retry.txt` 入队后下次计划第一条即它 |
| 限速 | `limits.py` 令牌桶接在 upload/download/pull 上 | 1MB@512KB/s：首包 0.00s、第二包 2.00s |
| 日志保留 | `tasks.log()` 每分钟按 `log_max_count_wan` / `log_retain_days` 清理 | 12 行 -> 5 行 |
| 开机自启 | `autostart.py` 真写 `~/.config/autostart/lnxsync.desktop`，设置页保存即生效 | 生成的 .desktop 内容已核对 |
| 托盘 | `tray.py`（pystray 可选）；缺依赖时 `/api/tray` 返回原因，不崩 | `{"ok": false, "reason": "缺少依赖：No module named 'pystray'"}` |
| 续传边界（本轮实测） | offset=0 时带不带 `x-checksum` 服务端都收（200 + 字节正确）；**rewind 不被接受**（`x-offset` 比 temp 短 → 连接直接被关，日志里连 handler 都不出现）；chunked body 被中途 EOF 打断后 temp 保留 | docs/97 §112.8 四组表格；probe 脚本输出 `POST(offset=2977792) -> 连接被直接关闭` |
| connid 撞车（本轮定位的真 bug） | 与官方客户端共用 connid 会互相 replace 会话，被顶掉那方所有请求 494 `decrypt_http_header_u8`。客户端改为每机持久化 connid | 服务端 `replace exists connection: 86a10fce-… with: 7c93375e-…-15858…`；`~/.lnxsync/client.json` 已生成 |
| 弱网重试强化 | 5 轮 + 指数退避（0.6×2^n，上限 8s）+ temp 落定轮询（3 次，0.4s 递增）+ 尾巴对不上时向下探 4 档做诊断后整传 | `lab/oracle/test_resume.py` 的 `_resolve_resume` 5 个判定用例全过 |
| 同步进度（GUI 进度条） | 新 `fnsync/progress.py`；`sync_apply(..., key=tid)` 更新，`/api/progress` 每 1s 轮询；卡片显示 `文件名 28.4% 199.1 MB / 700.0 MB`，续传时追加 `续传自 …` | `deliverables/gui-progress.png`；153 条中间态采样；`percent` 0→100 |
| 按需同步补完 | `/api/tasks/remote` 列远端文件；`pull_one` / 新增 `pull_tree` 走进度表；GUI `拉取` 按钮 + 单个/整目录拉取 | `remote total=1` → `pull 41943040B` → md5 一致；整目录 `{'ok': 2, 'fail': 0, 'total': 2}` |
| 托盘接进主流程 | `serve(cfg, port, with_tray=True)` 启动时拉起托盘，`--no-tray` 可关；缺 pystray 只打印原因 | 启动日志 `[webui] 托盘：缺少依赖…`（不崩） |
| 同尺寸文件漏同步（本轮修的真 bug） | `sync_plan` 原来只比大小，改一个字节就不动；现在大小一致且远端不比本地旧才算同步 | 700 MB 文件同尺寸改内容 → 修前 `actions: 0`，修后 `actions: 1` 并上传成功 |

| 界面按官方截图重排 | 删掉主界面底部那排调试按钮（官方没有），收进「设置 → 调试工具」；任务卡改 `暂停/继续 + ⋯ 菜单`；状态文案对齐「同步完成 / 同步失败 / 任务已暂停 / 自动同步中」 | `deliverables/gui-main.png`、`gui-menu.png` |
| 目录选择器 / 版本 / 检查更新 | `/api/fs/list` 列本机目录、`/api/fs/remote` 从清单反推远端目录；设置页显示 `V0.21.0-linux` + 检查更新（如实回"无更新源"） | 向导第 3 步「浏览」可用；`/api/update/check` 返回 `has_update:false` |
| 过滤规则对话框两页签 | 规则设置 / 选择性同步，大小带 KB/MB/GB 单位下拉；任务卡 ⋯ 里可改单任务规则 | `deliverables/gui-rules.png`；`/api/tasks/update {rules}` 落盘 |
| **空目录同步** | 发现 `/sync/gendir` 就是 mkdir（幂等，GET/POST 都 200）；`sync_plan` 收集本地目录（浅的在前），state 新增 `dirs` 记账避免重复建 | 计划 `[mkdir empty, mkdir 中文目录, mkdir empty/sub, upload a.txt]` 全 200；第二轮 `[]` |
| 后端校验强度（如实） | 上传只看状态码、不回读；续传是字节级校验；下载原子落地但不比对远端 md5；限速是传输前一次性 sleep（非逐块） | docs/97 §113.3 有逐环节表；`push()` 才逐文件回读 |

| 结构拆分 | `sync_engine.py` 588 -> 323 行 + 新 `sync_core.py` 490 行（内核/CLI 分层，facade 保持旧导入）；`Data` -> `Session`（保留别名） | `E.sync_plan is C.sync_plan`；CLI/事件/GUI 回归全过 |

**保留未改（有理由）**：`EventClient.watch()` 不是死代码——`ws_events.py` 的 CLI 入口在用它；
`EventClient` 命名与 `sync_engine.py` 的模块拆分（扫描/计划/执行/CLI/事件循环同文件）属于结构性重构，
不在本次整改清单内，留待后续。

## 现在能做什么

| 能力 | 状态 | 证据 |
|---|---|---|
| 解出 `/sync/*` 全部请求头、动作、状态码、body 格式 | OK | `docs/96`（权威版规范） |
| **自研 Linux 客户端**：`travel` / `get` / `put` | OK VM106 实测 | `tools/fnsync_client.py`、`docs/95` §21/§24 |
| 参考实现（Windows 客户端）端到端同步 | OK | `docs/95` §11、`lab/traces/sniff-20261127-upload.log` |
| **自己发起 WS 握手并协商会话密钥** | OK 实测 | `docs/97` §13/§15，`tools/handshake_client.py` |
| 用自算密钥跑通 travel / gendiff 下载 | OK 实测（byte-identical） | `docs/97` §15.2 |
| x-sign 的 AEAD 层（key / nonce / 明文格式） | OK 全部解出 | `docs/97` §9 |
| x-sign 内层 `sign` 字段 | 未做 未解（HMAC 输入/密钥未知） | `docs/97` §10/§11 |
| 会话密钥提取（备用） | 部分 需实验机 root（37 s） | `tools/fnsync_keygrab.py` |

## 关键结论（协议）

- 鉴权头：`authorization: Bearer base64( nonce[12] ‖ ChaCha20-Poly1305(K, nonce, plaintext) )`
- 明文：`u64be(x-nonce) ‖ 8×00 ‖ u64be(x-tm) ‖ base64(路径)`
- 路径一律 base64：`x-watch-root` / `x-file`
- 下载：`POST /sync/gendiff` → **409 + `x-result: nodiff`**，body 就是整文件
- 上传：`GET /sync/upload`（body=内容）→ `POST /sync/gensign`（12 B 头 ‖ md5 ‖ u32le 长度）→ `POST /sync/genapply`（body=**原始内容**，`x-need-rsync: false`）
- 服务端错误码就是探针：`missing x-sign` → `nonce not eq` → `tm not eq` → `Decryption failed` → `no ecdh context`

## 未完成

| 卡点 | 说明 |
|---|---|
| x-sign 内层 `sign` | 形态已定：`hex(sha256(输入))`；两个编译期常量已还原（30B/26B）；输入由请求结构体 `+0x30/+0x38` 处切片提供，调用链已追到 `FUN_140665cc0 → FUN_1406de080 → FUN_140ab0080`。已排除：secret/token/long_token/si/nas_id 的各种 KDF、30B/26B 常量、sid、connid、x-client（b64 与原始字节）、path、完整 URL、protobuf/JSON/BE-LE 二进制编码、Debug/hex 表示形式，共 10 万+ 组合（3 样本交叉验证）。复现脚本：`tools/sign_search.py` |
| x-sign 复用限制 | 服务端对 nonce 有重放判定，同一条 x-sign 只能用一次（900 s 内），故必须"抢跑" |
| 副作用 | `user.login` 会轮换账号 secret，导致 Windows 客户端进入 `状态异常`；重开客户端即可恢复 |

## 工具

| 脚本 | 用途 |
|---|---|
| `tools/fnsync_client.py` | 自研客户端：`travel` / `get` / `put` |
| `tools/fnsync_keygrab.py` | 从 sync_server 进程内存取当前会话密钥（约 37 s） |
| `tools/ws_probe.py` | 手搓 WebSocket 客户端（握手实验） |
| `tools/handshake_client.py` | 自研 X25519 握手（解服务端公钥 → 算会话密钥） |
| `tools/mitm5667.py` / `mitm_setup.sh` / `mitm_teardown.sh` | 5667 TLS 中间人抓明文握手（用完必须撤） |
| `tools/keyscan.c` / `tools/hmac_hunt.c` / `tools/strscan.c` | 内存里搜对称密钥 / HMAC key / 密钥形态串（自带 ChaCha20-Poly1305、SHA-256、HMAC 校验器，含 RFC 自检） |
| `tools/sign_oracle.py` | 用服务端报错阶梯做 x-sign 判定器 |
| `tools/sign_search.py` | `sign` 离线穷举器（从 MITM 日志解样本，多样本交叉验证） |
| `tools/pe_xref_fast.py` | PE 内 RIP-relative 引用秒级定位（对比 capstone 全量反汇编快 3 个数量级） |
| `tools/pcap_http.py` | 无依赖 pcap → HTTP 解析 |
| `tools/proto_scan.py` | 从 Go/Rust 二进制 carve `.proto` |
| `tools/index_vs_local.py` | NAS 索引 vs 本地目录三方差分 |

## 快速上手

```bash
# 0) 新版：自研握手，不需要 keygrab（在 fnOS 实验机上）
sudo sh /tmp/run8.sh        # MITM + 抢跑握手 + travel + gendiff 一键跑通

# 旧路径（备用）：从进程内存取会话密钥
export K=$(python3 tools/fnsync_keygrab.py --log /tmp/sniff8.log | sed -n 's/^K=//p')

# 2) 拉清单
python3 tools/fnsync_client.py --token <x-user-token> --connid <cid> travel

# 3) 下载
python3 tools/fnsync_client.py --token <x-user-token> --connid <cid> get /vol1/1000/SyncLab/fromnas.txt out.txt

# 4) 上传
python3 tools/fnsync_client.py --token <x-user-token> --connid <cid> put local.txt /vol1/1000/SyncLab/fromlinux.txt
```

或直接跑 `./demo.sh`（见下）。

## 证据目录

- `lab/traces/`：抓包（`sniff*.log`）、内存窗口（`win-heap*.bin`、`srvmem*.bin`）、客户端 DB（`client-database.sqlite`）、客户端日志（`client-logs.log`）
- `lab/pcap/`：PVE 侧 tcpdump 原始包
- `docs/95`：25 节逐轮实测记录（含全部**负结论**）
- `docs/96`：协议规范（权威版）

## 交接

完整交接文档见 [`docs/98-交接-飞牛同步逆向.md`](docs/98-交接-飞牛同步逆向.md)：
能力清单、协议速查、**唯一未解点（`sign` 的 key 与输入）**、继续所需的两条路径、
以及踩过的坑（别反复登录 / 中间人收尾 / nohup 存活 / VM110 取文件）。

2026-12-01 末次回归：自研握手 + travel(32 523 B) + gendiff 下载，`cmp` 与 NAS 原文件 **BYTE-IDENTICAL**，
全程未调用 `fnsync_keygrab.py`（`docs/97` §24）。

## sign 攻坚结论（2026-12-01，20 轮预算用尽）

`sign` 的**结构已 100% 确定**（模板、六参数、格式化函数、分隔符，均由 Unicorn 仿真逐项验证）：

```
sign = hex(sha256( a0 "_" a1 "_" a2 "_" a3 "_" a4 "_" a5 ))
a0 = 30B 常量（原文）   a1 = 一个字符串（形态未知）
a2 = u32 nonce          a3 = u128 毫秒时间戳
a4 = hex(sha256(账号级切片))（切片未知）
a5 = 26B 常量（原文）
```

**未完成**：`a1` 形态与 `a4` 切片两个未知量必须同时正确才能命中 sha256 —— 已排除 10 万+ 候选。

**继续的两条路**（详见 `docs/98` 附二）：
1. 修 `tools/emu_sign2.py` 里 `0x142526dc0` 的桩（按 Rust `Result<u128,E>` 布局），跑通后 dump 格式化参数，`a1` 立刻现形；
2. 从服务端 `"failed to verify sign"`（偏移 0xa91d0 / 引用点 0x4141c4、0x4146ce / 函数 0x409900..0x416447）回溯它到底比对了什么。

## 最终状态（2026-12-01，37 轮后）

**目标未达成**：`sign` 的 `a1`（字符串）与 `a4`（64 位十六进制）两个未知量仍未确定。

已确凿：
- x-sign 外层（AEAD、K 绑定 Host、明文模板）OK
- sign 六参数模型与渲染方式（Unicorn 仿真实证）OK
- a3 推导链 `秒*1000 + 纳秒/1e6` OK
- 三处模板使用者全部定性；两个签名构造器在握手时被调用但走 Ok 分支不签名
- 负结论库：10 万+ 候选、61 万条内存串、8424 组二维组合、多种改机方案

继续的两条最优起点见 `docs/98` 附三：QEMU gdb 硬件断点 / Ok-Err 两路 `rdi` 赋值比对。

## 服务端验签攻坚（第 41–50 轮）

完成的确定项：
- 服务端确实复算一次 SHA-256（IV 在 0x82b70），哈希输入 = `x-sessionid`（36 字符 UUID），
  摘要经 gdb 逐字节核对等于 `sha256(sid)`；
- 验签在 `0x409900`（13 KB 主函数），失败点 `0x4141c1`，解析/哈希辅助 `0x4b84f0`，调用点 `0x413d12`；
- 服务端**没有** K30/K26 —— 证明此前"K30_a1_nonce_ts_a4_K26"模板不是 sign 的来源。

仍未解开：`sign` 与 `sha256(sid)` 之间的那层变换。已用**在线预言机**（1.5 秒/次）实测排除 100+ 种构造。

可复用资产：`probe_multi.py`/`probe_grid.py`/`probe_h2..h5.py`（在线预言机）、gdb 断点配方、`srv_fdes.txt`。

## * 目标达成（2026-12-01，第 70 轮）

**sign 算法已完全破解**：

```python
sign = hex( HMAC-SHA256( KEY, f"{PREFIX}_{path}_{nonce}_{ts_ms}_{sha256(x-sessionid).hex()}" ) )
KEY    = b"zF01TfcmzRhmcs3qlzk4zh36nC"
PREFIX = "Fb93ZNftshbftT9143nbFtf8Md"
```

- 证据：服务端 `0x4b9f50` 逐字节比较、`0x4b9827` ipad 块、`0x4b98ae` opad 块、`0x4b9bd9` 消息；
- 离线复算与服务端内存值**逐字相同**；
- 在线 A/B：随机签名被拒，自算签名通过。

**全链路验收（零借用签名）**：
```
自算 sign → 握手(shared) → 登录 ok → travel 32523B → gendiff 24B
MD5 51b74d855e40c9fa530c7f2927269edf ＝ NAS 原文件
```

工具：`tools/sign_hmac.py`、`tools/selfsign_e2e.py`（755）。


---

## 开源准备（2026-12-02）

目标：把这份仓库整理成可以直接推到 GitHub 的状态。

| 项 | 结果 |
|---|---|
| 包化 | `client/*.py` 收进 `fnsync/` 包，内部导入全部相对化；`pip install -e .` 后 `fnsync` 命令可用；wheel 里带 `fnsync/web/index.html` |
| 入口 | `fnsync login/travel/get/serve`；也可以 `python3 -m fnsync ...` |
| 单实例锁 | `fnsync/lockfile.py`（`flock`，`~/.lnxsync/serve.lock`），第二个实例被拒并打印持有者 pid；`--allow-multi` 可绕开 |
| 测试 | `tests/` 48 项，全离线；`pytest` 一条命令跑完 |
| 凭据 | 仓库内真实口令清零（替换成 `<lab-password>` 等占位符）；示例配置只有占位符 |
| 体积 | 入库 107 个文件 / 1.3 MB；`artifacts/`、抓包、sqlite、厂商 JS、旧视频与 PPT 全部 gitignore |
| 文档 | README（中）/ README.en / CONTRIBUTING / SECURITY / CHANGELOG / LICENSE(GPL-3.0) / CI |
| 修掉的真 bug | 锁文件用 `"w"` 打开会截断持有者 pid（`tests/test_lockfile.py` 抓出来的），改 `"a+"` |

推送前清单（手动执行，仓库里不做 git 操作）：

1. `git init && git add -A && git status --short` —— 确认没有 `artifacts/`、`lab/pcap/`、`*.mp4`；
2. `git grep -nI -E '<实验室口令>|<测试账号口令>|BEGIN .*PRIVATE KEY'` —— 应为空；
3. `pytest` 与 `python -m compileall -q fnsync` 通过；
4. 把 `pyproject.toml` / README 里的 `<owner>` 换成真实 GitHub 账号；
5. 确认 LICENSE 是 GPL-3.0，并在 README 声明里保留"非官方"表述；
6. 推上去后看 Actions 三个 Python 版本是否都绿。


## 性能与完善（2026-12-02 第二轮）

| 项 | 结果 | 证据 |
|---|---|---|
| 上传白等 6 秒 | 收响应时傻等 EOF（keep-alive），改成按 `Content-Length` 停 | 8 MiB：6.05s → 0.04s；把超时调 30s 时总耗时就是 30.08s |
| 限速 | 传输前整包 sleep 改成每 64 KiB 配速（上下行都改） | 2048 KB/s → 2.01 MB/s；512 KB/s → 0.50 MB/s |
| 下载续传 | 实测做不到：`gendiff` 对 6 种 Range/offset 变体都回整文件 | docs/97 §114.3 的表 |
| 目录探测 | `gendir` 的 GET 也会建目录，travel 无目录 ⇒ 无信息源 | 只发 GET 后目录出现；`size is None` 条目 0 |
| 选择性同步 | 勾选树（远端前缀反推）+ 手动编辑兜底 | `include_prefixes=[sub1]` → 计划仅 `sub1/**` |
| 日志页 | 搜索 + 200 行翻页 | `1-10 / 10 行`；`q=预演` → 3 行 |
| 绝对导入 | 修 3 处（其中 `import limits` 让上传限速静默失效） | `tests/test_imports.py` AST 扫描 |
| 页面缺函数 | 日志页 3 个函数只有调用没有定义 | `tests/test_page_handlers.py` |
| 测试 | 48 → 60 项 | `pytest` 全绿 |


## 补齐三块 + 并发（2026-12-02 第三轮）

| 项 | 结果 | 证据 |
|---|---|---|
| 局域网发现 | mDNS `_trim._tcp.local`：SRV→5666、TXT→`https=5667;machineId;rev;modelId` | `fnsync discover` 实测回 DEMO-NAS / 1.2.1102 / 0x0A9880 |
| 端口可配 | 登录 5666 / HTTPS 443 / 上传 5667 全部可配，供端口映射与反代 | discovery 拿到的端口直接 connect 成功，travel 200 |
| 公网"切换" | 只做"自定义地址+端口"，官方中继协议未逆 | GUI 连接设置对话框；README 如实写明 |
| 冲突副本命名 | `报告（HOST 的冲突副本 时间）.docx` + 官方忽略正则 | `CONFLICT_RE` 命中；`should_skip` 忽略官方副本 |
| 权限位 | 协议无 mode 字段（远端落地 700）；下载覆盖保留本地权限 | 上传脚本后远端 `stat -c %a` = 700；ACL 走未解的 trimacl |
| 并发传输 | `settings.concurrency` 1-8，上传/下载并行、目录与删除顺序 | 40×200KB：1.06s → 0.31s(4) → 0.21s(8) |
| 测试 | 60 → 70 项 | `pytest` 全绿 |


## 中继与两块硬骨头（2026-12-02 第四轮）

| 项 | 结论 | 证据 |
|---|---|---|
| FN ID 解析 | 通了：签名公式正确，接口活着 | 不带 authx → `code 5000 invalid sign`；带 authx → `code 3000037 Not Found` |
| 中继端到端 | **未验证**（手里没有 FN ID） | 解析只给 host:port；转发行为取决于对端 nginx |
| 中继兜底 | `events=false` → 10s 轮询整轮比对 | `fnsync/auto_sync.py:_poll_loop` |
| 局域网 443 | 其实是 302 跳到 `:5667`（urllib 自动跟跳），不是真 443 代理 | 抓 `/sync/*` 的 302 Location |
| 下载续传 | 做不到 Range；官方用 rsync 块表（gensign） | 十种组合全返回整文件；docs/96 的 body 表 |
| 权限位/ACL | travel 无 mode 字段，ACL 走未解 trimacl | 28 条清单字段统计只有 4 个；`noTrimaclSupport` |
| 测试 | 70 → 79 项 | `pytest` 全绿 |


## 真 FN ID 实测（2026-12-02 第五轮）

| 项 | 结果 | 证据 |
|---|---|---|
| FN ID 解析 | `demo-nas` → `demo-nas.fnos.net:443`（真实 LE 证书） | `fnsync resolve` |
| 公网传输层 | WS 升级 101（登录通道 + 事件通道），X25519 握手成功 | 事件通道还带 `X-Server-Settings: CAEQAA==`（protobuf `{1:1,2:0}`） |
| 公网密码登录 | **被拒** 131072；连续尝试后 131089（限流，已停手） | 局域网同账号登录正常（uid 1000 / 44 字节 token） |
| 局域网 token 打公网 | 401（token 与入口绑定） | `x-trace-id` 有值，请求到了服务端 |
| 另一台 NAS 2FA | `isTwofaEnforced=true`、`isBindTwofaSecret=false`，每次尝试换 secret | 只给 accessToken → 数据面 401 |
| 2FA RPC 名 | `appcgi.tfa.security.v1.me.twofa.bindBeforeVerify/totpVerify/disable` | 从该 NAS 的 Web bundle 挖出；传输层未定位 |
| 客户端能力 | `fnsync/totp.py` + `TwofaRequired` + `/api/connect` 返回 2FA 信息 | 88 项测试全绿 |
