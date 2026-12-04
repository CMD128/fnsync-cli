# 变更记录

## 0.26.0

**新增**

- `fnsync demo`：完全离线的自检，30 秒看完整条链路的“可验算部分”——
  x-sign 封包与解包闭环、续传校验值、过滤规则命中、冲突副本命名、两步验证码、mDNS 报文解析。
  目的是让第一次 clone 的人不用先找 NAS。
- `docs/README.md`：按“你想知道什么”排的文档索引（14 篇笔记原来只有编号，路人不知道从哪进）。
- `fnsync discover` 扫不到设备时给出可执行的原因清单（二层网段 / mDNS 未开 / 容器无组播）。

**修正**

- `demo` 的向下试探示例取了 offset≤窗口 的位置，永远打印空列表，改成 12288。

**测试**

- 93 项：demo 输出必须包含六段、样例 mDNS 报文可解析、`fnsync demo` 走真实入口。

## 0.25.1

**修复**

- 续传判定加"稳定值"约束：断连后服务端还会把缓冲区落盘，第一次读到的 `x-offset`
  可能比真实 temp 小、尾巴 md5 又恰好对得上，照着续会被判 `invalid resume`。
  现在要求**连续两次读到同一个 offset** 才认，轮询次数 3 → 6。
- `apply_remote_rename` 兼容 bytes：WS 事件里的路径是 `bytes`，
  原样传进 `startswith(str)` 会抛 `startswith first arg must be bytes`，
  现在统一先解码成 `str`（NAS 端改名跟随因此不再报错）。

## 0.25.0

**新增**

- `fnsync/totp.py`：RFC 6238 动态码（纯标准库，官方测试向量全过），配合
  `fnsync.core.TwofaRequired` 把"账号开了两步验证"这件事从"登录失败"变成可处理的状态。
  `/api/connect` 会返回 `twofa: true` + `secret` + `otpauth`。

**实测（FN ID 与公网入口）**

- `fnsync resolve demo-nas` → `demo-nas.fnos.net:443`（真实 Let's Encrypt 证书）。
- 公网 443 上：`/websocket?type=main` 与 `/sync/event/register` 都返回 **101**，
  X25519 握手能完成（拿到 32 字节会话密钥），事件通道响应带
  `X-Server-Settings: CAEQAA==`（protobuf `{1:1, 2:0}`）。
- 但**密码登录在公网入口被拒**（131072，与密码错误同码；连续尝试后变 131089，疑似限流）。
  官方客户端在 WAN 侧走的是浏览器 OAuth（二进制里有 `open_oauth_window` /
  `check_oauth_security_code`），这条没解。
- 另一台 NAS（DEMO-NAS，Tailscale `100.64.0.10`，SSH 22）登录返回
  `isTwofaEnforced: true, isBindTwofaSecret: false` + 一次性 TOTP secret + `accessToken`；
  只用 `accessToken` 打数据面 → 401。**每次尝试都会换一个新 secret**，所以绑定必须在同一次里完成。
- 从该 NAS 的 Web 包里挖到 2FA 的 RPC 名：
  `appcgi.tfa.security.v1.me.twofa.bindBeforeVerify` / `.totpVerify` / `.disable`，
  以及 `appcgi.tfa.security.v1.twofa.getConfig/enable/disable`。传输层（URL/载荷）还没定位。

**测试**

- 79 → 88 项：TOTP 六组官方向量、窗口切换、otpauth 解析、base32 补位。

## 0.24.0

**新增**

- **FN ID 中继解析**（`fnsync/fnid.py`）：公开接口 `POST https://fnos.net/api/v1/fn/con`，
  `authx` 签名为 `md5(PREFIX_path_nonce_ts_md5(body)_API_KEY)`。实测签名被接受
  （错误码从 5000 invalid sign 变成 3000037 Not Found），说明公式正确。
  CLI `fnsync resolve <fnid>` / `--fnid`，GUI 连接设置新增「FN ID（公网中继）」模式。
- **中继下的轮询兜底**：`events: false` 时自动同步走整轮比对（默认 10s），不再死磕 WS 重连。

**查清但做不到（有具体证据）**

- 下载没有 Range：`x-content-offset` / `x-content-len` / `Range` 十种组合全部返回整文件；
  官方的"断点"其实是 **rsync 块表**（gendiff 200 + `x-need-rsync: true` + gensign 的
  `md5(16B)‖u32le(长度)`），实现量级远大于续传，本轮不做假续传。
- 权限位/ACL：travel 清单只有 `path/size/mtime/ctime`，没有 mode；ACL 走厂商 trimacl
  （`error.noTrimaclSupport`），格式未解。只能保留本地权限位。

**测试**

- 70 → 79 项：FN ID 签名公式、错误码映射（5000/3000037）、多域名回退、请求头形状、
  `--fnid` 时 connect 的端口归一化。

## 0.23.0

**新增**

- **局域网设备发现**（mDNS/DNS-SD，无第三方依赖）：实测 NAS 广播 `_trim._tcp.local`，
  SRV 给出登录端口 5666、TXT 给出 `https=5667` / `machineId` / `rev` / `modelId`。
  新增 `fnsync discover`、`/api/discover`，GUI「编辑 → 扫描局域网」一键填地址。
- **连接方式可配**：`login_port` / `http_port` / `data_port` 三个端口进配置，
  支持自定义地址（端口映射 / 反向代理 / 公网）。连接设置落盘后重启生效。
- **并发传输**：上传/下载按 `settings.concurrency`（1-8，默认 4）并行，目录与删除保持顺序。
  40 个 200 KB 文件：串行 1.06s → 4 并发 0.31s → 8 并发 0.21s。
- 设置页加「并发数」；连接设置对话框（含扫描结果、端口、模式）。

**修正**

- **冲突副本命名对齐官方**：改成 `报告（DESKTOP 的冲突副本 2026-12-02 15-30-00）.docx`，
  并且照抄官方的忽略正则（`冲突副本|Conflicted Copy|の競合コピー|.crdownload`）过滤这类文件——
  以前叫 `name.conflict-host-ts.ext`，官方的忽略规则不认，会把副本再同步回来。
- **下载保留本地权限位**：远端不携带 mode（协议没有这个字段，ACL 走未解的 trimacl），
  但覆盖已有文件时不再把 0755 变 0644。
- `upload()` 的 `note` 参数被内部同名变量覆盖（并发时 `str.clear()` 崩），改成 `_sink`。

**测试**

- 60 → 70 项：mDNS 报文解析（名字压缩、分号 TXT）、连接配置优先级、端口、并发钳制、
  冲突命名与忽略规则。

**查清但做不到**

- 权限位 / ACL 不同步：上传后远端是服务端默认 700，协议没有 mode 字段；
  `error.noTrimaclSupport` 说明 ACL 走 trimacl，格式未解。

## 0.22.0

**性能**

- **上传每次白等 6 秒**：读响应时傻等 EOF（连接是 keep-alive，服务端不关），
  8 MiB 文件实测 6.05s 里只有 0.04s 在传。改成读到 `Content-Length` 就停，同一文件降到 0.04s。
- **限速改成逐块配速**：原来在传输前按整文件大小 sleep 一次（先卡住再突发），
  现在每 64 KiB 配速。实测 2048 KB/s → 2.01 MB/s、512 KB/s → 0.50 MB/s。

**新增**

- 选择性同步改成**勾选树**（目录从远端清单反推），保留「手动编辑」前缀文本兜底；
  实测 `include_prefixes=[sub1]` 时计划只出 `sub1/` 下的文件。
- 同步日志支持**搜索 + 分页**（`/api/logs` 增加 `q` / `offset` / `limit`，返回 `total` / `has_more`）。

**查清但做不到（有证据）**

- 下载续传不可行：`gendiff` 对 `Range` / `x-offset` / `x-start` / `x-range` / `x-diff-offset`
  以及 GET 全部返回整文件（8 MiB 逐字节相同），服务端没有分块下载语义。
- 远端空目录反向同步 / 目录删除传播不可行：travel 清单只有文件（`size is None` 条目为 0），
  而 `GET /sync/gendir` 也会**创建**目录（不是只读探测），没有"目录是否存在"的查询手段。

**修复**

- 包内 3 处绝对导入（`import sync_core` / `import limits` / `import tray`），
  装成包后函数内会 ModuleNotFoundError（其中 `import limits` 让上传限速静默失效）。
- 日志页的 `loadLog/logSearch/logPage` 只有调用没有定义（点一下才 ReferenceError）。

**测试**

- 48 → 60 项：新增限速配速、导入纪律（AST 扫绝对导入）、页面处理器存在性、版本一致性。

## 0.21.0

第一个准备开源的版本。相对内部迭代的主要变化：

**协议**

- 破解续传校验：`resume_checksum = md5(已上传前缀最后 4096 字节)`，服务端通过 `GET /sync/upload`
  的 `x-offset` / `x-diffmd5` 给出；上传真正支持字节级断点续传。
- 定位 `/sync/gendir` 即 mkdir，空目录可同步。
- 摸清三条边界：`offset=0` 时带 `x-checksum` 服务端照收；**rewind 不被接受**（`x-offset` 小于 temp
  长度直接断连）；chunked body 中途 EOF 后 temp 会保留。

**修复**

- 与官方客户端共用 `connid` 会互踢会话、之后全 494；改为每机持久化 `connid`。
- `sync_plan` 只比文件大小，同尺寸改名内容漏同步；改为大小 + mtime。
- `tasks.update()` 白名单漏字段导致开关不落盘。
- 单实例锁用 `"w"` 打开会把持有者 pid 截断（测试抓出来的）；改用 `"a+"`。

**新增**

- `progress.py`：同步进度表，GUI 进度条与续传标记。
- 按需同步：远端文件列表 + 单文件/整目录拉取。
- 目录浏览器（本机 `/api/fs/list`、远端 `/api/fs/remote`）。
- 单实例锁、`--allow-multi`、CI、pytest 套件（48 项，不联网）。
- 包化：`fnsync` 可 `pip install`，入口命令 `fnsync`。

**界面**

- 按官方截图重排：去掉主界面底部的调试按钮条，收进「设置 → 调试工具」；任务卡改 `暂停/继续 + ⋯`
  菜单；状态文案对齐官方；过滤规则改成两个页签 + 单位下拉；设置页加版本与检查更新。
- 过滤器、向导、日志页与官方布局对齐；新增目录选择器。

**文档**

- `docs/97` 增补 §113/§114：续传边界、界面复刻、空目录、逐环节校验强度表。
- `docs/99` 的差距表按实际状态重写。
