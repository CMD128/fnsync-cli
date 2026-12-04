# fnsync-cli

飞牛同步（fnOS Sync）的**非官方 Linux 客户端**。自己算 `x-sign`、自己握手、自己做字节级断点续传，不依赖 Windows 客户端，也不需要浏览器插件。

![主界面](deliverables/gui-main.png)

> 官方只提供 Windows / macOS 客户端。这个项目把它的数据面协议（登录、`x-sign`、X25519 握手、`travel`/`gendiff`/`genapply`、WS 事件通道）在黑盒条件下分析出来，然后用 Python + 一个本地 Web 界面重写了一份 Linux 实现。

---

## 声明（请先读这一段）

- **非官方**：与飞牛（fnOS）官方无任何关联，未获授权、未获背书。
- **协议来源**：所有协议细节来自对官方 Windows 客户端 `fn-sync_0.2.3` 与 NAS 侧 `sync_server` 的黑盒观察（抓包、日志、字符串、行为差分）。仓库里不含厂商二进制，`artifacts/` 已被 `.gitignore` 排除。
- **用途**：互操作性研究与自己设备的自用客户端。请只在**你自己的 NAS 和账号**上使用。
- **风险**：客户端使用官方客户端的鉴权常量，服务端升级可能随时失效；由此产生的数据风险由使用者承担。
- **许可**：代码以 GPL-3.0-or-later 发布，见 [LICENSE](LICENSE)。

---

## 能做什么

| 能力 | 状态 | 说明 |
|---|---|---|
| 登录 + 自算 `x-sign` | 已验证 | 不依赖官方客户端；`ChaCha20-Poly1305` 封装的 `nonce/timestamp/sign` |
| X25519 握手 + 会话密钥 | 已验证 | `wss://NAS:5667/sync/event/register` |
| 拉清单（`travel`） | 已验证 | 清单解密后得到全量文件树 |
| 下载（`gendiff`） | 已验证 | 整文件下载，`.lnxpart` 原子落地 |
| 上传（`genapply`） | 已验证 | chunked body，带 `x-offset`/`x-fmtime`/`x-version` |
| **字节级断点续传** | 已验证 | 算法是 `md5(已上传前缀最后 4096 字节)`；中断后自动问 offset 并续 |
| 建目录（`gendir`） | 已验证 | 空目录也能同步（清单里没有目录，靠本地记账避免重复建） |
| 删除（`delete`） | 已验证 | 带删除闸：超过 5 个或 20% 直接拒绝 |
| WS 事件通道 | 已验证 | `AddWatch` + `NasEvent`（Create/Modify/Remove/Rename），断线指数退避重连 |
| 双向 / 仅上传 / 仅下载 | 已验证 | 计划按模式生成，冲突另存副本 |
| 过滤规则 | 已验证 | 大小区间、点前缀、扩展名、目录前缀白/黑名单 |
| 按需同步 | 已验证 | 不起后台线程，从 GUI 挑文件或整目录拉取 |
| 进度显示 | 已验证 | 上传逐块回调，GUI 进度条 + 续传标记 |
| **局域网发现** | 已验证 | mDNS `_trim._tcp`：地址 / 登录端口 / 数据端口 / machineId / 型号一把拿全 |
| **端口可配（公网入口）** | 已验证 | 登录 / HTTPS / 上传三个端口都能改，指向自建端口映射或反代 |
| **并发传输** | 已验证 | `settings.concurrency` 1-8（默认 4）；40 个小文件 1.06s → 0.21s |
| 冲突副本 | 已验证 | 命名对齐官方并沿用其忽略正则，避免两边互相传播 |
| **FN ID 中继解析** | 接口已验证 | `fnos.net/api/v1/fn/con` 签名公式实测通过；端到端待真实 FN ID |
| 限速 / 日志保留 / 开机自启 / 托盘 | 部分 | 限速是传输前一次性 sleep（非逐块）；托盘依赖 `pystray`（可选） |

## 还不能做什么

- 上传后**不回读**校验（只认状态码）；下载不比对远端 md5
- 下载**没有**断点续传（服务端只有整文件 `gendiff`）
- 权限位 / ACL / 符号链接 / 硬链接不同步（覆盖下载时会保留本地原有权限位；ACL 走厂商的 trimacl，未解）
- 目录删除不传播；远端空目录拉不回来
- 大目录按需拉取是一个文件一次 `gendiff`，没有批量清单下载
- 选择性同步是"目录前缀"文本，不是官方那种勾选树
- 中继只做到"解析地址"：能不能过取决于对端 nginx 是否转发 `/sync/*`，没有 FN ID 验不了；
  中继下 `events: false` 会自动退化成轮询
- 下载没有断点续传：官方用的是 rsync 块表（`x-need-rsync` + gensign），还没实现

---

## 快速开始

需要 Python ≥ 3.10、Linux、以及一台可访问的 fnOS NAS（`5666` 登录端口、`5667` 数据/事件端口可达）。

```bash
# 0) 还没有 NAS？先跑离线自检，30 秒看到它在算什么
pipx run --spec git+https://github.com/CMD128/fnsync-cli fnsync demo
```

```bash
# 1) 安装（推荐 pipx，隔离环境 + 命令行入口）
pipx install git+https://github.com/CMD128/fnsync-cli-cli

# 或者本地开发安装
git clone https://github.com/CMD128/fnsync-cli && cd fnsync-cli
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

```bash
# 2) 找设备 + 配置
fnsync discover              # 扫局域网（mDNS），拿到地址与端口
cp config.example.json config.json
$EDITOR config.json          # host / user / password / root[/ login_port / http_port / data_port]

# 3) 图形界面
fnsync serve --config config.json
# 浏览器打开 http://127.0.0.1:8787/

# 4) 命令行
fnsync login  --config config.json
fnsync travel --config config.json -o manifest.bin
fnsync get /vol1/1000/SyncLab/a.txt --config config.json -o a.txt
```

也可以直接 `python3 -m fnsync serve ...`，不需要安装。

`config.example.json`：

```json
{
  "host": "192.168.1.10",
  "user": "cmd128",
  "password": "你的密码",
  "root": "/vol1/1000/SyncLab",
  "nas_name": "DEMO-NAS",
  "local": "~/SyncLab"
}
```

`connid` 不写就自动生成，并持久化到 `~/.lnxsync/client.json`。

> **务必不要**把 `connid` 设成官方客户端正在用的值。服务端用 `connid` 标识"客户端实例"，
> 两端撞上会互相 replace 掉对方会话，表现为之后每个请求都返回 `494
> decrypt_http_header_u8: Decryption failed`。这个坑我们踩过，已写进 docs/97 §112.8。

## 图形界面

本地 Web 界面按官方客户端截图重排：左侧三项导航 + 左下「创建同步任务」，主区任务卡（暂停/继续 + `⋯` 菜单），设置页含自启、日志保留、限速、导出日志，另有一个折叠的「调试工具」。

| | |
|---|---|
| ![菜单](deliverables/gui-menu.png) | ![设置](deliverables/gui-settings.png) |
| ![向导](deliverables/gui-wizard.png) | ![过滤规则](deliverables/gui-rules.png) |

![进度](deliverables/gui-progress.png)

## 目录结构

```
fnsync/                  Python 包（pip 安装的就是它）
  sign.py                鉴权原语唯一来源：SIGN_KEY / AEAD_KEY / x-sign / 续传校验
  core.py                登录、X25519 握手、数据面 HTTP
  ws_events.py           /sync/event/register 事件通道
  sync_core.py           同步内核：扫描、计划、执行、删除闸、断点队列、目录创建
  sync_engine.py         事件循环 + CLI 层
  auto_sync.py           每任务一个守护线程
  progress.py            进程内进度表
  tasks.py / limits.py / autostart.py / tray.py / lockfile.py
  webui.py + web/        本地 Web 界面
  travel_parse.py        清单解密与解析
  fsbrowse.py            目录浏览器
docs/                    协议与逆向下沉笔记（编号即阅读顺序）
lab/                     实验素材：续传样本、离线回归、端到端脚本
tools/                   逆向期间用的小工具（抓包解析、签名对照、TCP 定点中断等）
tests/                   pytest 套件（不联网）
```

## 文档

**不知道从哪读？先看 [docs/README.md](docs/README.md)（按"你想知道什么"排的索引）。**

| 文件 | 内容 |
|---|---|
| [docs/96-协议规范.md](docs/96-协议规范.md) | 协议权威版：请求头、动作、状态码、body |
| [docs/97-握手与x-sign.md](docs/97-握手与x-sign.md) | 握手过程与 `x-sign` 的完整推导（含失败路径） |
| [docs/90-数据面协议-从sync_server提取.md](docs/90-数据面协议-从sync_server提取.md) | 从服务端二进制里挖数据面 |
| [docs/60-数据模型-sqlite索引.md](docs/60-数据模型-sqlite索引.md) | 本地索引库结构 |
| [docs/99-官方客户端功能调研.md](docs/99-官方客户端功能调研.md) | 界面/功能清单与差距 |
| [STATUS.md](STATUS.md) | 逐轮工程日志（含每次验证的证据） |

## 测试

```bash
pytest                       # 93 项，不联网
fnsync demo                  # 离线自检（x-sign / 续传 / 过滤 / 冲突 / 2FA / mDNS）
```

离线的部分覆盖：续传算法样本、`x-sign` 封装/解封、过滤器矩阵、状态文件与目录记账、进度表、任务与设置、目录浏览器、单实例锁、本地 Web 接口。

需要真机的部分（会连你自己的 NAS，自己起停，别指向生产环境）：

```bash
python3 lab/oracle/test_resume.py     # 续传样本回归
python3 lab/oracle/e2e_resume.py --host <NAS> --user <u> --password '<pw>' --proxy <NAS>:15700
```

端到端续传要配合定点中断：把 `tools/tcpcut.py` 放到 NAS 上跑，再让客户端的上传走中继，脚本会验证"中断 → 自己续上 → 落地字节一致"。

## 安全

- 仓库里不含任何真实口令；示例配置是占位符。发现泄漏请按 [SECURITY.md](SECURITY.md) 报告。
- 握手与 `x-sign` 依赖官方客户端的常量，**这不是"加密"，只是协议**：别用它来保护敏感数据。
- 建议给自己单独建一个 NAS 账号，并把同步根限制在一个目录里。

## 贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。协议相关的新发现请附上可复现的日志/抓包片段，别只写结论。

## 许可

GPL-3.0-or-later。[LICENSE](LICENSE)。

---

[English summary](README.en.md)
