# fnOS 实验机 VM106（`DEMO-NAS`）已接管 —— 能力清单

> 2026-11-26 21:44 起，本会话对 PVE 上的 fnOS VM 有 **root 权限 SSH**。
> 这台机器从此是本项目的第一手实验床（真 fnOS、可随意折腾、与生产 NAS 隔离）。

## 1. 访问方式

| 项 | 值 |
|---|---|
| 主机名 | `DEMO-NAS` |
| 地址 | `192.168.1.10`（PVE VMID 106，`vmbr0`，MAC `AA:BB:CC:00:11:22`） |
| 系统 | fnOS `1.2.1102`，内核 `6.18.18.c1186-trim` |
| SSH | `22` 开放，账号 `cmd128`（uid 1000，组 `Administrators`） |
| sudo | OK `printf '%s\n' '<pw>' \| sudo -S -p '' …` 直接拿到 root |
| 其他端口 | 80/443（nginx）、445/139（smb）、3702（wsdd）、9200/18090/18100/18443（docker 代理） |

```bash
sshpass -p 'XXXX' ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no cmd128@192.168.1.10
```

## 2. 装了什么 / 没装什么

- **没有 `trim.sync_server`（飞牛同步）**。系统应用装在 `/usr/local/apps/@appcenter/<app>/`，
  目前只有 `trim.docs`。
- nginx 里**有** `conf.d/trim_sync.conf` 模板（指向
  `/usr/local/apps/@appcenter/trim.sync_server/ui/static/dist/`）——说明这是随系统预置的配置模板，
  不代表已安装。
- `/usr/trim/bin/` 102 个系统二进制（`filestor_service`、`finder_service`、`network_service`、
  `trim_app_center`(108 MB, stripped) …），**没有 sync_server**。
- 全盘 `find / -name "*sync_server*"` → 空。

## 3. 控制面架构（这张表是本次最大收获）

`/usr/trim/etc/rpc_broker.conf` —— 全部系统服务都是 **RPC over Unix domain socket**：

| 服务 ID | 名称 | socket | 版本 |
|---|---|---|---|
| `com.trim.filestor` | File Storage Service | `/run/trim_app_cgi/filestor` | 0.2.12 |
| `com.trim.finder` | Finder Service | `/run/trim_app_cgi/finder` | 0.8.0 |
| `com.trim.share` | Share File Service | `/run/trim_app_cgi/share` | 2.0.0 |
| `com.trim.sysinfo` | System Info Provider | `/run/trim_app_cgi/sysinfo` | 0.3.32 |
| `com.trim.usersrv` | User Service | `/run/trim_app_cgi/usersrv` | 0.3.12 |
| `com.trim.network` | network manager | `/run/trim_app_cgi/network` | 0.2.1 |
| `com.trim.resmon` | resource monitor | `/run/trim_app_cgi/resmon` | 0.8.61 |
| `com.trim.sysrestore` | System Restore | `/run/trim_app_cgi/sysrestore` | 0.2.14 |
| `com.trim.security` | security service | `/run/trim_app_cgi/security` | 0.1.0 |
| `com.trim.extdev` / `mountmgr` / `imagesrv` / `ipblocker` / `sysdiag` / `eventlogger` / `tfa` / `opengw` / `trim` / `main` | … | … | … |

→ 客户端发的 `{req:"file.ls"}` / `{req:"stor.getUserStorage"}` 就是被 broker 派给
`filestor` / 对应服务，走 UDS。**这就是控制面的全貌**，19 个服务。

`/usr/trim/etc/appcgi_notoken_whitelist`（免 token 的 RPC 白名单，10 条）：

```
appcgi.sysinfo.getHostName          appcgi.sysinfo.isTrimMachine
appcgi.sysinfo.initHostName         appcgi.sysinfo.getTrimMachineType
appcgi.sysinfo.getHardwareInfo      appcgi.netsvr.network.svr
appcgi.tfa.security.v1.login.totpVerify        appcgi.tfa.security.v1.login.sendEmailCode
appcgi.tfa.security.v1.login.resetPasswordSendEmail  appcgi.tfa.security.v1.login.resetPasswordVerify
```

即：**除登录/主机信息外，所有 RPC 都要 token** —— 这解释了客户端为什么要先
`sendMessageFromTempConn`（拿 token）再 `sendMessageFromConnectionId`。

副本：`notes/vm106/{rpc_broker.conf, whitelist.txt, nginx-confd.txt, trimbin.txt}`

## 4. 这台机器能解锁什么

| 目标 | 怎么用 |
|---|---|
| 装飞牛同步拿 Linux 二进制 | 用 web 后台（admin 口令在手）装 `trim.sync_server` → 从 `/usr/local/apps/@appcenter/trim.sync_server/` 直接取 `sync_server` + 前端资源 |
| 协议抓包（oracle） | 这台 + 一台 Windows（PVE 有 `<windows.iso>`，客户端安装包我们有）→ **两端全在我手上**，`tcpdump` 随便抓 |
| RPC 行为测绘 | 直接在 UDS 上调 `filestor`/`finder`，验 `file.*` 语义，不必猜 |
| 危险实验 | 快照一下随便折腾（PVE 上 `qm snapshot 106`） |

## 5. 已验证的坏消息

`iso.liveupdate.fnnas.com` 从**这台 VM** 访问同样 **403** → 封禁是按校园出口 IP，不是按机器。
所以"用 VM 绕开 CDN 封禁"这条路不通；要么走 web 后台让 app center 自己下（它的下载源可能是别的 host），
要么换出口。

## 6. 安全提醒

这台 VM 现在 22 端口对外开放、`cmd128` 是 Administrators 组且口令可 sudo。
它只在 `192.168.1.0/24` 内可达（未接 Tailscale？需确认），但**建议**：
- 实验结束后关掉 SSH，或改成密钥登录；
- 该口令与生产 NAS 的 admin 口令**不是同一个**（生产 NAS 我用 OAuth，没有明文口令）。

## 7. 事故：应用商店「加载失败」是我弄坏的（已修复）

**现象**（2026-11-26 23:25 截图）：应用中心页面显示「加载失败」，nginx 日志：

```
connect() to unix:/var/run/com.trim.app.center.web.sock failed
(111: Connection refused) while connecting to upstream … /app-center/v1/app/list
```

**真因**：`trim_app_center.service` 明明 active（PID 2160 在跑，`ss -lxp` 也能看到
它在 `com.trim.app.center.web.sock` 上 LISTEN），但那个 LISTEN 挂在**已被 unlink 的 inode** 上
（fd 20 → inode 29866），而磁盘上的 socket 文件是**另一个 inode**（14811，mtime 21:42）——
路径指向一个没人监听的 inode，于是每次 connect 都 ECONNREFUSED。

**是我造成的**：21:42 我在查这个二进制时跑了 `sudo /usr/trim/bin/trim_app_center`
（以及 `--help`）。它本身就是那个 daemon，直接运行会 **unlink + 重新 bind** 同一路径的 socket，
60 秒后被 timeout 杀掉 → 留下一个死 socket 文件，而真正的 daemon 的监听器变成了孤儿。

**修复**：`systemctl restart trim_app_center`

```
重启前: socket inode 14811 ≠ LISTEN inode 29866   → 502 / ECONNREFUSED
重启后: socket inode 33502 = LISTEN inode 33502 (pid 264403) → 接口返回 401（正常，需登录态）
```

**教训（写进本项目规矩）**：`/usr/trim/bin/` 下的东西**一律先 `systemctl cat` / `--help` 也要小心**，
不要直接执行；要看它的接口就 `strings`，要看行为就 `journalctl`。
