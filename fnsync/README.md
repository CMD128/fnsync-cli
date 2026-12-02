# fnsync 包

想了解怎么用，看仓库根目录的 [README.md](../README.md)。

这里只放实现，模块分工：

| 模块 | 职责 |
|---|---|
| `sign.py` | 鉴权原语唯一来源：`SIGN_KEY` / `AEAD_KEY` / `x-sign` / 续传校验 |
| `core.py` | 登录、X25519 握手、数据面 HTTP（travel / gendiff / genapply / upload / gendir / delete） |
| `ws_events.py` | `/sync/event/register` 事件通道（AddWatch + NasEvent） |
| `sync_core.py` | 同步内核：扫描、计划、执行、删除闸、断点队列、目录创建 |
| `sync_engine.py` | 事件循环 + CLI 层（re-export 内核） |
| `auto_sync.py` | 每个任务一个守护线程（GUI「自动同步」的后端） |
| `progress.py` | 进程内进度表（GUI 进度条读它） |
| `tasks.py` / `limits.py` / `autostart.py` / `tray.py` | 任务与设置、限速与日志裁剪、开机自启、托盘 |
| `webui.py` + `web/index.html` | 本地 Web 界面（与官方客户端同款布局） |
| `travel_parse.py` | travel 清单解密与解析 |
| `fsbrowse.py` | 目录浏览器（本机 + 远端） |
| `lockfile.py` | 单实例锁 |
