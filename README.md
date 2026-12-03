# vpnd-panel

单用户 VLESS + REALITY + Vision 管理面板，目标环境 Ubuntu 24.04 / Python 3.12。

功能：

- 自动下载并校验 Xray 核心（SHA-256），已有可用版本不自动升级。
- 枚举本机公网地址，过滤私网、回环、容器和临时 IPv6，按启用项生成链接。
- IPv4 / IPv6 / 多 IP 链接、二维码、v2rayN 与 Clash 订阅。
- 入站流量累计（Xray Stats API）与接入 IP 记录（访问日志）：来源 IP、连接次数、首次/最近使用时间。
- 受控修改 SNI/端口：校验 → 备份 → 原子替换 → 重启 → 健康检查 → 失败回滚。
- 单文件 JSON 状态（`state.json`），无数据库、无审计和变更历史页面。
- 运行时零数据库依赖：设置、IP 清单、出口状态都在一个文件里，备份就是复制它。
- 面板通过 HTTPS 直接访问（自签名证书，默认端口 18443）；每次启动检查证书，缺失、临期或公网 IP 变化时自动重新生成；手动检测 IP 时也会检查并热加载新证书，无需重启面板。
- 首次初始化密码必须使用 `deploy/start.sh` 打印的一次性链接，设置成功后链接立即失效。
- 线路分流（「分流」页）：可保存多条 vless 链接（tcp 或 ws，tls 或无加密），在列表里点「选择」决定当前上游；分流地址（域名、IP 或网段）命中的目标经当前上游出站，其余仍直连。「关闭分流」让所有流量直连而不删除任何设置，可随时「开启分流」恢复；打开「全局分流」后，所有流量都经当前上游出站。服务端生效，客户端无需改动。

## 前置条件

- Ubuntu 24.04，root 权限（`start.sh` 会在非 root 时通过 sudo 重新执行）。
- 服务器可出网访问 `github.com` / `api.github.com`（首次启动下载 Xray）。
- 缺少 `python3-venv` / `curl` 时，`start.sh` 会自动通过 apt 安装；也可以提前手动安装：

```bash
apt update
apt install -y python3.12-venv curl
```

- 防火墙放行代理端口、面板端口和 SSH 端口（示例 SSH 为 6533）：

```bash
ufw allow 443/tcp
ufw allow 18443/tcp
ufw allow 6533/tcp
ufw enable
```

云厂商安全组也需要同步放行。面板现在直接对公网提供 HTTPS，如果管理端出口 IP 固定，建议在安全组把 18443 限制到该 IP，减少暴露面。

## 部署（一条命令）

把整个项目目录上传到服务器，在项目目录执行：

```bash
sudo bash start.sh
```

`start.sh` 会自动完成：

1. 缺失时安装 `python3-venv`、`curl`；
2. 首次运行或源码变化时执行 bootstrap（创建 `vpnd` 用户、复制到 `/opt/vpnd`、建 venv、安装 systemd 和 sudoers）；
3. 启动 Xray 与面板、做 HTTPS 健康检查，并打印面板地址和一次性初始化链接。

之后再次运行只会增量重建并重启；强制全量重装用 `sudo bash start.sh --rebuild`。如果上传时保留了可执行位，也可以直接 `sudo ./start.sh`。

一键停止：在项目目录执行 `sudo bash stop.sh`（停止 Xray 与面板，保留开机自启；`--disable` 同时取消自启）。

如果项目是从 Windows 拷贝到服务器，先转换行尾，否则脚本会报 `bad interpreter`：

```bash
sed -i 's/\r$//' start.sh deploy/*.sh deploy/*.service
```

客户端兼容性：REALITY 需要 Xray/sing-box 系内核。v2rayN 6.x（Xray 核）、v2rayNG、Nekoray、Clash.Meta/Mihomo、sing-box 均可用；老的 v2ray-core v4/v5 不支持。

默认 `dest` 是 `swcdn.apple.com`（Apple 软件更新 CDN，大流量对它合理）。选择原则：支持 TLS 1.3 和 HTTP/2、从服务器可达、在客户端网络未被封锁，最好与 VPS 同区域/同云商。修改 SNI 前先确认目标站点可达。

## 访问面板

浏览器直接打开：

```
https://<VPS_IP>:18443
```

面板使用启动时自动生成的自签名证书，首次访问浏览器会提示证书不受信任，属正常现象。想消除警告可以在初始化页/登录页点「下载证书」（或通过 SSH 取 `/opt/vpnd/certs/panel.crt`），导入系统信任：

```powershell
# Windows 当前用户，无需管理员
Import-Certificate -FilePath .\vpnd-panel.crt -CertStoreLocation Cert:\CurrentUser\Root
```

不导入证书也可以点「继续访问」：流量仍然加密，但无法防御中间人，所以不要在不可信网络里忽略这个警告。

首次初始化密码**必须**使用 `deploy/start.sh` 打印的一次性链接：

```
https://<VPS_IP>:18443/setup?token=<一次性 token>
```

密码设置成功后 token 立即清空，旧链接失效。如果错过了输出，在服务器上重新执行 `sudo /opt/vpnd/deploy/start.sh` 即可再次打印（密码未设置时）。

> IPv6 访问：面板监听 `0.0.0.0`（仅 IPv4）。需要 IPv6 访问面板时，把服务文件里的 `--host 0.0.0.0` 改为 `--host ::` 并重启。

## 日常操作

```bash
sudo /opt/vpnd/deploy/start.sh
sudo /opt/vpnd/deploy/stop.sh
sudo /opt/vpnd/deploy/restart.sh
sudo /opt/vpnd/deploy/status.sh

journalctl -u vpnd-panel -f
journalctl -u xray -f              # 仅启动阶段输出
tail -f /run/vpnd/xray-error.log   # 运行期日志，最多保留约 30 秒
```

- 手动检测 IP：概览页或 IP 地址页的按钮。检测完成后会顺便核对证书 SAN 与当前 IP，不匹配就自动重签并热加载，页面会提示结果。
- 查看流量和接入 IP：导航「接入」页面。流量每 30 秒通过 Xray Stats API 采样一次；接入记录来自 Xray 访问日志，显示来源 IP、连接次数和首次/最近使用时间。
- 启用/停用某地址：IP 地址页，只影响是否生成链接，不需要重启 Xray。
- 修改 SNI / 端口：设置页，会校验并重启 Xray。
- 轮换 UUID：设置页，会重启 Xray，所有客户端需要重新导入。
- 升级核心（不自动追新）：

```bash
sudo /opt/vpnd/.venv/bin/python -m panel.cli install-core --version 25.0.0
sudo /opt/vpnd/deploy/restart.sh
```

`install-core` 只替换二进制并确保配置存在，不会重启正在运行的 Xray；升级后需要 `restart.sh` 或 `systemctl restart xray`。

## 目录与权限

| 路径 | 说明 |
|---|---|
| `/opt/vpnd/state.json` | 0600，含 UUID、REALITY 私钥、订阅 token、IP 清单与出口状态 |
| `/opt/vpnd/state.json.lock` | 跨进程写锁，0600 |
| `/opt/vpnd/xray.json` | 0600，Xray 配置，由面板写入 |
| `/opt/vpnd/certs/panel.key` | 0600，面板 TLS 私钥 |
| `/opt/vpnd/certs/panel.crt` | 0644，自签名证书（含当前公网地址的 SAN） |
| `/opt/vpnd/usage.json` | 0600，流量累计与访问日志读取位置（接入 IP 表只在内存） |
| `/run/vpnd/xray-access.log` | 0660，tmpfs 临时访问日志，面板读完后立即截断 |
| `/run/vpnd/xray-error.log` | 0660，tmpfs 运行日志，每 30 秒清空一次 |
| `/opt/vpnd/.xray-config-version` | 0600，Xray 配置结构版本，启动时用于自动迁移 |
| `/opt/vpnd/bin/xray` | root 所有，面板不可写 |
| `/opt/vpnd/tmp/` | 核心下载临时目录 |

面板进程以 `vpnd` 用户运行；Xray 以 root 运行。面板单元**不能**设置 `NoNewPrivileges=yes`，否则无法通过 sudo 重启 Xray。应用日志仍写入 journald（`journalctl -u vpnd-panel`），只用于排障，不落业务数据库。

## 开发与测试

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

测试不需要真实 Xray、systemd 或网络：`apply()` 的校验、重启、健康检查均可注入。

## 已知边界

- 多 IP 的入站可达性无法从服务器内部完全验证，发布后需要客户端实测。
- IPv6 临时地址会变化，默认不进入清单。
- Xray 重启会瞬断现有连接，只发生在参数变更时。
- 单 worker 是硬要求，多 worker 会让定时探测和登录限流重复执行。
- 面板是公网 HTTPS 服务，登录限流按客户端 IP 在内存中计数；如果出口 IP 固定，建议在防火墙/安全组限制 18443 的来源。
- 自签名证书提供加密但不提供可信身份：不导入证书时，每次访问需手动忽略警告，也无法防御中间人。
- 服务器公网 IP 变化后，`deploy/start.sh` 会按新地址重新签发证书；如果之前把旧证书导入了系统信任，需要重新下载导入。
- 订阅地址现在是 `https://<IP>:18443/sub/<token>`。Clash/v2rayN 拉取订阅时默认校验证书，自签名会失败，需要客户端跳过证书校验，或继续使用链接/二维码。
- 启动时自动生成面板证书，有效期 10 年；可用 `python -m panel.cli ensure-cert --force` 手动重签。
- 流量是 VLESS 入站的累计上行/下行；Xray 不提供按来源 IP 的字节统计，所以接入记录只有连接次数和时间，没有每 IP 流量。
- 不保留持久连接日志：Xray 的访问日志和运行日志都写到 `/run` 下的 tmpfs，面板每 2 秒读完访问日志后立即截断，运行日志每 30 秒清空一次。重启后 tmpfs 清空，磁盘上不留连接记录。
- 访问日志在两次截断之间（通常不超过 2 秒）会短暂包含来源 IP 和目标域名；运行日志在两次清空间隔内也会包含连接信息。如果旧版本升级前产生过 `/opt/vpnd/xray-access.log*`，`start.sh` 会删除；升级前的 journald 历史可用 `journalctl --vacuum-time=` 自行清理。
- 接入 IP 表只保存在内存中，最多保留最近 100 个 IP；面板重启后清空，流量累计不受影响。
- 分流上游只支持 vless（tcp/ws，tls 或无加密），暂不支持 REALITY、gRPC、geosite 规则；同一时间只有一条上游生效。延迟列是 VPS 到上游的 TCP 连接耗时，只在选择或保存时测一次，不是经节点访问的真实延迟。全局分流开启后，上游断开会让所有流量不通；面板不持续检测上游。
- 配置了域名分流时，入站会开启 sniffing（`routeOnly`，只用于路由，不改变实际连接的目标），服务端因此能看到域名。
