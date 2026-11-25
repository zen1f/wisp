# Wisp

[English](README.md) | 简体中文

macOS 原生菜单栏 WireGuard 客户端，可选内嵌官方 `wstunnel` 实现 WebSocket 穿透；采用「轻量化桌面 UI + 独立特权后台守护进程」双二进制架构。

## 特性

- **双模式传输**：默认运行原生 WireGuard UDP 直连；受限网络环境下可在菜单栏一键开启 WebSocket 穿透（内嵌官方 [erebe/wstunnel](https://github.com/erebe/wstunnel) `v11.1.0`，使用 `ring` TLS 后端）。
- **原生 AppKit 交互与实时网速**：
  - 支持在下拉菜单及顶部状态栏图标旁常驻显示 1 秒内核采样的实时上下行网速（可一键开关并持久化偏好）；
  - 原生毛玻璃弹窗管理多个 WireGuard 节点（支持导入标准 `.conf` 文件）以及配置 WebSocket 穿透参数，本地回环 UDP 端口自动随机分配；
  - 4 态 `@2x` Retina Template Icon（未连接 / 握手中 / UDP 直连 / WebSocket 穿透），自动适配 macOS 深浅色菜单栏。
- **路由防环与自动清理**：支持分流（Split Tunnel）与全局路由（自动将 `0.0.0.0/0` 拆分为 `0.0.0.0/1` 与 `128.0.0.0/1`，并为外层服务端公网 IP 添加物理默认网关 `/32` 防环直连路由）；断开或退出时通过 RAII `Drop` 自动回收全部 `utun` 路由。
- **依赖彻底隔离**：桌面端 `Wisp`（约 `1.3 MB`）不链接 `tokio` / `boringtun` / `tun` / `wstunnel` / `rustls`，后台助手 `wisp-helper`（约 `8.2 MB`）不链接 GUI / `toml`，兼容 **macOS 12.0+**。

## 目录结构

```text
wisp/
├── Cargo.toml                  # Workspace 根配置与共享编译参数 (edition = 2024, release LTO)
├── .cargo/config.toml          # macOS 最低部署目标版本 (12.0)
├── rustfmt.toml
├── conf/
│   ├── config.toml.example     # 主配置 TOML 示例
│   └── wg0.conf.example        # WireGuard .conf 示例（含 wstunnel 注释扩展）
├── assets/                     # AppIcon 与 4 态菜单栏 SVG/RGBA 图标
├── Makefile                    # 分别构建 wisp-app / wisp-helper、打包签名 Wisp.app 并生成 .dmg
│
├── wisp-helper-ctl/            # 后台特权助手控制面（同步 Client + 可选 server feature 异步 Server + 私有协议）
│   └── src/
│       ├── lib.rs              # 公开门面（Client、Server/SessionHandler 与运行时模型）
│       ├── model.rs            # ServerStatus、ServiceStatus、TrafficSpeed、Snapshot、SessionSpec
│       ├── client.rs           # Client（后台状态探测、提权安装更新卸载、会话启停与查速）
│       ├── server.rs           # 异步 Server 与 SessionHandler（tokio + SIGTERM/SIGINT 优雅退出）
│       └── wire.rs             # 私有 JSON 控制帧与系统路径常量
│
├── wisp-helper/                # 特权后台守护进程（二进制: wisp-helper）
│   └── src/
│       ├── main.rs             # --version / rustls + tracing + Tokio 入口
│       ├── log_time.rs         # 本地时区 ISO 8601 时间戳格式化器
│       ├── state.rs            # StateStore
│       ├── session.rs          # SessionManager 与 ActiveSession（实现 SessionHandler）
│       └── transport/
│           ├── mod.rs
│           ├── wstunnel.rs     # 内嵌 wstunnel::Client
│           └── wireguard/
│               ├── mod.rs      # wireguard::Metrics（含 1s 速率采样）与 Engine
│               └── tun.rs      # macOS utun 网卡与路由 RAII 守卫
│
└── wisp-app/                   # macOS 原生状态栏桌面端（二进制: wisp）
    └── src/
        ├── main.rs             # --version / --import / SimpleLogger / AppKit 入口
        ├── config.rs           # 独立持久化 AppConfig、TryFrom<&AppConfig> for SessionSpec 与 ProfileStore
        ├── controller.rs       # Controller（实现视图 Handler trait）
        └── views/
            ├── mod.rs
            ├── i18n.rs         # 静态双语文案表与 NSLocale 探测
            ├── icon.rs         # StatusIcon 与 IconState
            ├── menu.rs         # MenuBarView、LogKind 与 ConnectionHandler
            ├── form.rs         # 原生 AppKit 毛玻璃表单组件与弹窗
            ├── profile_dialog.rs
            └── wstunnel_dialog.rs
```

## 构建与打包

需要 macOS（带 Xcode Command Line Tools）与 Rust 1.85+（Edition 2024）：

```bash
# 运行各 crate Clippy 静态检查与单元测试
make lint
make test

# 分别编译 Release 二进制，组装签名后的 target/Wisp.app 并生成 target/dist/*.dmg 及 .sha256
make dmg

# 仅组装 target/Wisp.app（不打 .dmg）或直接构建并启动
make app
make run

# 一次编译并打包 Apple Silicon (arm64) 与 Intel (x86_64) 双架构 .dmg
# （首次需先执行：rustup target add aarch64-apple-darwin x86_64-apple-darwin）
make dmg-all

# 验证最低系统版本（minos 12.0）与版本输出
vtool -show-build target/Wisp.app/Contents/MacOS/Wisp
target/Wisp.app/Contents/MacOS/Wisp --version
target/Wisp.app/Contents/MacOS/wisp-helper --version
```

打包完成后直接运行，或打开 `.dmg` 拖入 `/Applications` 目录使用（如从网络下载未公证包，首次运行前执行 `xattr -cr /Applications/Wisp.app` 清除隔离标记）：

```bash
open target/Wisp.app
```

## 使用说明

1. **安装或更新后台服务**
   - 首次运行或后台服务版本 / plist 变更时，状态栏会提示需要安装或更新，并禁用 **连接隧道**；
   - 点击菜单中的 **安装后台服务...**（或 **更新后台服务...**），完成一次管理员授权即可部署并启动 `io.github.zen1f.wisp.helper`。
2. **导入 WireGuard 节点**
   - 点击状态栏 Wisp 图标 → **WireGuard 节点配置...** → **导入 .conf...**，选择标准 `.conf` 文件后点击 **应用配置**。
   - 支持在 `.conf` 注释中附带 `# wstunnel_*` 参数，导入时自动识别：
     ```ini
     # wstunnel_url = wss://your.ddns.com:8443
     # wstunnel_prefix = MySecretPath2026
     # wstunnel_remote_addr = 127.0.0.1:51820
     # wstunnel_enabled = true
     ```
   - 也支持命令行导入：
     ```bash
     ./target/Wisp.app/Contents/MacOS/Wisp --import /path/to/wg0.conf
     ```
3. **配置 WebSocket 穿透与状态栏网速（可选）**
   - 点击 **WebSocket 穿透设置...** 填写服务端 URL、HTTP 升级路径前缀、远端 WireGuard 目标地址（同机填 `127.0.0.1:51820`，跨机或容器填对应内网 `host:port`）及 TLS 证书校验开关，再勾选 **启用 WebSocket 穿透**。
   - 通过菜单栏 **状态栏显示网速** 可随时显示或隐藏顶部状态栏实时上下行速率。
4. **文件路径**
   - 用户配置与节点仓储：`~/Library/Application Support/Wisp/`
   - 内核日志（英文、本地时区）：`~/Library/Logs/Wisp/tunnel.log`
   - 应用日志（英文、本地时区）：`~/Library/Logs/Wisp/app.log`
   - 常驻特权助手（`io.github.zen1f.wisp.helper`）：
     - `/Library/PrivilegedHelperTools/io.github.zen1f.wisp.helper`
     - `/Library/LaunchDaemons/io.github.zen1f.wisp.helper.plist`
   - 卸载后台服务：当服务处于就绪状态时，点击菜单中的 **卸载后台服务...** 即可停机并清理上述系统文件。

## WebSocket 穿透（`wstunnel`）与服务端部署

### 什么是 `wstunnel`？

[wstunnel](https://github.com/erebe/wstunnel) 是一款基于 Rust 开发的开源隧道工具，可将 UDP/TCP 流量封装进标准 WebSocket（`wss://`）或 HTTP/2（`https://`）连接中。Wisp 内嵌了官方 `wstunnel` 客户端（`v11.1.0`，`ring` TLS 后端），在企业防火墙或公共网络封禁/限速 UDP 时，仍可通过 HTTPS/WebSocket 正常建立 WireGuard 隧道：

```text
Wisp (WireGuard) -> 127.0.0.1:<随机本地 UDP> -> 内嵌 wstunnel 客户端
  --[wss:// TLS]--> wstunnel 服务端 -> WireGuard 服务端 (UDP 51820)
```

仅使用原生 UDP 直连模式时，只需要标准的 WireGuard 服务端；如需开启 Wisp 的 WebSocket 穿透模式，需要在 WireGuard 服务端同机或内网可达位置部署 `wstunnel` 服务端。

### 部署 `wstunnel` 服务端

可从 [erebe/wstunnel Releases](https://github.com/erebe/wstunnel/releases) 下载单文件二进制，或直接使用官方镜像（`ghcr.io/erebe/wstunnel`）：

**方式一：二进制直接运行（与监听 UDP `51820` 的 WireGuard 同机部署）**

```bash
wstunnel server wss://[::]:8443 \
  --restrict-to 127.0.0.1:51820 \
  --restrict-http-upgrade-path-prefix MySecretPath2026
```

**方式二：Docker 部署**

```bash
docker run -d --name wstunnel --restart unless-stopped \
  --network host \
  ghcr.io/erebe/wstunnel:v11.1.0 \
  server wss://[::]:8443 \
  --restrict-to 127.0.0.1:51820 \
  --restrict-http-upgrade-path-prefix MySecretPath2026
```

> 公网部署时请务必同时配置 `--restrict-to` 与 `--restrict-http-upgrade-path-prefix`，避免服务端成为开放转发节点。

### TLS 证书与参数对应关系

- **TLS 证书**：`wstunnel server wss://...` 默认使用内置自签名证书（此时 Wisp 中保持关闭 **校验证书**）。若使用正规 CA 证书（如 Let's Encrypt），可为 `wstunnel server` 传入 `--tls-certificate /path/to/fullchain.pem --tls-private-key /path/to/privkey.pem`，或由 Caddy/Nginx 终结 TLS 后反代到 `wstunnel server ws://127.0.0.1:8443`，再在 Wisp 中开启 **校验证书**。
- **跨机或独立容器部署 WireGuard**：若 WireGuard 不在 `127.0.0.1:51820`，请将服务端的 `--restrict-to` 与 Wisp 中的 **远端 WireGuard 目标地址** 同步改为对应的内网 `host:port`。

| `wstunnel server` 参数 | Wisp 客户端配置项 | `.conf` 注释指令 |
| :--- | :--- | :--- |
| 监听地址（`wss://[::]:8443`） | **服务端 URL**（`wss://your.domain.com:8443`） | `# wstunnel_url` |
| `--restrict-http-upgrade-path-prefix` | **路径前缀**（`MySecretPath2026`） | `# wstunnel_prefix` |
| `--restrict-to` | **远端 WireGuard 地址**（`127.0.0.1:51820`） | `# wstunnel_remote_addr` |
| 正规 CA 证书 / 默认自签名证书 | **校验 TLS 证书**（`true` / `false`） | `config.toml` 中的 `tls_verify_certificate` |

## 版本管理与发版编排

采用「对外发版版本号以 `wisp-app` 为准，内部组件按需独立递增」的双层策略，三个 crate 各自维护语义化版本号（SemVer）：

- **`wisp-app/Cargo.toml`（对外唯一发版基准）**：同时决定 `Git Tag (vX.Y.Z)`、`Info.plist` 的 `CFBundleShortVersionString`（`CFBundleVersion` 取 Git 提交计数）、`.dmg` 文件名及 GitHub Release 版本号。**任何对外发版（无论改了哪一层）都递增此版本并推送同名 Tag**，由 `.github/workflows/release.yml` 自动构建并发布 `arm64` / `x86_64` 双架构 `.dmg` 与 `.sha256`；仅修改桌面 UI、应用日志或构建脚本时只递增此版本，用户升级后零弹窗直接连接。
- **`wisp-helper/Cargo.toml`（内部内核版本）**：不与 Git Tag 强对齐，仅在修改 WireGuard、`wstunnel`、路由、后台日志或控制协议时递增，以触发托盘自动识别并提示一键更新后台服务。
- **`wisp-helper-ctl/Cargo.toml`（控制面版本）**：仅在修改控制协议或 `LaunchDaemon` plist 模板时递增，此时需同步递增 `wisp-helper` 与 `wisp-app`。

| 改动范围 | `wisp-app` & Git Tag & DMG | `wisp-helper` | `wisp-helper-ctl` | 升级体验 |
| :--- | :--- | :--- | :--- | :--- |
| 仅 UI / 应用日志 / 打包构建 | 递增 | 保持不变 | 保持不变 | 覆盖 App 直接使用，无需提权 |
| `wisp-helper` 隧道 / 路由 / 内核日志 | 递增 | 递增 | 保持不变 | 托盘提示一键更新后台服务 |
| `wisp-helper-ctl` 协议 / plist 模板 | 递增 | 递增 | 递增 | 托盘提示一键更新后台服务 |

建议在 Git 附注标签中注明三者版本组合以便回溯：

```bash
git tag -a v1.0.1 -m "v1.0.1 (app 1.0.1 / helper 1.0.0 / ctl 1.0.0): <summary>"
```

## 开源协议

本项目基于 [GNU General Public License v3.0](LICENSE)（`GPL-3.0-only`）协议开源。
