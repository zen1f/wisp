# Wisp

English | [简体中文](README.zh-CN.md)

Native macOS menu bar WireGuard client with optional embedded `wstunnel` WebSocket tunneling, built as a lightweight desktop UI paired with an isolated privileged helper daemon.

## Features

- **Dual-Mode Transport**: Runs native WireGuard over UDP by default and switches to WebSocket tunneling (embedded [erebe/wstunnel](https://github.com/erebe/wstunnel) `v11.1.0`, `ring` TLS backend) on demand from the menu bar.
- **Native AppKit UI & Live Transfer Rates**:
  - Displays 1-second kernel-sampled upload/download speeds in the dropdown menu and optionally beside the menu bar icon (toggleable and persisted).
  - Native translucent dialogs for managing multiple WireGuard profiles (including standard `.conf` import) and WebSocket tunnel settings; local loopback UDP ports are allocated ephemerally.
  - 4-state `@2x` Retina template icons (`Off`, `Connecting`, `ConnectedUdp`, `ConnectedWs`) adapting automatically to macOS light and dark menu bars.
- **Loop-Free Routing & Deterministic Cleanup**: Supports split-tunnel and full-tunnel (`0.0.0.0/0` expanded into `0.0.0.0/1` + `128.0.0.0/1` with an automatic `/32` bypass route via the physical default gateway for the outer server IP). All `utun` routes are removed on disconnect or exit via RAII `Drop`.
- **Strict Dependency Isolation**: `Wisp` (~1.3 MB) links zero `tokio`, `boringtun`, `tun`, `wstunnel`, or `rustls` crates; `wisp-helper` (~8.2 MB) links zero GUI or `toml` crates. Targets **macOS 12.0+**.

## Workspace Layout

```text
wisp/
├── Cargo.toml                  # Workspace root and shared release/edition settings
├── .cargo/config.toml          # macOS deployment target (12.0)
├── rustfmt.toml
├── conf/
│   ├── config.toml.example     # Sample TOML configuration
│   └── wg0.conf.example        # Sample WireGuard .conf (with wstunnel comment extensions)
├── assets/                     # AppIcon and 4-state menu bar SVG/RGBA assets
├── Makefile                    # Builds wisp-app and wisp-helper separately, signs Wisp.app, and packages .dmg
│
├── wisp-helper-ctl/            # Helper control plane (sync Client, feature-gated async Server, private wire protocol)
│   └── src/
│       ├── lib.rs              # Public facade (Client, Server/SessionHandler, runtime models)
│       ├── model.rs            # ServerStatus, ServiceStatus, TrafficSpeed, Snapshot, SessionSpec
│       ├── client.rs           # Client (helper status probing, install/update/uninstall, session control)
│       ├── server.rs           # Async Server and SessionHandler (tokio + SIGTERM/SIGINT shutdown)
│       └── wire.rs             # Private JSON control frames and system path constants
│
├── wisp-helper/                # Privileged background LaunchDaemon (binary: wisp-helper)
│   └── src/
│       ├── main.rs             # --version / rustls + tracing + Tokio entrypoint
│       ├── log_time.rs         # Local-timezone ISO 8601 tracing timer
│       ├── state.rs            # StateStore
│       ├── session.rs          # SessionManager and ActiveSession (implements SessionHandler)
│       └── transport/
│           ├── mod.rs
│           ├── wstunnel.rs     # Embedded wstunnel::Client
│           └── wireguard/
│               ├── mod.rs      # wireguard::Metrics (1s speed sampling) and Engine
│               └── tun.rs      # macOS utun device and route RAII guard
│
└── wisp-app/                   # Native macOS menu bar application (binary: wisp)
    └── src/
        ├── main.rs             # --version / --import / SimpleLogger / AppKit entrypoint
        ├── config.rs           # Independent AppConfig persistence, TryFrom<&AppConfig> for SessionSpec, ProfileStore
        ├── controller.rs       # Controller implementing view handler traits
        └── views/
            ├── mod.rs
            ├── i18n.rs         # Static bilingual message catalogs and NSLocale detection
            ├── icon.rs         # StatusIcon and IconState
            ├── menu.rs         # MenuBarView, LogKind, and ConnectionHandler
            ├── form.rs         # Native AppKit translucent form controls and dialogs
            ├── profile_dialog.rs
            └── wstunnel_dialog.rs
```

## Build & Bundle

Requires macOS with Xcode Command Line Tools and Rust 1.85+ (Edition 2024):

```bash
# Run Clippy lints and unit tests across all workspace crates
make lint
make test

# Build release binaries separately, sign target/Wisp.app, and package target/dist/*.dmg + .sha256
make dmg

# Build only target/Wisp.app (without .dmg) or build and launch directly
make app
make run

# Build and package both Apple Silicon (arm64) and Intel (x86_64) .dmg images
# (requires: rustup target add aarch64-apple-darwin x86_64-apple-darwin)
make dmg-all

# Verify minimum macOS deployment target (12.0) and binary versions
vtool -show-build target/Wisp.app/Contents/MacOS/Wisp
target/Wisp.app/Contents/MacOS/Wisp --version
target/Wisp.app/Contents/MacOS/wisp-helper --version
```

Launch the bundle directly or open the `.dmg` and drag `Wisp.app` into `/Applications` (for downloaded unnotarized builds, run `xattr -cr /Applications/Wisp.app` once before launching):

```bash
open target/Wisp.app
```

## Usage

1. **Install or Update the Helper Service**
   - On first launch (or after a helper version / plist update), the menu bar reports that installation or an update is required and disables **Connect**.
   - Click **Install Helper Service...** (or **Update Helper Service...**) and authorize once to deploy and start `io.github.zen1f.wisp.helper`.
2. **Import a WireGuard Profile**
   - Click the Wisp menu bar icon → **WireGuard Profiles...** → **Import .conf...**, pick a standard `.conf` file, and click **Apply**.
   - Optional `# wstunnel_*` comment directives in `.conf` files are recognized on import:
     ```ini
     # wstunnel_url = wss://your.ddns.com:8443
     # wstunnel_prefix = MySecretPath2026
     # wstunnel_remote_addr = 127.0.0.1:51820
     # wstunnel_enabled = true
     ```
   - CLI import is also supported:
     ```bash
     ./target/Wisp.app/Contents/MacOS/Wisp --import /path/to/wg0.conf
     ```
3. **Configure WebSocket Tunneling & Menu Bar Speed (Optional)**
   - Open **WebSocket Settings...** to configure the server URL, HTTP upgrade path prefix, remote WireGuard target (`127.0.0.1:51820` on the same host, or an internal `host:port`), and TLS certificate verification, then toggle **Enable WebSocket Tunnel**.
   - Toggle **Show Speed in Menu Bar** to show or hide live transfer rates beside the status icon.
4. **Paths**
   - User configuration & profiles: `~/Library/Application Support/Wisp/`
   - Core tunnel log (English, local timezone): `~/Library/Logs/Wisp/tunnel.log`
   - Menu bar app log (English, local timezone): `~/Library/Logs/Wisp/app.log`
   - Privileged helper (`io.github.zen1f.wisp.helper`):
     - `/Library/PrivilegedHelperTools/io.github.zen1f.wisp.helper`
     - `/Library/LaunchDaemons/io.github.zen1f.wisp.helper.plist`
   - Uninstall: click **Uninstall Helper Service...** when the helper is ready to stop any active tunnel and remove the system helper files.

## WebSocket Tunneling (`wstunnel`) & Server Setup

### What is `wstunnel`?

[wstunnel](https://github.com/erebe/wstunnel) is an open-source tunneling tool (written in Rust) that encapsulates UDP/TCP traffic inside WebSocket (`wss://`) or HTTP/2 (`https://`) streams. Wisp embeds the official `wstunnel` client (`v11.1.0`, `ring` TLS backend) so you can carry WireGuard UDP packets over standard HTTPS/WebSocket ports when corporate or public firewalls block or throttle UDP:

```text
Wisp (WireGuard) -> 127.0.0.1:<ephemeral UDP> -> embedded wstunnel client
  --[wss:// TLS]--> wstunnel server -> WireGuard server (UDP 51820)
```

Direct UDP mode requires only a standard WireGuard server. If you want to use Wisp's WebSocket tunneling mode, deploy a `wstunnel` server alongside (or in front of) your WireGuard server.

### Deploying the `wstunnel` Server

Download a prebuilt binary from [erebe/wstunnel Releases](https://github.com/erebe/wstunnel/releases) or use the official container image (`ghcr.io/erebe/wstunnel`):

**Option 1: Standalone binary (same host as WireGuard on UDP `51820`)**

```bash
wstunnel server wss://[::]:8443 \
  --restrict-to 127.0.0.1:51820 \
  --restrict-http-upgrade-path-prefix MySecretPath2026
```

**Option 2: Docker**

```bash
docker run -d --name wstunnel --restart unless-stopped \
  --network host \
  ghcr.io/erebe/wstunnel:v11.1.0 \
  server wss://[::]:8443 \
  --restrict-to 127.0.0.1:51820 \
  --restrict-http-upgrade-path-prefix MySecretPath2026
```

> Always configure `--restrict-to` and `--restrict-http-upgrade-path-prefix` on public servers so your `wstunnel` instance cannot be abused as an open relay.

### TLS & Parameter Mapping

- **TLS certificates**: `wstunnel server wss://...` uses a built-in self-signed certificate by default (leave **Verify TLS Certificate** unchecked in Wisp). For trusted CA certificates (e.g. Let's Encrypt), either pass `--tls-certificate /path/to/fullchain.pem --tls-private-key /path/to/privkey.pem` to `wstunnel server`, or terminate TLS in Caddy/Nginx and proxy to `wstunnel server ws://127.0.0.1:8443`, then enable **Verify TLS Certificate** in Wisp.
- **Cross-host / container WireGuard**: If WireGuard runs on another host or container instead of `127.0.0.1:51820`, update both `--restrict-to` on the server and **Remote WireGuard Address** in Wisp to that reachable `host:port`.

| `wstunnel server` Option | Wisp Setting | `.conf` Comment Directive |
| :--- | :--- | :--- |
| Listening address (`wss://[::]:8443`) | **Server URL** (`wss://your.domain.com:8443`) | `# wstunnel_url` |
| `--restrict-http-upgrade-path-prefix` | **Path Prefix** (`MySecretPath2026`) | `# wstunnel_prefix` |
| `--restrict-to` | **Remote WireGuard Address** (`127.0.0.1:51820`) | `# wstunnel_remote_addr` |
| Trusted CA cert vs. built-in self-signed | **Verify TLS Certificate** (`true` / `false`) | `tls_verify_certificate` in `config.toml` |

## Versioning & Release Policy

Wisp uses a two-layer SemVer strategy—external releases are anchored to `wisp-app`, while internal crates bump independently on demand:

- **`wisp-app/Cargo.toml` (canonical release version)**: Defines the Git tag (`vX.Y.Z`), `Info.plist` `CFBundleShortVersionString` (`CFBundleVersion` uses the Git commit count), `.dmg` filename, and GitHub Release version. **Every release bumps `wisp-app` and creates a matching `vX.Y.Z` tag**; pushing `vX.Y.Z` triggers `.github/workflows/release.yml` to build and publish both `arm64` and `x86_64` `.dmg` packages + `.sha256` checksums. UI, app-logging, or packaging-only releases bump only this crate so upgrades require zero administrator prompts.
- **`wisp-helper/Cargo.toml` (daemon version)**: Intentionally decoupled from the Git tag. Bump only when WireGuard, `wstunnel`, routing, daemon logging, or control-plane behavior changes so the menu bar prompts for a one-click helper update.
- **`wisp-helper-ctl/Cargo.toml` (control-plane version)**: Bump only on IPC wire protocol or `LaunchDaemon` plist template changes, and bump both `wisp-helper` and `wisp-app` alongside it.

| Change Scope | `wisp-app` & Git Tag & DMG | `wisp-helper` | `wisp-helper-ctl` | Upgrade Experience |
| :--- | :--- | :--- | :--- | :--- |
| UI / app logging / packaging only | Bump | Unchanged | Unchanged | Drop-in app replacement, no admin prompt |
| `wisp-helper` tunnel / routing / logs | Bump | Bump | Unchanged | Menu bar prompts for one-click helper update |
| `wisp-helper-ctl` protocol / plist | Bump | Bump | Bump | Menu bar prompts for one-click helper update |

Record the component version matrix in annotated release tags for traceability:

```bash
git tag -a v1.0.1 -m "v1.0.1 (app 1.0.1 / helper 1.0.0 / ctl 1.0.0): <summary>"
```

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).
