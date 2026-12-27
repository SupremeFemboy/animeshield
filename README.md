# AnimeShield

**English** | [Русский](README.ru.md)

> ⚠️ **100% AI-generated slop:** This code was entirely architected, written, and refactored by AI agents under the supervision of a Supreme Femboy. Use at your own risk.

---

A native desktop Xray-core VPN/proxy client (Linux, with Windows support) built with Rust and `iced` `0.14.0` (`wgpu`, Wayland + X11, frameless transparent window) in a Tokyo Night frosted-glass style. It includes a persistent system tray daemon, an embedded Xray-core (`xray v26.12.22` + `geoip.dat` + `geosite.dat`), Throne/NekoRay-style routing rules, 27 built-in wallpaper themes, and direct latency probing.

Closing the window only closes the GUI while keeping your tray icon and VPN tunnel running in the background. Launching `animeshield` again immediately focuses or re-opens the window.

![AnimeShield — Tunnel](assets/preview/tunnel.jpg)

## Screenshots

| Moonlit Sakura theme | Logs (Hide IPs enabled) |
|---|---|
| ![Moonlit Sakura](assets/preview/tunnel-sakura.jpg) | ![Logs](assets/preview/logs.jpg) |

| Routing | Rule builder |
|---|---|
| ![Routing](assets/preview/routing.jpg) | ![Rule builder](assets/preview/routing-modal.jpg) |

| Settings — General | Settings — Xray & Network | Settings — Glass & Layout |
|---|---|---|
| ![Settings General](assets/preview/settings-general.jpg) | ![Settings Xray](assets/preview/settings-xray.jpg) | ![Settings Appearance](assets/preview/settings-appearance.jpg) |

## Features

- **Persistent System Tray & On-Demand Window.** Minimizing or closing the window keeps the tunnel alive in the background (`ksni` StatusNotifierItem tray icon) across both Wayland and X11.
- **Multi-Protocol & Subscription Support.** Import `vless://` (REALITY, TLS, XHTTP, WebSocket, gRPC), `vmess://`, `trojan://`, `ss://` (SIP002 & legacy), and `hy2://` / `hysteria2://` / `hysteria://` (with `salamander` `finalmask`, `pinSHA256`, BBR congestion), as well as `https://`, `http://`, `sub://`, base64, and Xray JSON subscriptions.
- **Live Subscription Traffic Widget.** Automatically parses `upload`, `download`, and `total` from `subscription-userinfo` headers or `#subscription-userinfo:` body comments. Dynamically sizes to its contents and displays `<used> / ∞` without a progress bar for unlimited plans.
- **TUN, System Proxy & Manual Modes.**
  - **TUN** (`animeshield0`): routes system traffic via `0.0.0.0/1` & `128.0.0.0/1` with configurable MTU and optional FakeDNS. Installs a Polkit rule on the first `pkexec` prompt so future connections don't ask for your password again.
  - **System Proxy**: configures GNOME `gsettings` system proxy without root privileges.
  - **Manual**: exposes local `SOCKS5` (`:10808`) and `HTTP` (`:10809`) ports without modifying system settings.
- **Flexible Routing & Rule Builder.** Includes `Final` (`PROXY` / `DIRECT`) fallback, `domainStrategy` (`AsIs` by default, `IPIfNonMatch`, `IPOnDemand`) with FakeDNS pool protection, and a visual rule editor (domains, running processes, IP/CIDR, ports, network, protocol, `inboundTag`).
- **Direct Latency Ping & Node Management.** Automatically bypasses active TUN interfaces and FakeDNS so TCP ping always measures direct server latency. Supports configurable yellow/red thresholds (ms), shows `н/д` for unreachable nodes, and lets you hide or unhide nodes.
- **Localization (JSON).** Built-in English (`assets/locales/en.json`) and Russian (`assets/locales/ru.json`) translations with automatic system language detection (`LC_ALL`/`LC_MESSAGES`/`LANG`) and a live selector in **Settings → General**. Drop custom `<lang>.json` files into `~/.config/animeshield/locales/` (with a `"_name"` display label) to add new languages.
- **Tokyo Night Frosted-Glass UI.** Custom GPU-accelerated glass blur (`GlassPanel` on `wgpu`), panel opacity, background dim, Cover/Contain fit, 27 built-in wallpaper themes + drag-and-drop custom wallpapers, corner rounding (`0–24 px`), customizable connect button (shape, size, drag offset, position lock), collapsible sidebar, hideable node card, UI scale (`75–150%`), Hide IPs masking, cached vector icons & flags, remember-and-auto-connect on startup, and encrypted subscriptions (`AES-256-GCM` via OS keyring or local `.master.key`).

## Installation & Quick Start

### Prebuilt Releases (Recommended)

Download the latest release from [GitHub Releases](https://github.com/SupremeFemboy/animeshield/releases/latest):

| Platform / Distro | Package | Install command |
|---|---|---|
| Arch Linux | `animeshield-<ver>-1-x86_64.pkg.tar.zst` | `sudo pacman -U animeshield-*.pkg.tar.zst` |
| Debian / Ubuntu | `animeshield_<ver>_amd64.deb` | `sudo apt install ./animeshield_*_amd64.deb` |
| Fedora / openSUSE / RHEL | `animeshield-<ver>-1.x86_64.rpm` | `sudo dnf install ./animeshield-*.rpm` |
| Windows (x86_64) | `animeshield-windows-x86_64.exe` | Run the executable directly |

### Build from Source — Arch Linux (`PKGBUILD`)

```bash
git clone https://github.com/SupremeFemboy/animeshield
cd animeshield
makepkg -si
```

Installed files:
- `/usr/bin/animeshield`
- `/usr/share/applications/animeshield.desktop`
- `/usr/share/icons/hicolor/scalable/apps/animeshield.svg`
- `/usr/share/doc/animeshield/README.md`

### Running

Launch **AnimeShield** from your application menu or run `animeshield` in a terminal.

---

## Technical Information

### Architecture

Designed around a **headless daemon + on-demand GUI** model: running `animeshield` starts the daemon (`daemon.sock`) which manages `xray`, the tray icon, auto-connect, and traffic polling, spawning `animeshield --gui` on demand.

```text
src/
├── main.rs          # headless daemon vs --gui dispatch, glibc allocator tuning, subsetted embedded fonts, iced::application
├── daemon.rs        # Unix socket (daemon.sock) / Windows TCP IPC, xray/tray lifecycle, auto-connect, traffic sync
├── app.rs           # iced 0.14 Tokyo Night frosted-glass GUI (--gui client), panes, modals, worker threads, wallpaper decoding
├── glass.rs         # custom iced GlassPanel widget rendering clipped blurred wallpaper slice + tint/border/glow
├── marquee.rs       # custom iced MarqueeText widget for smooth horizontal scrolling of long node names/protocols
├── tooltip.rs       # custom iced StillTooltip widget (1.3s cursor-stillness hover tooltips)
├── icons.rs         # cached Canvas vector icons & country flags
├── icon.rs          # procedural SDF window (RGBA) & tray (ARGB) icons
├── theme.rs         # Tokyo Night palette & iced widget styles
├── themes.rs        # 27 built-in wallpaper theme presets & thumbnails (include_bytes!)
├── crypto.rs        # AES-256-GCM subscription encryption via OS keyring or local .master.key fallback
├── xray.rs          # embedded core SHA-256 sync, pkexec TUN helper, config builder, GOMEMLIMIT/GOGC, direct ping, link/sub parsers
├── tray.rs          # ksni StatusNotifierItem tray controller (Linux) / tray-icon + muda (Windows)
├── model.rs         # serializable nodes, protocols (VLESS/VMess/Trojan/SS/Hysteria2), routing rules, monitor auto-scale
└── storage.rs       # atomic XDG persistence (settings.cfg, nodes.json, routing.json, subscriptions.json, bg_cache.bin, bg_blur.bin)
```

### Configuration

Paths adhere to the XDG Base Directory specification (`$XDG_CONFIG_HOME/animeshield`, default `~/.config/animeshield`):

| File | Description |
|---|---|
| `settings.cfg` | UI appearance, glass blur/opacity, orb style, ports, DNS, TUN MTU/name, ping thresholds, hidden node IDs, remember/auto-connect flags |
| `nodes.json` | Imported custom & subscription server nodes |
| `routing.json` | Custom routing rules (`domain`, `ip`, `process`, `port`, `network`, `protocol`, `inboundTag`) |
| `subscriptions.json` | Saved subscription entries (encrypted with AES-256-GCM) |
| `.master.key` | Local fallback encryption key when OS keyring is unavailable |
| `config.json` | Generated live Xray-core configuration |
| `background.img` | Raw bytes of the active wallpaper |
| `bg_cache.bin` | Pre-decoded sharp, thumbnail & Gaussian-blurred wallpaper texture cache |
| `bg_blur.bin` | Latest Gaussian-blurred wallpaper thumbnail cache |
| `proxy.env` | Exported local proxy environment variables for System Proxy mode |
| `daemon.lock` | Single-instance lock file held by the headless daemon |
| `daemon.sock` | Unix domain socket used for single-instance wake and `--gui` IPC (`daemon.endpoint` on Windows) |

### CLI Usage

```bash
# Start headless tray daemon + GUI (or wake/focus existing instance)
animeshield

# Internal GUI window process (spawned by the daemon)
animeshield --gui
```

### Build from Source

```bash
git clone https://github.com/SupremeFemboy/animeshield
cd animeshield
cargo build --release
./target/release/animeshield
```

### Technical Notes & Limitations

- **Embedded Core:** `xray` (`v26.12.22`), `geoip.dat`, and `geosite.dat` are embedded via `include_bytes!` and verified by SHA-256 against `~/.config/animeshield/` on startup. Child `xray` processes are cleaned up deterministically via `PR_SET_PDEATHSIG`, `stdin`-EOF pipes, and `SIGTERM`/`SIGINT`/`SIGHUP` signal handlers.
- **TUN Privileges:** Privileged TUN mode uses `pkexec` (`polkit`) on Linux to install a root-owned copy of `xray` and geo assets in `/usr/local/lib/animeshield/`, `/usr/local/bin/animeshield-xray-tun` (`v8`), and `/etc/polkit-1/rules.d/49-animeshield-xray.rules` on first activation. Uses `jq` (recommended, lighter/faster) or `python3` as fallback for secure `config.json` validation, and cleans up stale TUN interfaces/routes on exit. System Proxy (`gsettings`) and Manual (`SOCKS5 :10808` / `HTTP :10809`) modes work without elevated privileges.
- **Direct Ping:** TUN-bypass ping uses unprivileged `SO_BINDTODEVICE` on the physical default-route interface + direct UDP DNS lookup (supported on Linux kernels >= 5.7).
- **KeepAlive & FakeDNS:** Proxy outbounds include `tcpKeepAliveInterval: 15` to prevent idle NAT drops; `198.18.0.0/15` (FakeDNS pool) is explicitly routed to `proxy` before `geoip:private` so `IPIfNonMatch`/`IPOnDemand` strategies do not hijack FakeDNS addresses.
