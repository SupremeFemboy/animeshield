# AGENTS.md

Guidance for AI coding agents working in the **AnimeShield** repository (`.` / repository root).

## Project Overview

AnimeShield is a native Rust Linux desktop Xray-core VPN/proxy client built with `iced` `0.14.0` (`wgpu`, Wayland + X11, frameless transparent window) in a Tokyo Night frosted-glass style.

Key architectural pattern: **headless daemon + on-demand GUI**.
- Running `animeshield` (without `--gui`) either wakes an existing daemon via Unix socket (`daemon.sock`) or acquires `daemon.lock` and starts the headless daemon (`daemon::run_headless_daemon`), which manages the `ksni` StatusNotifierItem tray icon, the child `xray` process, auto-connect, and subscription traffic polling, spawning `animeshield --gui` on demand.
- Closing the GUI window exits only the `--gui` process (unless `minimize_to_tray_on_close` is disabled, in which case `DaemonCmd::Quit` is sent), keeping the tray icon and tunnel alive.

## Repository Structure

```
.
├── Cargo.toml           # Crate manifest (edition 2024, iced 0.14, image, fast_image_resize, ksni, libc, rfd, serde, serde_json, sha2, aes-gcm, zeroize, base64, keyring, ureq; Windows: tray-icon, muda, winreg, winresource)
├── Cargo.lock
├── build.rs             # Computes SHA-256 hashes & lengths of assets/core/* into $OUT_DIR/embedded_hashes.rs
├── PKGBUILD             # Arch Linux package recipe (uses BUILDDIR="$startdir/target/makepkg", builds release binary, desktop entry, SVG icon)
├── README.md            # English project documentation
├── README.ru.md         # Russian project documentation
├── assets/
│   ├── core/            # Embedded via include_bytes! (xray / xray.exe, wintun.dll on Windows, geoip.dat, geosite.dat)
│   ├── fonts/           # Subsetted CaskaydiaCoveNerdFont-{Regular,Bold}.ttf (no PUA icon glyphs)
│   ├── locales/         # Built-in JSON localizations (en.json, ru.json) embedded via include_str!
│   └── themes/          # 27 built-in JPEG wallpaper themes + thumbs/ (320x180)
└── src/
    ├── main.rs          # Entry point: glibc allocator tuning, headless daemon vs --gui dispatch, window settings & iced::application
    ├── app.rs           # AnimeShieldApp: Elm-style boot/update/view/subscription, panes, modals, worker threads, wallpaper decoding
    ├── i18n.rs          # JSON localization loader (built-in en/ru + ~/.config/animeshield/locales/*.json) & system locale detection
    ├── glass.rs         # Custom iced Widget (GlassPanel) rendering clipped blurred wallpaper slice + translucent card/glow
    ├── marquee.rs       # Custom iced Widget (MarqueeText) for smooth horizontal scrolling of long node names/protocols
├── tooltip.rs       # Custom iced Widget (StillTooltip) showing tooltips after 1.3s of cursor stillness
    ├── icons.rs         # Cached Canvas vector icons & country flags (IconKind, FlagKind)
    ├── icon.rs          # Procedural SDF window (RGBA) & tray (ARGB) icons
    ├── theme.rs         # Tokyo Night color palette & iced widget style functions
    ├── themes.rs        # 27 built-in wallpaper theme presets & thumbnails (include_bytes!)
    ├── crypto.rs        # AES-256-GCM subscription encryption via OS keyring or local .master.key fallback
    ├── model.rs         # Serializable data models (Node, RouteRule, OutboundProtocol, TunnelMode, monitor auto-scale, defaults)
    ├── storage.rs       # Atomic XDG persistence (~/.config/animeshield/: settings.cfg, nodes.json, routing.json, subscriptions.json, bg_cache.bin, bg_blur.bin)
    ├── daemon.rs        # Unix socket / Windows TCP IPC (DaemonCmd, DaemonResp, DaemonSnapshot with logs_seq/pings_seq), xray & tray lifecycle
    ├── xray.rs          # Embedded core SHA-256 sync, hardened pkexec TUN helper (v8), GOMEMLIMIT/GOGC, config.json builder, TUN-bypass ping, link/sub parsers
    └── tray.rs          # ksni StatusNotifierItem tray controller (Linux) / tray-icon + muda (Windows)
```

## Build, Test, and Verification

Run all checks from the repository root:

```bash
cargo check
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

- Existing unit tests cover `xray` (link/subscription parsing, Hysteria2, FakeDNS & `Global` preset config generation, `/proc/net/route` & direct DNS packet parsing, SHA-256, emoji sanitization), `storage` (XDG `PersistedState` & `BgCache` roundtrip, autostart desktop entry), `crypto` (AES-256-GCM roundtrip & plaintext passthrough), `i18n` (matching `en.json`/`ru.json` keys & POSIX lang tag parsing), `themes` (27 unique presets & valid JPEG checks), and `icon` (RGBA icon rendering).
- Keep `cargo test` and `cargo clippy --all-targets -- -D warnings` passing with zero warnings after every change.

## Versioning & Packaging

- **Always bump the version** in both `Cargo.toml` (`version`) and `PKGBUILD` (`pkgver`) when making changes to the application.
- Keep `Cargo.lock` in sync when `Cargo.toml` version changes (running `cargo check` or `cargo test` updates it automatically).
- `PKGBUILD` sets `BUILDDIR="$startdir/target/makepkg"` when invoked from the repo root so `makepkg` never touches `src/`.
- **CI & Releases (`.github/workflows/build.yml`):**
  - Builds Arch (`.pkg.tar.zst`), Debian/Ubuntu (`.deb`), Fedora/RHEL/openSUSE (`.rpm`), and Windows (`.exe`) packages using Node.js 24 actions (`actions/checkout@v6`, `actions/upload-artifact@v6`, `actions/download-artifact@v7`, `softprops/action-gh-release@v3`).
  - **Only triggers on `v*` tag pushes or manual `workflow_dispatch`** — ordinary pushes to `main` do not rebuild.
  - To publish a new release: bump `Cargo.toml`, `Cargo.lock`, and `PKGBUILD`, commit, push `main`, then create and push the matching tag (`git tag vX.Y.Z && git push origin vX.Y.Z`).

## UI & Layout Conventions (`src/app.rs`, `src/glass.rs`, `src/theme.rs`, `src/icons.rs`, `src/marquee.rs`)

- **Responsive sizing & scale (`ui_scale_pct`, `75%`–`150%` + `monitor_scale`):**
  - `AnimeShieldApp::scale_factor` applies `(ui_scale_pct / 100.0).clamp(0.75, 1.50)` and font sizes scale by `monitor_scale`. All panes, titlebar, sidebar, and modals must remain usable down to `780x520` and narrow effective widths.
  - Compute available content width (`window_size.width - sidebar_w - 68.0`) scaled by `monitor_scale` before choosing horizontal vs stacked layouts (as in `view_tunnel_pane` and `view_routing_pane`).
- **Frosted Glass (`src/glass.rs`):**
  - `GlassPanel` renders the blurred wallpaper slice, then calls `renderer.with_layer(visible, ...)` to draw the dark tint, border, and children above the image (`iced_wgpu` batches quads before images inside the same layer).
  - Avoid wrapping every inner list item in a `GlassPanel`; use lightweight `container` styles (`theme::section_card_style`) inside scrollable panels.
- **Legibility & Icons:**
  - Prefer opaque palette constants (`FG`, `FG_DIM`, `FG_MUTED`, `COMMENT`) from `src/theme.rs` over low-alpha text on frosted glass.
  - Use cached vector painters in `src/icons.rs` (`icons::icon`, `icons::flag`) instead of emoji/tofu glyphs in UI chrome.
- **Background Cache (`bg_cache.bin` + `bg_blur.bin`) & Memory:**
  - Whenever decoding a new wallpaper (`spawn_bg_decode`, `Message::ApplyTheme`, or `Message::PickBackground`), always save both `storage::save_bg_cache(&cache)` and `storage::save_bg_blur_cache(...)` so restarts never reuse a stale blur buffer from a previous wallpaper with the same thumbnail dimensions.
  - Decode sharp wallpapers capped by `bg_max_dim(window_size, monitor_scale)` (`1280..=1920`), stream `save_bg_cache`/`load_bg_cache` without duplicate full-file buffers, read blur thumbnails on demand via `storage::load_bg_thumb_rgba()`, and call `xray::release_rodata_pages(...)` after decoding embedded theme JPEGs/thumbnails.
  - Keep `configure_glibc_allocator()` (`M_MMAP_THRESHOLD=256 KiB`, `M_ARENA_MAX=2`) in `src/main.rs` and `trim_heap()` (`malloc_trim(0)`) after wallpaper changes on Linux to prevent glibc arena retention of freed RGBA buffers.
  - Reuse `ipc-worker` (`spawn_ipc`) for periodic daemon ticks and `img-worker` (`spawn_image_work`) for image decode/blur instead of spawning fresh OS threads per tick/click.
- **Logs (`text_editor`):**
  - Only rebuild `logs_content` when `logs_follow_end` is enabled (or when the user clicks "В конец" / switches to `Pane::Logs`) so reading earlier log lines does not jump scroll position or clear selection. Clear `logs_content` (and set `logs_dirty = true`) when leaving `Pane::Logs` to avoid keeping a duplicate copy in RAM.

## Persistence, IPC & TUN Rules

- All runtime config and state live under `$XDG_CONFIG_HOME/animeshield` (`~/.config/animeshield`): `settings.cfg`, `nodes.json`, `routing.json`, `subscriptions.json`, `.master.key`, `config.json`, `background.img`, `bg_cache.bin`, `bg_blur.bin`, `proxy.env`, `daemon.lock`, `daemon.sock` (or `daemon.endpoint` on Windows).
- Xray launches pass `GOMEMLIMIT=48MiB` and `GOGC=50` on all paths (direct spawn, hardened helper `# animeshield-tun-helper-v8`, and fallback privileged script).
- Use `persist_and_reload(restart_if_active)` only for changes that affect the daemon/Xray (`selected_id`, `tunnel_mode`, `rules`, ports, DNS, TUN, proxy/auth settings). Use `persist_visual_only()` for pure UI settings (`panel_alpha_pct`, `panel_blur_px`, `bg_dim_pct`, `fit_mode`, `corner_radius`, `ui_scale_pct`, `show_emojis`, `show_hidden_nodes`, ping color thresholds, wallpaper changes).
- `DaemonCmd::GetSnapshotSince { logs_seq, pings_seq }` returns `logs: Option<...>` and `pings: Option<...>` incrementally; keep polling payloads minimal.
- Local inbound ports (`socks_port`, `http_port`) must stay within `1024..=65535` to match the hardened `pkexec` TUN helper validation (`src/xray.rs`).
- Never block the single-threaded daemon loop on slow external commands (`apply_system_proxy` runs on a background thread guarded by `proxy_lock` and `proxy_gen`).
- Preserve `geoip:private` / private LAN bypass rules so TUN mode does not break local network access.
- Never hardcode or commit user-specific paths, credentials, or subscription URLs.

## Git Workflow

- Create clean git commits as snapshots after completing logical units of work.
- Do not stage generated `.pkg.tar.zst` build artifacts unless explicitly requested.
