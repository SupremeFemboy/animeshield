# Changelog

All notable changes to AnimeShield are documented in this file.

## [1.0.5] - 2026-12-27

### Fixed
- **TUN helper `jq` validator returning `true` instead of JSON (`xray.rs`, helper `v9`):** Fixed `jq -e '... and .'` (in `jq`, `and` always evaluates to a boolean, so `config.json` was overwritten with literal `true`). Now validates into `as $ok`, sanitizes `.log` via `|=`, and outputs the sanitized JSON object on success (or calls `error(...)` on failure). Bumped marker to `# animeshield-tun-helper-v9` so existing `v8` helpers auto-upgrade.
- **Marquee vertical alignment (`marquee.rs`):** Pass top-left coordinates (`top_y`) and `Vertical::Top` to `fill_paragraph` so node names and protocols are no longer clipped vertically.
- **Xray 26.12.22 Multiplex migration (`xray.rs`, `model.rs`):** Replaced ignored legacy `out["mux"]` with `settings.multiplex` for `VLESS` (without XTLS `flow`) and `VMess` outbounds, verified with `xray run -test`.
- **FakeDNS with `Sniffing` off & local inbounds (`xray.rs`):** Keep `tun-in` FakeDNS `destOverride` enabled whenever `fakedns` is active (even if protocol sniffing is turned off), and also enable `fakedns` `destOverride` on `socks-in` and `http-in` during TUN mode so local proxy clients resolve FakeDNS addresses properly.
- **TUN teardown & orphan route cleanup (`xray.rs`, helper `v8`):** Save validated TUN interface name in `$TMP_DIR/tun_name`, delete leftover `0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1` routes and the TUN interface in `cleanup()` on `EXIT`/`INT`/`TERM`/`HUP`, close inherited `fd 0`/`fd 3` for the child `xray` process, increase graceful `SIGTERM` wait to `1.5s` (`2.5s` EOF wait in `XrayProcess::stop()`), and send `SIGTERM` instead of `SIGKILL` on double-signal shutdown.
- **Rapid TUN restart race (`daemon.rs`):** Wait briefly (up to `1.5s`) for the previous TUN interface to disappear from `/sys/class/net/` before spawning a new `xray` in TUN mode.
- **Direct outbound IPv4-only mode (`xray.rs`):** Set `direct` outbound `sockopt.domainStrategy` to `UseIPv4` when `setting_ipv6` is disabled (instead of always `UseIP`).
- **Case-insensitive `geoip:private` FakeDNS protection (`xray.rs`):** Match `geoip:private` with `eq_ignore_ascii_case` so FakeDNS pool IPs (`198.18.0.0/15`, `2001:2::/48`) are always routed to `proxy` before `geoip:private -> direct`.
- **Direct DNS resolution for `direct_domains` (`xray.rs`):** Tag the `direct_domains` DNS server entry as `dns-direct` and route `inboundTag: ["dns-direct"]` to `direct`, so direct domains resolve even when the proxy server is slow or unreachable.

### Added
- **JSON localization system (`i18n.rs`, `assets/locales/{en,ru}.json`, `app.rs`, `storage.rs`, `tooltip.rs`):** Added built-in English (`en.json`) and Russian (`ru.json`) localizations with automatic system language detection (`LC_ALL` → `LC_MESSAGES` → `LANG`), a live language selector in **Settings → General** (`language` in `settings.cfg`, defaults to `auto`), and easy extensibility via custom `~/.config/animeshield/locales/*.json` files.
- **Delayed hover tooltips (`tooltip.rs`, `app.rs`, `storage.rs`, `theme.rs`):** Added a custom `StillTooltip` widget that appears after **1.3 s of cursor stillness** (resetting on movement/click/scroll) for non-obvious parameters (`TUN`/`System Proxy`/`Manual`, `Sniffing`, `AdBlock`, `Mux`, `DNS`, `Final`, `Allow LAN`, `Log level / uTLS`, `TUN MTU / name`, `FakeDNS`, `IPv6`, `HWID`, `Sniffing routeOnly`, `Kill Switch`, `Mux concurrency`, and hide node card). Added a **`Show hover tooltips`** toggle in **Settings → General** (`show_tooltips` in `settings.cfg`).

### Changed
- **Performance & footprint optimizations (`i18n.rs`, `marquee.rs`, `tooltip.rs`, `app.rs`, `Cargo.toml`):**
  - Made `i18n::tr()` lock-free and zero-allocation by returning `&'static str` from pre-merged locale maps behind an `AtomicPtr` (eliminates 100+ `RwLock::read()` + `String::clone()` calls per frame).
  - Cached the shaped `Paragraph` in `MarqueeText` state and used `fill_paragraph` instead of cloning strings and re-shaping text twice per frame.
  - Hover-only marquee scrolling (`marquee.rs`, `app.rs`): long node names and protocols now truncate with `…` when idle and scroll only while hovered, eliminating idle 30 FPS `MarqueeTick` wakeups.
  - Built `StillTooltip` popup widget trees lazily only when open (zero `container`/`text` allocation on idle frames).
  - Raised idle daemon polling interval from `500 ms` to `1000 ms` (keeping `80 ms` while connecting).
  - Avoided a redundant `to_rgba8()` copy in `decode_to_bg_cache()` for images already decoded as `RgbaImage`.
  - Trimmed `image` crate codecs to `png`, `jpeg`, and `webp`, and enabled `lto = "fat"` for release builds.
- **Transparent group selector (`theme.rs`):** Switched `tn_pick_list_style` (`All groups`) background to `Color::TRANSPARENT` so the frosted sidebar panel itself shows through.
- **Auto-reconnect limit (`daemon.rs`):** Reduced maximum automatic reconnection attempts from `5` to `2` (stopping after 2 failed attempts instead of retrying 5 times).
- **Lock connect button position (`app.rs`, `storage.rs`):** Added a `Lock` / `Locked` toggle button in **Settings → Connect Button** (persisted as `orb_locked` in `settings.cfg`) that prevents accidental drag-repositioning when holding the connect button.
- **Prefer `jq` over `python3` in TUN helper (`xray.rs`, `PKGBUILD`, `.github/workflows/build.yml`):** Check `jq` first for faster, lighter JSON validation (with `python3` as fallback); updated `PKGBUILD` `optdepends` and `.deb`/`.rpm` `Recommends` to list `jq`.
- **Hide unsupported toggles (`app.rs`, `model.rs`):** Added `Node::supports_mux()`; hide the `Mux` toggle and `Mux concurrency` slider when the selected outbound does not support `settings.multiplex`, and hide the `AdBlock` toggle when no enabled `category-ads-all` routing rule is present.

### Docs
- Updated `AGENTS.md` (TUN helper marker `v9`), `README.md`, and `README.ru.md` (`jq` optional dependency and FakeDNS/DNS notes).

## [1.0.4] - 2026-12-25

### Security & Hardening (`pkexec` / `polkit` helper `v6`)
- **Complete `is_tun_helper_ready` verification (`xray.rs`):** Now checks that `/usr/local/bin/animeshield-xray-tun`, `/usr/local/lib/animeshield/xray`, and `/etc/polkit-1/rules.d/49-animeshield-xray.rules` all exist as regular `root`-owned non-group/world-writable files, matches `# animeshield-tun-helper-v6` as an exact line, verifies baked-in `DATA_DIR` matches the current `$XDG_CONFIG_HOME/animeshield`, and verifies the polkit rule matches the invoking user and helper path.
- **Spoof-resistant username & domain account support (`xray.rs`):** Resolve invoking username via `getpwuid(getuid())` (falling back to `$USER`/`$LOGNAME`), derive/override `USERNAME` from `$PKEXEC_UID` inside the root installer, and allow `@` in usernames (e.g., AD/SSSD/LDAP accounts).
- **Mandatory SHA-256 & symlink protection (`xray.rs`):** Require `sha256sum` during helper installation (fail closed if missing), copy with `cp -Pf` and verify SHA-256 on the root-owned `.tmp` copies of `xray`, `geoip.dat`, and `geosite.dat` before atomic `mv`, and bound `jq` fallback reads via `head -c 2097153 < "$SRC_CFG"`.
- **Stricter config validation (`xray.rs`):** Validate `tun` inbound `settings.name` against `^[A-Za-z0-9_.-]{1,15}$` and disallow `freedom` outbound `settings.redirect` in both Python and `jq` validators.
- **Safe PID termination (`xray.rs`):** Guard `kill -KILL "$XPID"` with `kill -0 "$XPID"` in the root wrapper to avoid PID-reuse races, wait up to `1.5s` for clean EOF shutdown on `pkexec`, and avoid pointless unprivileged `kill()` (`EPERM`) on setuid `pkexec`.

### Fixed
- **Stop repeated `pkexec` password prompts (`daemon.rs`):** Do not auto-reconnect on helper install/validation failures (`animeshield-tun:`, read-only `/usr`, SHA-256 failure, missing `python3`/`jq`) and clear `was_connected`.
- **Accurate `pkexec` exit code handling (`daemon.rs`):** Separate exit `126` (user dismissed auth) from `127` (hint to install/start a polkit auth agent on minimal WMs like Hyprland/Sway/i3 when `no authentication agent` is reported, without wiping `tun_authorized`).
- **Skip `is_tun_helper_ready` as `root` (`daemon.rs`):** Avoid calling helper readiness checks or mutating `tun_authorized` when already running with `geteuid() == 0`.
- **Routing rule IP/domain auto-migration (`xray.rs`, `model.rs`, `storage.rs`, `app.rs`):** Auto-move misplaced domains/hostnames from the `ips` field into `domains` during Xray config generation, on rule save in the modal, and on loading `routing.json` (including disabled rules), persisting the cleaned file automatically.

### Docs
- Removed local absolute path from `AGENTS.md`, updated `git clone` URLs to `SupremeFemboy/animeshield`, and removed obsolete routing preset documentation from `README.md`, `README.ru.md`, and `AGENTS.md`.

## [1.0.3] - 2026-12-24

### Fixed
- **Xray 26.12.22 flat outbound schema (`xray.rs`):** Migrated `vless`, `vmess`, `trojan`, and `shadowsocks` outbound configs from removed `settings.vnext` / `settings.servers` to flat `settings` (`address`, `port`, ... directly in `settings`). Updated JSON outbound importer to accept both flat and legacy formats.

## [1.0.2] - 2026-12-23

### Changed
- Updated embedded **Xray-core** from `v26.11.9` to `v26.12.22` (`cb0b20e`, `go1.27.5`) for Linux and Windows (`xray`, `xray.exe`, `geoip.dat`, `geosite.dat`), verified against official SHA2-256 digests.
- Updated Xray-core version references in `README.md` and `README.ru.md`.

### Fixed
- **Keyring safety (`crypto.rs`):** Generate a new master key only on `keyring::Error::NoEntry`; never overwrite an existing locked/unavailable keyring key, and cache the key in `OnceLock`.
- **Privileged TUN hardening (`xray.rs`):** Refuse `pkexec` TUN execution for arbitrary non-embedded binaries, verify embedded `xray` SHA-256 via `sha256sum` before installing to `/usr/local/lib/animeshield/`, loop `os.fdopen` reads in the Python validator, and validate `log.loglevel` in the `jq` fallback.
- **Settings/runtime split (`storage.rs`, `daemon.rs`):** Moved daemon-owned fields (`was_connected`, `tun_authorized`, `sub_*_gb`) into `runtime.cfg` so concurrent GUI and daemon writes no longer clobber each other.
- **Encrypted `sub_url` (`storage.rs`):** `sub_url` in `settings.cfg` is now encrypted with AES-256-GCM (backwards-compatible with legacy plaintext).
- **Wallpaper cache races (`app.rs`, `storage.rs`):** Moved `PickBackground` decoding/saving onto `img-worker`, incremented `bg_gen` only after a file is picked, rejected stale `bg_blur.bin` older than `bg_cache.bin`, and eliminated the empty-buffer panic / extra clone in `blur_rgba_buf`.
- **Subscription races (`app.rs`):** Added `sub_fetch_gen` to ignore stale responses after deletion, update footer traffic only for the active subscription, and clear `selected_group` in `DeleteSubscription`.
- **Windows daemon hardening (`daemon.rs`):** Replaced predictable IPC token generation with `OsRng` and added a `daemon.lock` single-instance guard.
- **Dirty input handling (`app.rs`):** Split `flush_dirty_inputs` into `(visual_changed, core_changed)` so ping color thresholds don't restart Xray, and reset invalid port/`tun_name` inputs with a notification.
- **Rule parsing & FakeDNS (`xray.rs`, `model.rs`):** Made legacy rule prefixes (`network:`, `port:`, `process:`, `protocol:`, `inbound:`, `geoip:`, `geosite:`) case-insensitive, reused brace-aware `split_rule_tokens` for `{1,3}` regex rules, stopped converting `+` to space in share link query parameters, and added IPv6 FakeDNS pool `2001:2::/48` detection.
- **Fail-closed subscription encryption (`crypto.rs`, `storage.rs`):** Added `try_encrypt_string` so `subscriptions.json` is never silently overwritten with plaintext on encryption failure; `backup_corrupt_file` now preserves previous backups with timestamps.
- **Daemon reliability (`daemon.rs`, `tray.rs`):** Prefer `$XDG_RUNTIME_DIR/animeshield/daemon.sock` without panicking on long paths, tightened `core_started` log detection, cleared `was_connected` on `saw_tun_perm_err`, guarded overlapping `start_probe()`, reduced IPC stall bounds, and added logging + periodic retry for `ksni` tray startup.
- **GUI responsiveness & layout (`app.rs`):** Routed non-exit IPC (`persist_and_reload`, `ClearLogs`, `ToggleConnect`, `SelectNode`, `SetTunnelMode`) through `ipc-worker`, added `connect_in_flight` guard, decoded 27 theme thumbnails asynchronously on `img-worker`, gated `ToggleHideIps` log sync to `Pane::Logs`, guarded `ProcListLoaded`, unified `sidebar_width()`, and clipped overflowing chips/background names.
- **Minor fixes & cleanup (`xray.rs`, `storage.rs`, `daemon.rs`, `crypto.rs`, `icons.rs`, `icon.rs`, `app.rs`):** Made `host_from_url` case-insensitive, fell back `realitySettings.serverName` to `host`, sent HWID headers in `fetch_subscription_traffic`, checked DNS `rclass == 1`, rejected empty `add`/`method`/`password` in `vmess`/`ss`, removed leftover `demo_ids` filter from `save_custom_nodes`, guarded bare filenames in `atomic_write_with`, reported clean IPC EOF errors, avoided bumping `pings_seq` when unchanged on reload, highlighted `[ERR]`/`[ERROR]` in logs, guarded `render_app_icon_rgba(0, ...)`, used `w.min(h)` for `Power`/`Refresh` icons, removed dead `search_query` state, and expanded `crypto.rs` unit tests for malformed `enc:v1:` inputs.

### Performance
- **Core & network (`xray.rs`, `crypto.rs`):** Cached master key in `OnceLock`, cached `is_tun_helper_ready()` SHA-256 by `(len, mtime)`, reused a shared `OnceLock<ureq::Agent>` for subscription HTTP calls, added shared DNS cache across ping workers in `measure_nodes_latency()`, switched `/proc/<pid>` ownership checks to a single `stat()` (`MetadataExt::uid()`), and made `base64_decode()` single-pass without intermediate `compact: String` / `clean: Vec<u8>` allocations.
- **Daemon & storage (`daemon.rs`, `main.rs`, `storage.rs`):** Added lightweight `DaemonCmd::GetWindowInit` so GUI startup no longer fetches full logs/pings just for window dimensions; switched daemon `logs` to `VecDeque` for O(1) rotation; avoided allocating `node.name` in `sync_tray()` when unchanged; streamed `save_bg_blur_cache()` and single-buffered `load_bg_blur_cache()`.
- **GUI (`app.rs`):** Avoided cloning `thumb_rgba` before Gaussian blur, returned `Cow<'_, str>` from `mask_sensitive()` (zero extra copy when `hide_ips` is off), and relaxed marquee scrolling ticks from `16ms` to `33ms` (~30 FPS).

### CI
- GitHub Releases now pull release notes directly from `CHANGELOG.md` instead of only linking to the commit history.

## [1.0.1] - 2026-12-21

### Removed
- Removed placeholder template nodes (`default_nodes()`) shown when no subscription or custom link was imported; the sidebar now shows an empty-state prompt instead.
- Removed unused routing presets (`Smart RU`, `Global`, `Streaming`, `Custom`) from UI, config model, and Xray config generation while keeping user rules, `DNS`, `Final`, and private LAN bypass rules intact.

### Fixed
- Hardened subscription parsing: strip UTF-8 BOM, match share link schemes case-insensitively, support JSON arrays of Xray config objects (`[{ "outbounds": [...] }]`), and decode `profile-title` (`base64:` case-insensitively, percent-decoding, and URL `#fragment` fallback).

### Docs
- Added screenshots to `README.md` and `README.ru.md` and documented prebuilt GitHub Releases installation.
- Trigger CI builds only on `v*` tag pushes and manual `workflow_dispatch`.

## [1.0.0] - 2026-12-21

### Added
- First public release of AnimeShield (Tokyo Night frosted-glass Xray-core client built with Rust and `iced` `0.14.0`).
- Automated GitHub Actions release pipeline producing Arch (`.pkg.tar.zst`), Debian/Ubuntu (`.deb`), Fedora/openSUSE/RHEL (`.rpm`), and Windows (`.exe`) packages on Node.js 24 actions.

### Changed
- Removed unused `assets/wallpaper/` directory (47 MB, 109 duplicate/unused images).
- Fixed license metadata in `PKGBUILD` to `GPL-3.0-only` to match `LICENSE`.
