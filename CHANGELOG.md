# Changelog

All notable changes to AnimeShield are documented in this file.

## [1.0.2] - 2026-12-23

### Changed
- Updated embedded **Xray-core** from `v26.11.9` to `v26.12.22` (`cb0b20e`, `go1.27.5`) for Linux and Windows (`xray`, `xray.exe`, `geoip.dat`, `geosite.dat`), verified against official SHA2-256 digests.
- Updated Xray-core version references in `README.md` and `README.ru.md`.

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
