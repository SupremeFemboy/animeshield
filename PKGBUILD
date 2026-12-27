# Maintainer: Supreme Femboy
pkgname=animeshield
pkgver=1.0.5
pkgrel=1
pkgdesc="Tokyo Night frosted-glass Xray-core VPN/proxy client with persistent tray daemon"
arch=('x86_64')
url="https://github.com/RustBlyat/animeshield"
license=('GPL-3.0-only')
depends=(
    'dbus'
    'gcc-libs'
    'glibc'
    'hicolor-icon-theme'
    'libglvnd'
    'libx11'
    'libxcursor'
    'libxi'
    'libxkbcommon'
    'wayland'
)
makedepends=('cargo')
optdepends=(
    'polkit: Privileged TUN mode via pkexec'
    'xdg-desktop-portal: Native file dialogs for wallpapers and custom xray binaries'
    'noto-fonts: Recommended UI sans-serif font'
    'noto-fonts-emoji: Full-color emoji support in node names'
    'ttf-jetbrains-mono: Recommended monospace font'
    'jq: Lightweight JSON sanitization for privileged TUN helper (fallback: python3)'
)
options=(!debug !lto)
source=()
sha256sums=()

# Keep makepkg's srcdir/pkgdir under target/makepkg so running makepkg from the
# repository root never deletes or overwrites the Rust src/ directory.
if [[ -n "${startdir:-}" && ( -z "${BUILDDIR:-}" || "$BUILDDIR" -ef "$startdir" ) ]]; then
    BUILDDIR="$startdir/target/makepkg"
fi

pkgver() {
    sed -n 's/^version = "\(.*\)"/\1/p' "$startdir/Cargo.toml" | head -n1
}

prepare() {
    cd "$startdir"
    export RUSTUP_TOOLCHAIN=stable
    cargo fetch --target "$(rustc -vV | sed -n 's/host: //p')"
}

build() {
    cd "$startdir"
    export RUSTUP_TOOLCHAIN=stable
    export CARGO_TARGET_DIR=target
    cargo build --release
}

# check() {
#     cd "$startdir"
#     export RUSTUP_TOOLCHAIN=stable
#     export CARGO_TARGET_DIR=target
#     cargo test --release
# }

package() {
    cd "$startdir"
    install -Dm755 "target/release/$pkgname" "$pkgdir/usr/bin/$pkgname"
    install -Dm644 "README.md" "$pkgdir/usr/share/doc/$pkgname/README.md"

    install -dm755 "$pkgdir/usr/share/applications"
    cat > "$pkgdir/usr/share/applications/$pkgname.desktop" << 'EOF'
[Desktop Entry]
Type=Application
Name=AnimeShield
GenericName=Xray Proxy & TUN Client
Comment=Tokyo Night frosted-glass Xray-core client
Exec=animeshield
Icon=animeshield
Terminal=false
Categories=Network;Utility;
StartupWMClass=animeshield
Keywords=vpn;xray;vless;vmess;trojan;shadowsocks;hysteria;proxy;tun;
EOF
    chmod 644 "$pkgdir/usr/share/applications/$pkgname.desktop"

    install -dm755 "$pkgdir/usr/share/icons/hicolor/scalable/apps"
    cat > "$pkgdir/usr/share/icons/hicolor/scalable/apps/$pkgname.svg" << 'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#1f2335"/>
      <stop offset="100%" stop-color="#16161e"/>
    </linearGradient>
    <radialGradient id="aura" cx="50%" cy="46%" r="48%">
      <stop offset="0%" stop-color="#7aa2f7" stop-opacity="0.34"/>
      <stop offset="100%" stop-color="#7aa2f7" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="rim" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#7aa2f7"/>
      <stop offset="100%" stop-color="#7dcfff"/>
    </linearGradient>
    <linearGradient id="gem" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#7dcfff"/>
      <stop offset="100%" stop-color="#bb9af7"/>
    </linearGradient>
  </defs>
  <rect x="16" y="16" width="224" height="224" rx="52" fill="url(#bg)" stroke="#7aa2f7" stroke-opacity="0.42" stroke-width="3"/>
  <rect x="16" y="16" width="224" height="224" rx="52" fill="url(#aura)"/>
  <path d="M128 52 L192 78 V126 C192 167 165 196 128 210 C91 196 64 167 64 126 V78 Z" fill="#1a213a" fill-opacity="0.88" stroke="url(#rim)" stroke-width="8" stroke-linejoin="round"/>
  <path d="M128 90 L156 128 L128 166 L100 128 Z" fill="url(#gem)" fill-opacity="0.94"/>
</svg>
EOF
    chmod 644 "$pkgdir/usr/share/icons/hicolor/scalable/apps/$pkgname.svg"
}
