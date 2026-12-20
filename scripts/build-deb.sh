#!/usr/bin/env bash
# Build a .deb package with dpkg-deb (no root, no debhelper needed).
#
#   scripts/build-deb.sh [--release|--debug]
#
# Output: target/packages/multinet-local_<version>_amd64.deb
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022   # package files 0644, directories 0755, whatever the builder's umask is
PROFILE=release
[[ "${1:-}" == "--debug" ]] && PROFILE=debug
VERSION=$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)"/\1/')
ARCH=$(dpkg --print-architecture 2>/dev/null || echo amd64)

./scripts/cargo-mem.sh build --profile "$PROFILE" -p multinet-daemon -p multinet-cli -j 3

OUT=target/packages
PKG=$OUT/multinet-local_${VERSION}_${ARCH}
rm -rf "$PKG"
mkdir -p "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/usr/lib/systemd/user" \
         "$PKG/usr/share/applications" "$PKG/usr/share/icons/hicolor/scalable/apps" \
         "$PKG/usr/share/doc/multinet-local"
BIN_DIR=target/$PROFILE
[[ "$PROFILE" == "release" ]] && BIN_DIR=target/release
strip "$BIN_DIR/multinetd" "$BIN_DIR/multinetctl"
cp "$BIN_DIR/multinetd" "$BIN_DIR/multinetctl" "$PKG/usr/bin/"
cp packaging/linux/multinet-local.service "$PKG/usr/lib/systemd/user/"
cp packaging/linux/multinet-local.desktop "$PKG/usr/share/applications/"
cp packaging/linux/multinet-local.svg "$PKG/usr/share/icons/hicolor/scalable/apps/"
cp README.md "$PKG/usr/share/doc/multinet-local/"
cp LICENSE-MIT "$PKG/usr/share/doc/multinet-local/copyright-MIT"
cp LICENSE-APACHE "$PKG/usr/share/doc/multinet-local/copyright-APACHE"

DEPS="libc6, libssl3"
if ldd "$BIN_DIR/multinetd" | grep -q 'libxdo'; then DEPS="$DEPS, libxdo3"; fi
cat > "$PKG/DEBIAN/control" <<EOF
Package: multinet-local
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: $DEPS
Maintainer: MultiNet Local contributors
Installed-Size: $(du -sk "$PKG" | cut -f1)
Description: link-aware segmented downloader, multipath local proxy and fast failover
 MultiNet Local uses several internet connections at once: it downloads one file in
 segments over every healthy link (when the server supports HTTP Range), offers a local
 SOCKS5 / HTTP CONNECT proxy that spreads connections across links, and moves work to the
 remaining links when one goes down.
 It does not bond a single TCP stream; that needs a cooperating endpoint on the far side.
 Runs as a per-user systemd service; no root required.
EOF
cat > "$PKG/DEBIAN/copyright" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Name: multinet-local
License: MIT OR Apache-2.0
 This package ships the combined work under either license at your option.
 See /usr/share/doc/multinet-local for the full texts.
EOF
# Maintainer scripts stay inert when installing into an alternative root (dpkg --root/--instdir)
# and never fail an upgrade because systemd is absent or the user session is gone.
for s in postinst prerm postrm; do cp "packaging/linux/$s" "$PKG/DEBIAN/$s"; chmod 755 "$PKG/DEBIAN/$s"; done

mkdir -p "$OUT"
dpkg-deb --build --root-owner-group "$PKG" "$OUT/multinet-local_${VERSION}_${ARCH}.deb" 2>/dev/null \
  || dpkg-deb --build "$PKG" "$OUT/multinet-local_${VERSION}_${ARCH}.deb"
echo "built $OUT/multinet-local_${VERSION}_${ARCH}.deb"
dpkg-deb --info "$OUT/multinet-local_${VERSION}_${ARCH}.deb" | sed -n '1,12p'
