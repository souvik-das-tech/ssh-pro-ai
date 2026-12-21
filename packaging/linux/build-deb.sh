#!/usr/bin/env bash
# Build a .deb for Ubuntu / Debian: target/deb/ssh-pro-ai_<version>_<arch>.deb
# Run on Linux (or WSL / Docker) with Rust installed:  packaging/linux/build-deb.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
arch=$(dpkg --print-architecture)
cargo build --release --locked
root=target/deb/pkg
rm -rf "$root"
install -Dm755 target/release/sshpro "$root/usr/bin/sshpro"
install -Dm644 web/icon.png "$root/usr/share/icons/hicolor/256x256/apps/ssh-pro-ai.png"
install -Dm644 packaging/linux/ssh-pro-ai.desktop "$root/usr/share/applications/ssh-pro-ai.desktop"
install -Dm644 packaging/linux/sshpro.service "$root/lib/systemd/system/sshpro.service"
install -Dm644 packaging/linux/sshpro.default "$root/etc/default/sshpro"
install -Dm644 LICENSE "$root/usr/share/doc/ssh-pro-ai/copyright"
mkdir -p "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<CONTROL
Package: ssh-pro-ai
Version: $version
Section: admin
Priority: optional
Architecture: $arch
Depends: libc6, ca-certificates
Recommends: xdg-utils
Maintainer: Souvik Das <noreply@users.noreply.github.com>
Homepage: https://github.com/souvik-das-tech/ssh-pro-ai
Description: SSH Pro AI - many SSH servers in one window with an AI ops assistant
 Real SSH terminals, parallel commands, an AI ops assistant that asks before it
 changes anything, and an MCP server mode. Run "sshpro" for the desktop UI in your
 browser, or enable the "sshpro" service to run it as a web service.
CONTROL
echo "/etc/default/sshpro" > "$root/DEBIAN/conffiles"
install -m755 packaging/linux/postinst "$root/DEBIAN/postinst"
install -m755 packaging/linux/prerm "$root/DEBIAN/prerm"
out="target/deb/ssh-pro-ai_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$root" "$out"
echo "Built: $out"
