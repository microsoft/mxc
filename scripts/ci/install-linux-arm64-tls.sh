#!/usr/bin/env bash
set -euo pipefail

sudo dpkg --add-architecture arm64
. /etc/os-release
sources="$(mktemp)"
trap 'rm -f "$sources"' EXIT
# Keep the host's configured sources unchanged; ARM64 packages come from ports.
for suite in "$VERSION_CODENAME" "$VERSION_CODENAME-updates" "$VERSION_CODENAME-security"; do
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] http://azure.archive.ubuntu.com/ubuntu $suite main universe" >> "$sources"
    echo "deb [arch=arm64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] http://ports.ubuntu.com/ubuntu-ports $suite main" >> "$sources"
done
apt_options=(-o "Dir::Etc::sourcelist=$sources" -o "Dir::Etc::sourceparts=-")
sudo apt-get "${apt_options[@]}" update
sudo apt-get "${apt_options[@]}" install -y --no-install-recommends \
    gcc-aarch64-linux-gnu libc6-dev-arm64-cross libssl-dev:arm64
