#!/bin/bash
set -euo pipefail

node_compatible() {
  command -v npm >/dev/null && command -v node >/dev/null && node -e '
    const [major, minor] = process.versions.node.split(".").map(Number);
    process.exit((major === 20 && minor >= 19) || (major === 22 && minor >= 13) ||
      (major === 23 && minor >= 5) || major >= 24 ? 0 : 1);
  '
}

apt-get update
apt-get install -y protobuf-compiler pkg-config libssl-dev cmake build-essential
if [[ ${NULLNET_SKIP_PULL:-} != 1 ]]; then git pull; fi
if ! node_compatible; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y nodejs
  node_compatible
fi
cargo build -p nullnet-server --release
cp members/nullnet-server/nullnet-server.service /etc/systemd/system/
systemctl enable nullnet-server
systemctl restart nullnet-server
