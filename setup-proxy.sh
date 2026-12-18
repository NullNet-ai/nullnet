#!/bin/bash
set -euo pipefail

apt-get update
apt-get install -y protobuf-compiler pkg-config libssl-dev build-essential
if [[ ${NULLNET_SKIP_PULL:-} != 1 ]]; then git pull; fi
cargo build -p nullnet-proxy --release
cp members/nullnet-proxy/nullnet-proxy.service /etc/systemd/system/
systemctl enable nullnet-proxy
systemctl restart nullnet-proxy
