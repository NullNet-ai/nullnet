#!/usr/bin/env bash
# Exercise the installer against disposable Git checkouts without root, SSH or systemd.
set -euo pipefail
cd "$(dirname "$0")/.."
source ./setup.sh

invalid() { if "$@"; then fail "Unexpected success: $*"; fi; }
invalid ipv4 0.0.0.0
invalid ipv4 127.0.0.1
invalid ipv4 224.0.0.1
invalid ipv4 255.255.255.255
invalid control_port 2377
invalid control_port 7946
invalid ipv4 10.1.1.256
invalid control_port 8080
invalid control_port 65536
invalid ssh_ports 80,443
invalid ports 22,,443
invalid domain https://example.com
configure <<'INPUT'
52099
ui.example.com
7
9

-

-
INPUT
[[ $events == 9 && -z $in_udp && -z $out_udp ]]
[[ ,$out_tcp, == *,22,* && $out_tcp == *,52099 ]]
[[ ,$in_tcp, == *,2377,7946,* ]]

root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
export root
# On Linux exercise the actual ss filters against a loopback connection.
if [[ $(uname -s) == Linux ]]; then
  python3 - "$root" <<'PYTEST'
import os, pathlib, socket, subprocess, sys
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    host, port = listener.getsockname()
    with socket.create_connection((host, port)) as client, listener.accept()[0] as peer:
        ready = pathlib.Path(sys.argv[1]) / "ready"
        ready.write_text(f"{os.getpid()} false\n")
        subprocess.run(["bash", "-ec", """
            source ./setup.sh
            addr=127.0.0.1
            control=$1
            gateway=false
            ready_file=$2
            connected client "$PPID"
        """, "check", str(port), str(ready)], check=True)
PYTEST
fi

# Run the real enrollment logic and key generator with an isolated home.
(
  export HOME="$root/home"
  setup_key="$HOME/.ssh/nullnet_setup_ed25519"
  declare -A use_setup_key=()
  ssh() {
    [[ $* == *StrictHostKeyChecking=* ]] || return 1
    case $* in
      *existing*) return 0 ;;
      *changed*) echo 'Host key verification failed' >&2; return 1 ;;
      *"-i $setup_key "*)
        [[ -e $root/authorized && $* == *BatchMode=yes* && $* == *StrictHostKeyChecking=yes* ]] ;;
      *) echo 'Permission denied' >&2; return 1 ;;
    esac
  }
  ssh-copy-id() {
    [[ $* == "-o StrictHostKeyChecking=yes -i $setup_key.pub root@fresh" ]] || return 1
    cp "$setup_key.pub" "$root/authorized"
  }
  ensure_ssh existing
  [[ ! -e $setup_key ]]
  if (ensure_ssh changed) 2>/dev/null; then fail "Accepted a changed SSH host key"; fi
  [[ ! -e $setup_key ]]
  ensure_ssh fresh
  ssh-keygen -y -f "$setup_key" | cmp - "$root/authorized"
  ssh-copy-id() { fail "Installed a duplicate key"; }
  ensure_ssh fresh
)
(
  dependencies_ready=0
  apt-get() { echo "$*" >> "$root/packages"; }
  rustup() { echo "$*" >> "$root/tools"; }
  PATH=/home/debian/.cargo/bin:/usr/bin:/bin
  prepare_node
  prepare_node
  [[ :$PATH: == *:/usr/sbin:* && :$PATH: == *:/sbin:* && $PATH != *"/home/debian/"* ]]
  [[ $(grep -c '^update$' "$root/packages") == 1 ]]
  grep -q 'openssh-client' "$root/packages"
  grep -q 'toolchain install stable' "$root/tools"
  grep -q 'toolchain install nightly .*--component rust-src' "$root/tools"
)
repo="$root/manager"
git clone -q --shared . "$repo"
cd "$repo"
export manager="$repo"
state="$root/manager-state"
mkdir "$state"
ready_file=.ready
database=.database
proc=.proc
(
  mkdir "$root/commands"
  cd "$root/commands"
  echo 'modprobe nf_conntrack' > setup-client.sh
  prepare_node() { PATH=$PWD; }
  systemctl() { return 1; }
  addr=10.1.1.1
  stage="Install client"
  set +e
  (set -e; trap 'setup_exit "$?"' EXIT; install_role client) > "$root/failed" 2>&1
  status=$?
  set -e
  [[ $status == 127 ]]
  grep -Fxq 'Failed in setup-client.sh: modprobe nf_conntrack' "$root/failed"
  grep -Fxq '=== NULLNET SETUP FAILED ===' "$root/failed"
  grep -Fxq 'Host: 10.1.1.1' "$root/failed"
  grep -Fxq 'Stage: Install client' "$root/failed"
  grep -Fxq 'Exit code: 127' "$root/failed"
)
# Simulate the component installers, leaving each fixture checkout untouched.
install_role() {
  local role=$1 pid selected=false
  if [[ -f .offline ]]; then exit 255; fi
  if systemctl is-active --quiet "nullnet-$role"; then return; fi
  echo "${PWD##*/} $role" >> "$root/log"
  if [[ $role == server ]]; then
    pid=125
    mkdir -p members/nullnet-server/grpc-tls
    touch .database
    if [[ -e .interrupt ]]; then exit 13; fi
    echo public > members/nullnet-server/grpc-tls/ca-cert.pem
    echo private > members/nullnet-server/grpc-tls/ca-key.pem
  else
    cmp "$manager/members/nullnet-server/grpc-tls/ca-cert.pem" ca-cert.pem
    test "$(wc -l < "members/nullnet-$role/.env")" -eq 2
    pid=124
    if [[ $role == client ]]; then
      pid=123
      if [[ -e .running-proxy ]]; then selected=true; fi
      echo "$pid $selected" > .ready
    fi
  fi
  mkdir -p ".proc/$pid" target/release
  touch "target/release/nullnet-$role"
  ln -sf "$PWD/target/release/nullnet-$role" ".proc/$pid/exe"
  touch ".running-$role"
  if [[ $role == client && -f .disconnect ]]; then exit 255; fi
}

docker() { [[ $1 == info ]]; }
sleep() { :; }
prepare_node() { :; }
ensure_ssh() { :; }
ssh-copy-id() { fail "Unexpected SSH call in test"; }
apt-get() { fail "Unexpected package installation in test"; }
curl() { echo '{"status":"ok"}'; }
timeout() { [[ $2 == openssl ]]; }
systemctl() {
  case $1 in
    is-active) [[ -f .running-${3#nullnet-} ]] ;;
    show) case ${@: -1} in
      nullnet-server) echo 125 ;;
      nullnet-proxy) echo 124 ;;
      nullnet-client) echo 123 ;;
    esac ;;
    *) return 1 ;;
  esac
}
ip() {
  case "$*" in
    "-o -4 addr show") echo "1: eth0 inet ${assigned:-$addr}/24" ;;
    "-4 route get "*) echo "$addr dev eth0 src ${route_src:-$proxy}" ;;
    *) return 1 ;;
  esac
}
ss() {
  if [[ $1 == -Hltn ]]; then
    if [[ $2 == "sport = :${busy:-none}" ]]; then echo occupied; fi
    return 0
  fi
  if [[ -e .offline ]]; then return 0; fi
  if [[ $* == *'sport = :443'* && -e .missing-https ]]; then return 0; fi
  echo 'users:(("fixture",pid=123,fd=7),("proxy",pid=124,fd=9))'
}
git() {
  if [[ $1 == clone ]]; then
    command git clone -q --shared --no-checkout "$root/manager" "${@: -1}"
  else
    command git "$@"
  fi
}
export -f git docker systemctl ss sleep ip
if ! command -v flock >/dev/null; then
  flock() { [[ $1 == -w && $3 == 9 && ! -e $state/locked ]]; }
  export -f flock
fi
node_ssh() {
  [[ $2 == bash && $3 == -s ]]
  sed -e "s|^repo=.*|repo=$root/$1|" -e "s|^state=.*|state=$root/$1-state|" | bash -s
}
initial() {
  printf '10.1.1.1\nworker\n10.1.1.2\ngateway\n\n\n\n\n\n\n\n\n'
}
retry() { printf 'worker\ngateway\n'; }

(
  ensure_ssh() { fail "SSH denied for $1"; }
  if printf '10.1.1.1\nworker\n' | setup_cluster > "$root/early" 2>&1; then
    fail "Accepted unreachable worker"
  fi
  grep -qx 'SSH denied for worker' "$root/early"
)

command git clone -q --shared . "$root/worker"
expect_conflict() {
  local status
  set +e
  initial | (set -e; setup_cluster) > "$root/conflict" 2>&1
  status=$?
  set -e
  [[ $status != 0 && ! -e $root/log ]]
  grep -Fq "$1" "$root/conflict" || { cat "$root/conflict"; exit 1; }
}
assigned=10.1.1.99 expect_conflict 'is not assigned'
busy=50051 expect_conflict 'TCP port 50051'
route_src=10.1.1.99 expect_conflict 'does not use proxy address'
mkdir -p "$root/worker-state"
if command -v flock >/dev/null && ! declare -F flock >/dev/null; then
  (exec 8>"$root/worker-state/deploy.lock"; flock -n 8; expect_conflict 'Another deployment')
else
  touch "$root/worker-state/locked"
  expect_conflict 'Another deployment'
  unlink "$root/worker-state/locked"
fi
echo unrelated > "$root/worker/ca-cert.pem"
expect_conflict 'Conflicting ca-cert.pem'
unlink "$root/worker/ca-cert.pem"
echo unrelated > "$root/worker/members/nullnet-client/.env"
expect_conflict 'Conflicting members/nullnet-client/.env'
unlink "$root/worker/members/nullnet-client/.env"
cp "$root/worker/README.md" "$root/before"
echo unrelated >> "$root/worker/README.md"
expect_conflict 'Local changes on'
grep -qx unrelated "$root/worker/README.md"
cp "$root/before" "$root/worker/README.md"
touch "$root/worker/.disconnect"
initial | setup_cluster > "$root/success"
tail -6 "$root/success" | grep -Fxq '=== NULLNET SETUP SUCCESS ==='
grep -Fxq 'Clients ready: 10.1.1.1 worker gateway' "$root/success"
grep -Fxq 'UI: https://10.1.1.1:8080' "$root/success"
unlink "$root/worker/.disconnect"
[[ -f .running-client ]]
(
  run_remote() { echo "$2" >> "$root/attempts"; return "${failure:-255}"; }
  invalid remote worker preflight client
  failure=13 invalid remote worker install client
  [[ $(cat "$root/attempts") == $'preflight\ninstall' ]]
  if (remote worker install client) 2>/dev/null; then fail "Ignored SSH outage"; fi
  [[ $(grep -cx verify "$root/attempts") == 3 ]]
)
touch "$root/worker/.offline"
set +e
retry | (set -e; trap 'setup_exit "$?"' EXIT; setup_cluster) > "$root/offline" 2>&1
status=$?
set -e
[[ $status != 0 ]]
grep -q 'did not become ready' "$root/offline"
grep -Fxq 'Host: worker' "$root/offline"
grep -Fxq 'Stage: Remote verify (client)' "$root/offline"
if grep -q 'SETUP SUCCESS' "$root/offline"; then fail "False success"; fi
unlink "$root/worker/.offline"
server=members/nullnet-server/.env
[[ $(grep -Ec 'KEY=[a-f0-9]{64}$' "$server") == 4 ]]
[[ $(grep KEY "$server" | cut -d= -f2 | sort -u | wc -l | tr -d ' ') == 4 ]]
grep -qx 'CONTROL_SERVICE_PORT=50051' "$server"
grep -qx 'UI_TLS_DOMAIN=' "$server"
grep -qx 'INGRESS_ALLOW_TCP_PORTS=22,80,443,2377,7946,8000,8080,9001,9443' "$server"
grep -qx 'INGRESS_ALLOW_UDP_PORTS=68,4789,7946' "$server"
grep -qx 'EGRESS_ALLOW_TCP_PORTS=22,53,80,443,2377,7946,9001,50051' "$server"
grep -qx 'EGRESS_ALLOW_UDP_PORTS=53,67,123,4789,7946' "$server"
[[ ! -e $root/worker/members/nullnet-server/.env && ! -e $root/worker/members/nullnet-server/grpc-tls ]]
[[ ! -e members/nullnet-proxy/.env && -e $root/gateway/members/nullnet-proxy/.env ]]
cp "$server" "$root/keys"
cp "$root/log" "$root/expected"
retry | setup_cluster
cmp "$root/keys" "$server"
cmp "$root/log" "$root/expected"
unlink "$root/worker/.running-client"
retry | setup_cluster
echo 'worker client' >> "$root/expected"
cmp "$root/log" "$root/expected"

addr=10.1.1.1
proxy=$addr
check_active client
mv target/release/nullnet-client target/release/old-client
touch target/release/nullnet-client
ln -sf "$PWD/target/release/old-client" .proc/123/exe
if (check_active client) 2>/dev/null; then fail "Accepted a replaced executable"; fi
gateway=false
invalid connected client 456
echo '456 false' > .ready
invalid connected client 123
unlink .ready
invalid connected client 123
echo '123 false' > .ready
connected client 123
if (gateway=true; connected client 123); then fail "Gateway mismatch passed"; fi
touch .missing-https
invalid connected proxy 124
touch .offline
invalid connected client 123
(
  state="$root/solo-state"
  mkdir "$state"
  repo="$root/solo"
  export manager="$repo"
  command git clone -q --shared . "$repo"
  cd "$repo"
  touch .interrupt
  set +e
  printf '10.0.0.1\n\n\n52109\n\n\n\n\n\n\n\n' | (set -e; setup_cluster)
  status=$?
  set -e
  [[ $status == 13 && -e .database && -e members/nullnet-server/grpc-tls/.initializing ]]
  unlink .interrupt
  printf '\n' | setup_cluster
  [[ ! -e members/nullnet-server/grpc-tls/.initializing ]]
  cmp members/nullnet-client/.env members/nullnet-proxy/.env
  grep -qx CONTROL_SERVICE_PORT=52109 members/nullnet-client/.env
  grep -qx CONTROL_SERVICE_PORT=52109 members/nullnet-server/.env
  [[ -f .running-server && -f .running-client && -f .running-proxy ]]
  mv members/nullnet-server/grpc-tls "$root/lost-ca"
  set +e
  printf '\n' | (set -e; setup_cluster) > "$root/lost.log" 2>&1
  status=$?
  set -e
  [[ $status != 0 ]]
  grep -q 'Restore the original control CA' "$root/lost.log"
)
echo 'Installer checks passed'
