#!/usr/bin/env bash
set -euo pipefail

client=${1:?expected path to the candidate nullnet-client}
trap 'echo "Nullnet client compatibility check failed on kernel $(uname -r) at line $LINENO" >&2' ERR
unshare --mount --propagation private -- sh -ec '
  mount -t bpf bpf /sys/fs/bpf
  "$1" --check-kernel
' _ "$client"
# Exercise the required network features without modifying live interfaces or firewall rules.
unshare --net -- sh -ec '
  ip link add nncheck type vxlan external vnifilter gbp dstport 4791
  bridge vni add dev nncheck vni 101
  tc qdisc add dev nncheck clsact
  test -f /sys/fs/cgroup/cgroup.controllers
  iptables -w -t mangle -A OUTPUT -m cgroup --path / -j NFQUEUE --queue-num 240
  iptables -w -t mangle -A OUTPUT -m bpf --bytecode "1,6 0 0 1" -j NFQUEUE --queue-num 241
  iptables -w -A INPUT -p udp --dport 4791 -m u32 --u32 "0>>22&0x3c@26&0xffff=0x88b5" -j DROP
'
