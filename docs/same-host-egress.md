# Same-host egress

The initiator endpoint attaches to the registered task. Its OUTPUT queue holds the first external TCP or UDP packet while the controller sets up the edge. A marked route sends admitted traffic through the local eBPF encryption classifier. Task-side masquerading gives the gateway an overlay address for the reply. The gateway authenticates the frame before forwarding it. If discovery temporarily loses a registered task’s namespace, the client retains the pinned namespace and blocks external TCP/UDP until ownership is resolved.

## Segmentation before encryption

TC egress runs before ordinary transmit segmentation. A TCP aggregate cannot be
sealed as a single Ethernet frame. The host mangle POSTROUTING rule checks the
dedicated link group and uses a socket filter to select nonzero `gso_size`.
[Linux 6.12 NFQUEUE](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nfnetlink_queue.c#L938-L995)
calls `skb_gso_segment` before checking queue capacity when GSO delivery is disabled.
Queue 244 has zero capacity and resumes each segment synchronously on overflow.
This depends on kernel implementation order. The private network preflight
verifies the split using a loopback UDP aggregate. Admission, conntrack,
authenticated encryption and replay checks remain in place.

### Two-host verification, December 18, 2026

Debian 6.12.121, ten services, fourteen tasks, IPINFO_DISABLED confirmed.
The API task on the gateway and the web task on the worker fetched identical
65,792-byte responses over verified TLS from the lab sink. Eight concurrent
connections per task used one or two consecutive requests. Times are median
milliseconds per connection on warm edges, comparing the original lab client
with release build `a81b4fc7`.

| Path | Requests per connection | Before | After |
|---|---:|---:|---:|
| Same host | 1 | 474 | 9.7 |
| Same host | 2 | 1,102 | 10.2 |
| Cross host | 1 | 1,147 | 13.3 |
| Cross host | 2 | 1,422 | 24.1 |

The final round completed all 34 connections with verified bytes and zero
server retransmissions. Queue 244 reported zero deliveries to userspace.
The graph showed API edge 112 and web edge 111 with setup times of 4 and 3 ms.
Both clients restarted without replacing application containers or duplicating
the rule. The gateway journal recorded “Started nullnet-client.service” at
10:22:06 CET. In a separate run both TLS streams resumed after 75 seconds
idle. The graph returned to zero edges after close and conntrack retirement.
Six alternating rounds per condition on a warm same-host connection measured
128-byte echo median RTT of 28.31 µs without the rule and 28.53 µs with it.

The sections below record earlier implementations and their verification. Current installation and operating requirements are in [SETUP.md](../SETUP.md).

## Gateway-local egress verification for PR #250

The server setup test covered both egress roles, local and remote gateways, and encryption
enabled and disabled. A separate decode test verified that an older server's encrypted
steer message selects host-side forwarding.

The focused Linux regression passed on lab hosts .103 and .104 in isolated namespaces.
The kernel accepted a route in table 51441 before a selecting rule existed and rejected a
second binding to queue 240. The updated client refused route installation until its listener
was ready. TCP and UDP probes covered an ordinary port and an exempt backend trigger port.
The owner could send traffic, while a sender outside its cgroup was denied even before a
discovery refresh. Simulating Docker discovery of a second container in the same namespace
then blocked the owner’s external connections as well. Internal traffic remained available. Removing the second identity
restored the owner's external connections, and deregistration removed the task hook.

## Encrypted egress recovery

A TCP connection established before task registration stopped echoing after the old OUTPUT
hook was installed. Four packets hit the mark rule and none entered the NEW-flow queue.
The revised hook records admission on the connection when a marked packet leaves on the
edge interface. In the Linux namespace check, the open socket kept its original source
address and new sockets used the edge address.

Stopping the queue listener with an active edge previously removed the usable default route
from table 51441 during reconciliation. With listener rebinding, the route table stayed
identical, the open edge connection continued and a new connection succeeded. Removing
the registration then removed the task hook.

The November 30 two-node lab traffic run passed all 23 checks in 325 seconds with ten
services and fourteen tasks. Both endpoints recorded MACsec traffic in both directions on
six egress paths. The run closed fourteen distinct egress network IDs and passed the
component restart, task replacement and final teardown checks.

## Reproduction

Tested on Linux hosts 192.168.1.103 and 192.168.1.104, based on main
`f66e4f2` (including the backend overlay-liveness fix).
The initiator container and selected gateway both ran on 104. Direct gateway
access to the external fixture returned HTTP 200, and cross-host egress
passed 3/3 requests, but same-host egress failed 3/3 with `EHOSTUNREACH`.
The public endpoint `http://1.1.1.1/` independently returned HTTP 301 directly
from the gateway while failing from the same-host container.

The policy route sent the container's packets to an overlay gateway on another
bridge in the same root network namespace. ARP reached that bridge but got
no response. Temporarily enabling `accept_local` restored ARP but left return
NAT broken; this was not a fix. The original sysctls were restored.
A temporary source rule using the main routing table passed 20/20 requests.

## Change and review

Same-host egress uses the host's routing table with a single NAT pass.
The client installs forwarding and masquerading rules scoped to the
container's addresses and external destinations. It uses the actual trigger
source plus the Docker address inventory, rather than assuming Docker's
first listed address is the outbound source. Internal destinations are
excluded. NAT uses the interface selected by routing, with no fixed NIC.

Docker's own masquerading is not required. A preliminary version relying on
Docker NAT timed out on a custom network with masquerading disabled; the
explicit local rules address that case. Cross-host steering and gateway rule
contents remain unchanged, with a regression test pinning their scope.

NFQUEUE policy decisions still precede packet acceptance, and conntrack still
drives liveness. Existing edge allocation, setup and teardown remain intact;
same-host external packets do not traverse the local overlay. This avoids
changing the control protocol or graph/session lifecycle to fix routing.

Rules carry an edge-specific `nullnet-local-egress-<id>` comment. Teardown
discovers the exact installed rules, so it does not depend on current container
addresses. Startup purges leftover tagged rules. Partial installation rolls
back its rules, and cleanup failure prevents setup from declaring the path
active. Teardown cleanup failure uses the existing `VxlanTeardownFailed`
event, already supported in the Events UI. No configuration or new event type
is needed.

Tests cover unchanged cross-host rules, external-only local scope, established
reply matching, and cleanup isolation between edge IDs and operator rules.

## Verification

The full Linux CI command set passed on the final source: formatting, builds,
Clippy, Rust tests, UI polling tests and eBPF build/lint. The client binary
SHA-256 deployed to both hosts is
`e3a6d8758e82d86e5ea504954ca209661fd33840f91852bbf0476185abf56ed6`.
Server: 258 tests; proxy: 38 tests; client: 91 tests, with two existing
live-environment tests ignored.

Observed on this build:

- Same-host and cross-host egress each passed 100 HTTP requests and a
  160-second request. The original backend 160-second reproduction also
  passed, retaining its edge until the response completed.
- A container attached to two custom Docker bridges, both with masquerading
  disabled, reached the external fixture from each source IP. Internal HTTP
  requests also passed, with the server observing the original source IPs.
- Stopping that container removed edge 106's six rules. Its replacement used
  `172.30.195.99` and `172.30.196.99` instead of the old `.2` addresses; all
  four external/internal probes passed, and no tagged rules retained the old
  addresses. Another container's local-egress rules remained installed.
- Killing the client with `SIGKILL` and restarting it removed all stale tagged
  rules while preserving a separate operator-rule sentinel. Traffic was
  rechecked successfully after the test containers and configuration settled.
- A destination-block policy denied requests on both hosts; restoring the
  allow policy restored HTTP 200. The policy change used the existing
  conntrack-flush behavior.
- Two initiators passed 1,200 backend requests each, plus 60 requests on each
  of the `a -> b` and `b -> c` dependency paths: 2,520 backend requests total.
- In a separate simultaneous test, ingress was explicitly pinned to the
  **same local container** doing egress. It passed 1,200 backend requests,
  received 200 HTTP 200 proxy requests, and completed a 60-second external
  request while a second destination's short HTTP connection closed.
  Server-side ingress logs confirmed all 200 requests reached that local
  container, not its replica on the other host.
- Graph snapshots at 20 and 40 seconds showed edge 105 with destination
  `203.0.113.77` active and `203.0.113.78` inactive. The shared edge stayed
  present and the long request completed. Separate load covered two external
  IPs and ports 8080/8081.
- UDP echo passed 20/20 exchanges on local default-Docker, local custom-network
  and cross-host paths with the edge established.
- With the normal conntrack timeouts unchanged, edge 105 disappeared from
  the graph after becoming idle, and all three of its tagged rules were gone.
  The next external request rebuilt the local edge and returned HTTP 200.
  The cleanup/rebuild checks passed at 13:45:11/13:45:12 UTC.

Test setup corrections are retained in the raw evidence: an initial ingress
run targeted a service still configured as backend-only; the corrected run
set its entry-point timeout. The UDP fixture initially replied from its Docker
address instead of the synthetic public address; binding the listener to the
public address corrected it. One restart probe overlapped configuration changes
and timed out; subsequent stable-configuration probes passed on both addresses.

Evidence is under `/root/nullnet-liveness-20260917/evidence/local-egress/`
on both hosts, with same-container graph snapshots and results under
`evidence/local-egress-pinned/` on 104. These checks cover the existing IPv4
Docker routing model; they are not a claim that arbitrary host routing or
firewall configurations work without valid routes and permissions.
The temporary extra fixture-port allowances were removed after testing.
