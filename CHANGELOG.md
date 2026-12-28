# Changelog

All Nullnet releases with the relative changes are documented in this file.

## [UNRELEASED]
### Added
- Route backend and egress connections by the originating service on hosts and inside containers using eBPF socket attribution ([#266](https://github.com/NullNet-ai/nullnet/pull/266)).
- Match a service by container and executable together, with optional node pinning and a container default ([#266](https://github.com/NullNet-ai/nullnet/pull/266)).
- Run [Nullnet installer E2E](https://github.com/NullNet-ai/nullnet/actions/workflows/installer-e2e.yml) manually to test a fresh two-node installation, SSH recovery and a second run ([#261](https://github.com/NullNet-ai/nullnet/pull/261)).
- Run `./setup.sh` on the manager to install Nullnet across hosts with automatic CA distribution, SSH recovery and a final success or failure summary ([#260](https://github.com/NullNet-ai/nullnet/pull/260)).
- Configure SendGrid delivery for persisted warning and error events from the Events page, with encrypted API-key storage ([#247](https://github.com/NullNet-ai/nullnet/pull/247)).
- Report active-edge neighbor failures and recoveries with bounded route, link, underlay, MACsec, and XFRM counter snapshots, plus backend and egress setup timeouts, in the journal and Events page ([#223](https://github.com/NullNet-ai/nullnet/pull/223)).
- Add per-stack observation mode with all-to-all backend triggers and configuration suggestions ([#194](https://github.com/NullNet-ai/nullnet/pull/194))
- Show backend trigger sessions in session history with a destination service peer, gray N/A policy, and a Kind column ([#189](https://github.com/NullNet-ai/nullnet/pull/189))
- Serve the UI with a managed certificate selected by `UI_TLS_DOMAIN`, with first-run self-signed setup and automatic certificate reload ([#188](https://github.com/NullNet-ai/nullnet/pull/188))
- Enable one-year HSTS on proxy HTTPS responses by default, with `HSTS_ENABLED=false` for development ([#188](https://github.com/NullNet-ai/nullnet/pull/188))
- Add an opt-in “Pausable when idle” checkbox for Docker services, persisted in configuration with a false default ([#187](https://github.com/NullNet-ai/nullnet/pull/187) — fixes [#180](https://github.com/NullNet-ai/nullnet/issues/180))
- Optional service host pinning and automatic proxy TCP/UDP listen-port firewall allowances ([#184](https://github.com/NullNet-ai/nullnet/pull/184) — fixes [#177](https://github.com/NullNet-ai/nullnet/issues/177))
- Per-service egress/ingress traffic filters: arbitrary AND/OR/group combinations of Country, Organization, Src IP (ingress), and Dst IP (egress) conditions, evaluated via `rpn-predicate-interpreter` — replaces the country-only egress/ingress policy ([#171](https://github.com/NullNet-ai/nullnet/pull/171) — fixes [#143](https://github.com/NullNet-ai/nullnet/issues/143))
- Persist ingress and egress sessions to SQLite and show the full history on the Sessions page, filterable by status, service, direction, and policy verdict, with its own retention window ([#170](https://github.com/NullNet-ai/nullnet/pull/170) — fixes [#156](https://github.com/NullNet-ai/nullnet/issues/156))
### Changed
- Discover host and Docker processes with an eBPF task iterator, including workers without listening sockets. Client builds require Clang with BPF support ([#266](https://github.com/NullNet-ai/nullnet/pull/266)).
- Batch Docker network inspections during client discovery and retry individual networks if a batch fails ([#257](https://github.com/NullNet-ai/nullnet/pull/257)).
- Use native gateway masquerading, batch backend conntrack cleanup and remove leftover interfaces after partial same-host edge setup ([#257](https://github.com/NullNet-ai/nullnet/pull/257)).
- Update backend DNAT and cross-host egress SNAT through native nftables maps, removing per-edge iptables processes for these translations. Existing clients need `libnftables1` before upgrading ([#257](https://github.com/NullNet-ai/nullnet/pull/257)).
- Use native Linux APIs for client routing, network namespace entry, sysctls and connection tracking ([#257](https://github.com/NullNet-ai/nullnet/pull/257)).
- Select an unused link-local subnet for each multiplexed ingress attachment ([#253](https://github.com/NullNet-ai/nullnet/pull/253)).
- Verify mandatory kernel features during client preparation, preserve shared ingress shards on teardown retry, and keep gateway-local task egress blocked during incomplete discovery ([#253](https://github.com/NullNet-ai/nullnet/pull/253)).
- Allocate encrypted ingress forwarding and crypto map shards on demand and release them when their last endpoint retires ([#253](https://github.com/NullNet-ai/nullnet/pull/253)).
- Index idle ingress edges by last activity, remove retired policy overlays by address, and activate same-host ingress endpoints with one agent acknowledgement ([#253](https://github.com/NullNet-ai/nullnet/pull/253)).
- Use mandatory eBPF ChaCha20-Poly1305 and per-edge replay protection for dedicated and multiplexed edges. Leave host IPsec state untouched at startup. Remove VLAN/TAP and its control protocol. Upgrade the server and clients together ([#253](https://github.com/NullNet-ai/nullnet/pull/253)).
- Preserve gateway-local egress during rolling upgrades and block ambiguous task egress in shared network namespaces ([#250](https://github.com/NullNet-ai/nullnet/pull/250)).
- Reduce multiplexed ingress teardown contention with a receive classifier block per local carrier and one IPsec next-hop neighbor per private routing namespace ([#250](https://github.com/NullNet-ai/nullnet/pull/250)).
- Select per-edge IPsec policies by inner address for multiplexed cross-host ingress when both agents support it ([#250](https://github.com/NullNet-ai/nullnet/pull/250)).
- Retire more queued ingress policy interfaces per kernel deletion while setups are active ([#250](https://github.com/NullNet-ai/nullnet/pull/250)).
- Route dedicated same-host ingress directly through host MACsec endpoints and retire MACsec children in the same batch as their carrier ([#250](https://github.com/NullNet-ai/nullnet/pull/250)).
- Reuse ingress policy classifiers, filter host hotplug events for policy VXLAN carriers, and batch carrier deletion after the last edge retires ([#250](https://github.com/NullNet-ai/nullnet/pull/250)).
- Limit the number of multiplexed same-host ingress edges sharing a MACsec carrier and release idle carrier pairs ([#250](https://github.com/NullNet-ai/nullnet/pull/250)).
- Create dedicated same-host ingress interfaces on demand, batch retiring same-host links, and index network usage for ingress admission and teardown ([#250](https://github.com/NullNet-ai/nullnet/pull/250)).
- Report replica loss and persistent registration failures, consolidate repeated routing, policy, and upstream errors, and keep healthy Swarm replacements and requests to non-entry-point services quiet in Events. Release journals retain per-attempt failure details ([#245](https://github.com/NullNet-ai/nullnet/pull/245)).
- Carry gateway-local Docker egress and its replies over MACsec when encrypted VXLAN is enabled, preserving established connections during hook installation and active routes during queue recovery ([#240](https://github.com/NullNet-ai/nullnet/pull/240)).
- Encrypt same-host ingress with a separate MACsec key per client group, including multiplexed groups ([#240](https://github.com/NullNet-ai/nullnet/pull/240)).
- Apply the shared host firewall to all standalone device-backed Ethernet interfaces on multi-homed nodes at startup ([#235](https://github.com/NullNet-ai/nullnet/pull/235)).
- Allow non-proxy-reachable services to omit their backend port, including portless observation sources ([#227](https://github.com/NullNet-ai/nullnet/pull/227)).
- Use independently keyed client groups for all encrypted ingress and balance multiplexed groups across reusable standard VXLAN carriers ([#216](https://github.com/NullNet-ai/nullnet/pull/216)).
- Keep routine daemon diagnostics debug-only to avoid release logging overhead under multiplexed load ([#215](https://github.com/NullNet-ai/nullnet/pull/215)).
- Give each multiplexed cross-host ingress group its own IPsec key while retaining the shared VXLAN transport ([#215](https://github.com/NullNet-ai/nullnet/pull/215)).
- Allow GeoIP/ASN enrichment and fallback database downloads to be disabled with `IPINFO_DISABLED` ([#215](https://github.com/NullNet-ai/nullnet/pull/215)).
- Update Rust and UI dependencies, adopt TypeScript 7, and replace ESLint with Oxlint ([#212](https://github.com/NullNet-ai/nullnet/pull/212)).
- Attribute encrypted ingress setup pressure and adaptive multiplexing to each destination node, and show per-node setup metrics with proxy-only routing pressure on the Nodes page ([#207](https://github.com/NullNet-ai/nullnet/pull/207)).
- Show bounded live and recent ingress pressure, congestion-control state, and active ingress groups on the Nodes page ([#206](https://github.com/NullNet-ai/nullnet/pull/206)).
- Adapt encrypted ingress multiplexing, with or without a configured hard cap, to sustained RPC admission congestion by pausing dedicated setups and conservatively probing verified recovery per host ([#206](https://github.com/NullNet-ai/nullnet/pull/206)).
- Multiplex encrypted ingress overflow with client-IP policy isolation, persistent host-pair IPsec transports, and direct same-host forwarding ([#206](https://github.com/NullNet-ai/nullnet/pull/206)).
- Keep routine successful proxy requests out of Events, isolate diagnostic event RPC admission from routing, and group event filters by scope ([#204](https://github.com/NullNet-ai/nullnet/pull/204)).
- Reduce fresh-edge cleanup work, batch conntrack scans, and share TC classifier infrastructure while preserving dedicated encrypted endpoints ([#201](https://github.com/NullNet-ai/nullnet/pull/201)).
- Keep active backend chains visible to conntrack so liveness tracking does not release endpoints that still carry traffic ([#201](https://github.com/NullNet-ai/nullnet/pull/201)).
- Prevent Docker Swarm VNI collisions and keep source-scoped egress routing valid for the full network-ID range ([#201](https://github.com/NullNet-ai/nullnet/pull/201)).
- Create fresh dedicated VXLAN endpoints without bridges, with native TC/encryption setup and verified device-event bypass ([#201](https://github.com/NullNet-ai/nullnet/pull/201)).
- Improve routing performance and capped-network balancing, reduce storage contention, and harden tunnel setup, teardown, and recovery under concurrent load ([#199](https://github.com/NullNet-ai/nullnet/pull/199))
- Simplify the dashboard to linked session, service, and node count cards ([#194](https://github.com/NullNet-ai/nullnet/pull/194))
- Unify live and historical session views ([#191](https://github.com/NullNet-ai/nullnet/pull/191))
- Simplify backend configuration to a `backends` array of service names and derive trigger ports from peer declarations ([#190](https://github.com/NullNet-ai/nullnet/pull/190))
- Replace backend trigger chains with a single `peer` service in configuration and the UI ([#189](https://github.com/NullNet-ai/nullnet/pull/189))
- Create/tear down VXLAN tunnels via `rtnetlink` in-process instead of spawning `vxlan-setup.sh`/`vxlan-teardown.sh`, following the same strategy as VLAN access ports; MACsec SA/key installation and XFRM state/policy stay CLI-based, since neither is exposed by rtnetlink ([#168](https://github.com/NullNet-ai/nullnet/pull/168) — fixes [#141](https://github.com/NullNet-ai/nullnet/issues/141))
- Tear edges down on proven connection liveness instead of routing-event timers ([#164](https://github.com/NullNet-ai/nullnet/pull/164) — fixes [#126](https://github.com/NullNet-ai/nullnet/issues/126))
- Move stack service configuration from TOML files to normalized SQLite tables, and rework the Config page to edit services through per-field widgets instead of a raw TOML textarea; the whole configuration can still be imported from or exported to a TOML file via dedicated buttons ([#163](https://github.com/NullNet-ai/nullnet/pull/163) — fixes [#140](https://github.com/NullNet-ai/nullnet/issues/140))
- Persist events to SQLite with time-based retention ([#157](https://github.com/NullNet-ai/nullnet/pull/157) — fixes [#151](https://github.com/NullNet-ai/nullnet/issues/151))
- Install BPF linker as a prebuilt binary rather than compiling it from source ([#158](https://github.com/NullNet-ai/nullnet/pull/158))
### Removed
- Remove proxy dependency configuration and multi-hop ingress setup; service-to-service connectivity now uses direct `backends` exclusively([#228](https://github.com/NullNet-ai/nullnet/pull/228)).
### Fixed
- Match process sources against Docker cgroup IDs so a nested cgroup cannot impersonate another container ([#266](https://github.com/NullNet-ai/nullnet/pull/266)).
- Preserve process steering across namespace refresh failures and recheck existing container connections after egress policy changes ([#266](https://github.com/NullNet-ai/nullnet/pull/266)).
- Retire idle backend and egress connections after a policy reload clears their last tracked flow ([#266](https://github.com/NullNet-ai/nullnet/pull/266)).
- Allow policy-approved host process egress on the gateway node and retire process routes after failed setup, teardown and restart ([#266](https://github.com/NullNet-ai/nullnet/pull/266)).
- Release the shared host ingress interface on non-proxy nodes when the last user disconnects ([#266](https://github.com/NullNet-ai/nullnet/pull/266)).
- Split aggregated packets in the kernel before dedicated edge encryption to prevent stalled TCP downloads ([#259](https://github.com/NullNet-ai/nullnet/pull/259)).
- Prevent concurrent egress teardown from leaving host routing rules behind or removing internal-network bypasses used by a replacement edge ([#257](https://github.com/NullNet-ai/nullnet/pull/257)).
- Preserve backend DNAT ownership and active connections during failed replacements and stale teardowns, and isolate individual conntrack deletion errors within a batch ([#257](https://github.com/NullNet-ai/nullnet/pull/257)).
- Retry interrupted container liveness checks up to three times to avoid spurious VXLAN setup failures ([#257](https://github.com/NullNet-ai/nullnet/pull/257)).
- Remove the policy veth after a Docker task exits and its network namespace has no remaining running containers ([#239](https://github.com/NullNet-ai/nullnet/pull/239)).
- Release ingress connections held by a stopped proxy so its networks can expire after restart ([#238](https://github.com/NullNet-ai/nullnet/pull/238)).
- Keep separate session history when a short egress connection uses a recycled network ID ([#238](https://github.com/NullNet-ai/nullnet/pull/238)).
- Release cached network namespaces for retired Docker tasks ([#238](https://github.com/NullNet-ai/nullnet/pull/238)).
- Distinguish drained setup windows from sustained ingress congestion ([#238](https://github.com/NullNet-ai/nullnet/pull/238)).
- Remove stale routed egress gateway forwarding and masquerade rules during client restart recovery ([#238](https://github.com/NullNet-ai/nullnet/pull/238)).
- Avoid assigning overlay network IDs whose address blocks overlap routes reported by either endpoint ([#233](https://github.com/NullNet-ai/nullnet/pull/233)).
- Support same-replica self-backends through the existing mesh transport, including observation, backend sessions, matrix details, and layered topology loops ([#232](https://github.com/NullNet-ai/nullnet/pull/232)).
- Parse variable-length IPv4 headers in the host firewall and fail closed for fragmented TCP/UDP traffic ([#230](https://github.com/NullNet-ai/nullnet/pull/230)).
- Steer cross-host egress from the packet source observed by NFQUEUE instead of Docker's incomplete Swarm network view ([#230](https://github.com/NullNet-ai/nullnet/pull/230)).
- Remove the 256-entry host firewall port limit with a complete ingress/egress TCP/UDP bitmap ([#230](https://github.com/NullNet-ai/nullnet/pull/230)).
- Preserve the last valid service inventory when Docker discovery fails or times out ([#229](https://github.com/NullNet-ai/nullnet/pull/229)).
- Keep a replacement control channel and its node topology live when the superseded stream closes ([#229](https://github.com/NullNet-ai/nullnet/pull/229)).
- Prevent recycled overlay addresses from reusing pooled upstream TCP connections from an earlier edge generation ([#220](https://github.com/NullNet-ai/nullnet/pull/220)).
- Limit group policy routing to active overlay peers so protected containers retain their existing private-network routes ([#217](https://github.com/NullNet-ai/nullnet/pull/217)).
- Keep teardown control-channel backpressure outside topology locks ([#199](https://github.com/NullNet-ai/nullnet/pull/199))
- Decouple session history writes from network setup and teardown with bounded asynchronous persistence and visible failure recovery ([#199](https://github.com/NullNet-ai/nullnet/pull/199))
- Index open session-history lookups to avoid scanning closed sessions ([#199](https://github.com/NullNet-ai/nullnet/pull/199))
- Route same-host egress directly with container-scoped forwarding and NAT ([#197](https://github.com/NullNet-ai/nullnet/pull/197))
- Track container overlay addresses when deciding whether backend connections are idle ([#196](https://github.com/NullNet-ai/nullnet/pull/196))
- Make backend and egress trigger claims atomic, preserve liveness during setup, and report setup failures instead of transient packet-wait timeouts ([#186](https://github.com/NullNet-ai/nullnet/pull/186))
- Set both same-host veth MAC addresses at creation to prevent udev races from breaking encrypted connections ([#185](https://github.com/NullNet-ai/nullnet/pull/185))
- Stop a teardown from corrupting a chain that is still being set up ([#167](https://github.com/NullNet-ai/nullnet/pull/167) — fixes [#166](https://github.com/NullNet-ai/nullnet/issues/166))
- Reject a service name claimed by more than one stack, instead of resolving it to an arbitrary stack ([#165](https://github.com/NullNet-ai/nullnet/pull/165) — fixes [#129](https://github.com/NullNet-ai/nullnet/issues/129))
- Show the date alongside the time for timestamps from before today, instead of `hh:mm:ss` only, in the topology panels, Sessions, and Events pages ([#159](https://github.com/NullNet-ai/nullnet/pull/159) — fixes [#135](https://github.com/NullNet-ai/nullnet/issues/135))
- Stop a trigger whose RPC timed out from permanently killing a container's egress (fixes [#178](https://github.com/NullNet-ai/nullnet/issues/178))
- End each egress session when its own connections close, instead of holding every destination on an edge open until the last one finishes ([#181](https://github.com/NullNet-ai/nullnet/pull/181) — fixes [#179](https://github.com/NullNet-ai/nullnet/issues/179))

## [v0.1.0] - 2026-08-17
Nullnet control plane first release — routing in the dark
