# Nullnet server service configuration (TOML)

After [running `setup.sh`](SETUP-QUICK.md), use **Config** in the admin UI to tell
`nullnet-server` which workloads to register and how traffic should reach them.
One TOML file describes one stack, including any [HTTP routes](ROUTES.md).
The server stores the active configuration in SQLite.

## Service fields

Repeat `[[services]]` for each workload. Only `name` is always required to parse a
service. To register a replica, supply at least one match key. To accept proxy traffic,
set both `port` and `timeout`.

| Field | Requirement or default | Purpose |
| --- | --- | --- |
| `name` | Required | Service name, unique across all stacks. Also the default HTTP hostname. |
| `docker_container` | Optional match key | Match the Swarm service label `com.docker.swarm.service.name` or the standalone container name. |
| `process_path` | Optional match key | Match an executable path on the host or, with `docker_container`, inside that container. |
| `host_ip` | Optional, all hosts | Restrict any of the three match forms to the node's IPv4 address as seen on the control channel. |
| `pausable` | Optional, `false` | Allow idle replicas to pause. Setting `true` requires `docker_container`. |
| `port` | Required with `timeout`, otherwise optional | Workload listening port (1–65535). Also the destination port that triggers a backend connection. |
| `timeout` | Optional, no proxy access | Per-client idle timeout in seconds. **`0` enables proxy access with no idle expiry.** |
| `backends` | Optional, `[]` | Names of services this workload can connect to in the same stack. |
| `protocol` | Optional, `"http"` | Select shared HTTP/HTTPS listeners (80/443) or raw `"tcp"` or `"udp"` forwarding. |
| `listen_port` | Required for TCP/UDP, forbidden for HTTP | External port on the proxy. Each protocol and port pair must be unique across all stacks. |
| `max_networks` | Optional, no fixed cap | Limit dedicated ingress networks for this service. Use `0` to multiplex all ingress. |
| `ingress_filter` | Optional, no filter | Restrict incoming proxy clients. Requires `timeout`. |
| `egress_filter` | Optional, no filter | Restrict external destinations the service can contact. |

### Matching and idle replicas

Clients report local workloads to the server. Choose a match for each service.

| Match keys | What registers as a replica |
| --- | --- |
| `docker_container` | Each matching container. Its policy is the default for other processes in that container. |
| `process_path` | Each matching host process outside Docker. |
| Both keys | Each matching process inside a matching container. |

Processes need no listening port for discovery. A process match takes precedence
over a container default. For otherwise identical matches, a matching `host_ip`
wins over an unpinned declaration. The server rejects identical match keys with
the same host pin or with both pins omitted, even across stacks.

A shared container pauses only if all its services opt in.
Active chains and egress sessions keep it running. Leave `pausable` off for workers
that need to wake up on their own. Disabling it requests a resume for paused replicas.

### Process sources (experimental)

Deploy matching server and client builds. Each registered executable can use its
own backend and egress policy for IPv4 TCP and UDP. Workers of the same service
on one host or in one container share its network edges. If a different process
or executable uses a socket, the socket loses attribution until it closes.
Backend connections still select destinations by port.

- Give each process-selected container its own network namespace. The client
  needs kernel BTF, eBPF tracing and socket storage, bpffs and the iptables BPF
  match. Reserve NFQUEUE 241 and packet and connection marks `0x2c000000/0xfe000000`.
- Host processes on the proxy node use the gateway's normal output route after
  the policy and socket checks. Containers there still use their encrypted gateway edge.
- Attribution begins after attachment and a successful service refresh. Short-lived
  processes can miss registration. Unregistered host traffic may use ordinary host
  routes. With proxy egress enabled, process-selected containers drop unclassified
  external TCP and UDP traffic once their rules are installed. Use a container
  default for other workers.

Do not rely on this branch for process isolation until end-to-end verification is complete.

### Backend connections

List each peer once. The server rejects undeclared peers and two peers with the same
destination port in one source's list. A service can list itself. A peer without a
`port` stays in the saved list but cannot trigger a connection. Each link opens on
demand, so calling the API does not automatically connect to its own backends.

### Host processes and raw TCP or UDP

This example exposes a host process over HTTP on one node, forwards TCP port 16379
to container port 6379 and forwards UDP port 18125 to container port 8125.

```toml
[[services]]
name = "metrics.example.com"
process_path = "/usr/local/bin/metrics-exporter"
host_ip = "192.0.2.10"
port = 9090
timeout = 0

[[services]]
name = "cache.internal"
docker_container = "my-app_cache"
port = 6379
timeout = 60
protocol = "tcp"
listen_port = 16379

[[services]]
name = "stats.internal"
docker_container = "my-app_stats"
port = 8125
timeout = 30
protocol = "udp"
listen_port = 18125
```

The proxy host automatically allows configured TCP/UDP listeners through its ingress
firewall. Setting `port` alone does not open that port. For a private backend, omit
`protocol`, `listen_port` and `timeout`. A raw listener can still bind without
`timeout`, but the server will reject forwarding requests.

When `max_networks` is reached, new clients share network infrastructure while
retaining separate encryption keys. Congestion can trigger sharing even without
a configured cap. The cap does not limit client count or backend connections.

## Traffic filters

Choose one policy per direction. `allow` admits only matches and `block` denies
only matches. Omit the filter or use `"none"` to disable it. Each policy needs a
nonempty `groups` array. **All rules within a group must match. Any matching group
satisfies the policy.** Each rule requires `field`, `condition` and a nonempty
array of strings in `values`.

| Field | Direction | Conditions | Values |
| --- | --- | --- | --- |
| `src_ip` | Ingress | `contains`, `not_contains` | Client IP addresses or CIDRs |
| `dst_ip` | Egress | `contains`, `not_contains` | Destination IP addresses or CIDRs |
| `country` | Either | `equal`, `not_equal` | Two-letter country codes |
| `org` | Either | `equal`, `not_equal` | ASN organization names as shown in Sessions |

Positive conditions match any listed value. Negative conditions require that none
match. Country and organization comparisons ignore ASCII case. Missing GeoIP data
makes the corresponding rule fail, even for `not_equal`. Check `IPINFO_DISABLED`
in the [server environment](SETUP.md#nullnet-server) before relying on those rules.

This service admits clients from either listed subnet. It blocks outbound traffic to
the specified destination range or to the named organization in either listed country.

```toml
[[services]]
name = "reports.example.com"
docker_container = "my-app_reports"
port = 8000
timeout = 60
max_networks = 4

[services.ingress_filter.allow]
groups = [
  [{ field = "src_ip", condition = "contains", values = ["192.0.2.0/24", "198.51.100.0/24"] }],
]

[services.egress_filter.block]
groups = [
  [{ field = "dst_ip", condition = "contains", values = ["203.0.113.0/24"] }],
  [
    { field = "country", condition = "equal", values = ["US", "IT"] },
    { field = "org", condition = "equal", values = ["Example Networks"] },
  ],
]
```

Put filter tables after the service's other fields and before the next `[[services]]`.
The proxy returns HTTP 403 for denied HTTP requests. An updated egress policy can
also terminate existing flows it now denies.

## Sample basic stack

The proxy forwards requests for `app.example.com` to port 3001 of a matching web
container. The web service can connect to `api.internal` on port 8080. The API has
no `timeout`, so clients cannot reach it through the proxy. The worker only initiates
connections and needs no listening port.

```toml
[[services]]
name = "app.example.com"
docker_container = "my-app_web"
port = 3001
timeout = 60
backends = ["api.internal"]

[[services]]
name = "api.internal"
docker_container = "my-app_api"
port = 8080

[[services]]
name = "worker.internal"
docker_container = "my-app_worker"
backends = ["api.internal"]
```
