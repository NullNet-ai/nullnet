# Nullnet server service configuration (TOML)

After [running `setup.sh`](SETUP-QUICK.md), use **Config** in the admin UI to tell
`nullnet-server` which workloads to register and how traffic should reach them.
One TOML file describes one stack. The server stores the active configuration in SQLite.

## Service fields

Repeat `[[services]]` for each workload. Only `name` is always required to parse a
service. To register a replica, supply at least one match key. To accept proxy traffic,
set both `port` and `timeout`.

| Field | Requirement or default | Purpose |
| --- | --- | --- |
| `name` | Required | Service name, unique across all stacks. Also the default HTTP hostname. |
| `docker_container` | Optional match key | Match the Swarm service label `com.docker.swarm.service.name` or the standalone container name. |
| `process_path` | Optional match key | Match a listening host process by its executable path (`/proc/<pid>/exe`). |
| `host_ip` | Optional, all hosts | Restrict either match to the node's IPv4 address as seen on the control channel. |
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

The server checks both match keys independently if you supply both. A workload can
match several declarations. A shared container pauses only if all of them opt in.
Active chains and egress sessions keep it running. Leave `pausable` off for workers
that need to wake up on their own. Disabling it requests a resume for paused replicas.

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

## HTTP routes

By default, each proxy-reachable HTTP service handles `/` at its own name.
Adding **any explicit route for that host in any stack** removes the automatic
fallback. Add an explicit `/` route to keep serving other paths. The longest literal
prefix wins, so `/api` also matches `/apix`. Each host and path pair must be unique
across all stacks.

Each optional `[[route]]` needs a `host` and exactly one target. A stack containing
only redirects needs no service declarations.

| Field | Requirement or default | Purpose |
| --- | --- | --- |
| `host` | Required | Request hostname to match. |
| `path` | Optional, `"/"` | Request path prefix. |
| `service` | Required for forwarding | Name of an HTTP service in this stack with a `timeout`. |
| `strip_prefix` | Forwarding only, `false` | Remove the matched prefix before forwarding. |
| `redirect_to` | Required for redirects | Destination URL or path. |
| `redirect_status` | Redirect only, `301` | HTTP status code, one of `301`, `302`, `307` or `308`. |
| `preserve_path` | Redirect only, `false` | Append the part of the path after the matched prefix. |
| `preserve_query` | Redirect only, `false` | Append the original query string. |

Here `/api/users` reaches the application as `/users`. The proxy redirects
`/old/users?page=2` to `/api/users?page=2` and forwards other paths unchanged.

```toml
[[services]]
name = "ops.example.com"
docker_container = "my-app_ops"
port = 8080
timeout = 60

[[route]]
host = "ops.example.com"
path = "/api"
service = "ops.example.com"
strip_prefix = true

[[route]]
host = "ops.example.com"
path = "/old"
redirect_to = "/api"
redirect_status = 308
preserve_path = true
preserve_query = true

[[route]]
host = "ops.example.com"
service = "ops.example.com"
```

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
