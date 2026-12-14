# NullNet: architecture overview

Most networks are set up so that machines are connected together and, by default, **everything can talk to everything**.<br>
A firewall is then typically layered on top to restrict what's allowed.<br>
The attack surface starts as the entire network, and shrinks only as far as the configured firewall rules manage to carve it down.

NullNet flips the logic around. <br>
By default, **nothing can talk to anything**: a service on one machine cannot reach a service on another until the moment it genuinely needs to. <br>
The connection is built right then, just for that one conversation, and it's torn down once not needed anymore. <br>
There is no pre-built network sitting there waiting to be attacked, because there is no pre-built network at all.

NullNet architecture is made of three components that coordinate over a gRPC control plane:

- **nullnet-proxy** — the ingress edge, the front door for traffic coming in from outside. Requests arrive here looking for a named service, and the proxy asks the server to build whatever connection is needed to deliver the request.
- **nullnet-server** — the brain, and the only piece that sees the whole picture. It holds a configurable topology of which services are allowed to talk to which, and it decides when to build each connection.
- **nullnet-client** — runs on each machine. It announces the services currently active on the local machine, and it watches for any of those services trying to reach another. The first time it sees that happening, it briefly pauses the request, asks the server to build the path, and then lets the request continue once the path exists.

An external request opens one direct ingress edge from the proxy to its target service. <br>
When a service sends traffic to a declared backend, the first packet opens that direct backend edge; the backend's own outgoing edges remain closed until it sends traffic itself. <br>
Each edge receives a fresh master key through the TLS control channel. The endpoints derive separate directional keys for eBPF ChaCha20-Poly1305 and track authenticated receive sequences independently. Cross-host traffic uses VXLAN. Same-host traffic uses local interfaces. Multiplexed ingress can share a carrier while keeping separate forwarding rules, keys and replay windows for each client edge.

### Verified ingress throughput

On two Debian 13 hosts running Linux `6.12.121+deb13-amd64`, the individual 120-second HTTPS lab cases split their offered load equally across same-host and cross-host traffic. The highest passing combined offers on Nullnet `45a2f12` were:

| Case | Highest passing offer | Next tested failure |
|---|---:|---:|
| Cold dedicated | 100/s | 150/s |
| Forced multiplexed | 950/s | 1,000/s |
| Warm | 1,500/s | 1,600/s |
| Direct HTTPS with Nullnet stopped | 1,700/s | 1,800/s |

The [earlier throughput report](Nullnet-Ingress-Throughput.pdf) and [multiplexed timings](Nullnet-Multiplexed-Ingress-Timings.pdf) describe the pre-eBPF implementation.

The result: there is no broad "internal network" for an attacker to roam around inside if they break in somewhere.<br>
The only paths that exist are the narrow, temporary ones carrying legitimate traffic as determined by the current network activity and defined topology. <br>

<p align="center"><img src="architecture.png" alt="NullNet architecture"></p>
