use crate::commands::endpoint_namespace::{
    EndpointNamespace, NeighbourReachability, NeighbourSignal,
};
use crate::docker::run as run_docker;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::sync::mpsc::Sender;
use tokio::sync::{Mutex, Notify};

/// First 12 hex chars of `NetworkSettings.SandboxID` are what Docker uses
/// in `gateway_<id>` endpoint names on docker_gwbridge — that's the join
/// key for resolving Swarm task sandboxes back to their owning container.
const SANDBOX_PREFIX_LEN: usize = 12;

/// Container address ownership for NFQUEUE and conntrack reconciliation.
/// Docker refreshes own bridge addresses; VXLAN setup/teardown owns the
/// additional addresses installed directly inside container namespaces.
#[derive(Clone, Default)]
pub struct BridgeIpCache {
    pub(crate) source_routes: super::source::Routes,
    pub(crate) task_routes: super::task_egress::TaskRoutes,
    inner: Arc<RwLock<AddressOwners>>,
    namespaces: Arc<RwLock<HashMap<String, Arc<EndpointNamespace>>>>,
    conflicts: Arc<RwLock<HashMap<String, Vec<String>>>>,
    diagnostics: Option<Sender<NeighbourSignal>>,
    refresh_lock: Arc<Mutex<()>>,
    conflict_revision: Arc<AtomicU64>,
    watching: Arc<AtomicBool>,
    #[cfg(test)]
    fixture_only: bool,
}

#[derive(Default)]
struct AddressOwners {
    encrypted_egress: HashMap<String, (String, Ipv4Addr)>,
    docker: HashMap<Ipv4Addr, String>,
    overlays: HashMap<Ipv4Addr, OverlayOwner>,
    diagnostic_peers: HashMap<String, HashMap<Ipv4Addr, DiagnosticOwner>>,
    diagnostic_namespaces: HashMap<String, (String, [Ipv4Addr; 2])>,
}

struct OverlayOwner {
    process_egress: Option<String>,
    namespace: String,
    container: String,
}

struct DiagnosticOwner {
    local_ip: Ipv4Addr,
    net_id: u32,
    interface_index: u32,
    unreachable_reported: bool,
}

impl AddressOwners {
    fn diagnostic_transition(
        &mut self,
        signal: &NeighbourSignal,
    ) -> Option<EdgeReachabilityChange> {
        let owner = self
            .diagnostic_peers
            .get_mut(&signal.container)?
            .get_mut(&signal.destination)?;
        if owner.interface_index != signal.interface_index {
            return None;
        }
        let reachable = signal.reachability == NeighbourReachability::Reachable;
        if owner.unreachable_reported == !reachable {
            return None;
        }
        owner.unreachable_reported = !reachable;
        Some(EdgeReachabilityChange {
            net_id: owner.net_id,
            local_ip: owner.local_ip,
            reachable,
        })
    }
}

pub(crate) struct EdgeReachabilityChange {
    pub(crate) net_id: u32,
    pub(crate) local_ip: Ipv4Addr,
    pub(crate) reachable: bool,
}

pub(crate) struct EdgeDiagnosticContext {
    pub(crate) net_id: u32,
    pub(crate) namespace: Arc<EndpointNamespace>,
}

impl BridgeIpCache {
    #[cfg(test)]
    pub fn new() -> Self {
        Self {
            fixture_only: true,
            ..Self::default()
        }
    }

    pub(crate) fn with_diagnostics(sender: Sender<NeighbourSignal>) -> Self {
        Self {
            diagnostics: Some(sender),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn test_namespace(&self, name: String, namespace: Arc<EndpointNamespace>) {
        self.namespaces.write().unwrap().insert(name, namespace);
        self.watching.store(true, Ordering::Release);
    }

    pub(crate) async fn namespace(
        &self,
        container: &str,
    ) -> Result<Arc<EndpointNamespace>, String> {
        self.live_namespace(container)
            .await
            .ok_or_else(|| format!("No live namespace for container {container}"))
    }

    async fn live_namespace(&self, container: &str) -> Option<Arc<EndpointNamespace>> {
        // A private test network namespace can still reach the host Docker socket.
        #[cfg(test)]
        if self.fixture_only {
            return self.cached_namespace(container);
        }
        if self.watching.load(Ordering::Acquire)
            && let Some(namespace) = self.cached_namespace(container)
        {
            return Some(namespace);
        }
        let _refresh = self.refresh_lock.lock().await;
        if self.watching.load(Ordering::Acquire)
            && let Some(namespace) = self.cached_namespace(container)
        {
            return Some(namespace);
        }
        self.refresh_unlocked().await;
        self.cached_namespace(container)
    }

    pub(crate) async fn conflicting_cidrs(
        &self,
        container: &str,
    ) -> Result<Option<Vec<String>>, String> {
        let identifier = container.strip_prefix('/').unwrap_or(container);
        if self.watching.load(Ordering::Acquire)
            && let Some(conflicts) = self.conflicts.read().unwrap().get(identifier)
        {
            return Ok(Some(conflicts.clone()));
        }
        let Some(namespace) = self.live_namespace(identifier).await else {
            return Ok(None);
        };
        if let Some(conflicts) = self.conflicts.read().unwrap().get(identifier) {
            return Ok(Some(conflicts.clone()));
        }
        let conflicts = crate::commands::route_conflicts::collect(&namespace.handle).await?;
        self.conflicts
            .write()
            .unwrap()
            .insert(identifier.to_string(), conflicts.clone());
        Ok(Some(conflicts))
    }

    pub(crate) fn conflict_revision(&self) -> u64 {
        self.conflict_revision.load(Ordering::Acquire)
    }

    pub(crate) fn cached_namespace(&self, container: &str) -> Option<Arc<EndpointNamespace>> {
        let namespaces = self.namespaces.read().unwrap();
        let identifier = container.strip_prefix('/').unwrap_or(container);
        let namespace = if let Some(namespace) = namespaces.get(identifier) {
            namespace.clone()
        } else {
            let mut matches = namespaces.iter().filter(|(id, _)| {
                id.len() == 64
                    && id.bytes().all(|byte| byte.is_ascii_hexdigit())
                    && id.starts_with(identifier)
            });
            let (_, namespace) = matches.next()?;
            if matches.next().is_some() {
                return None;
            }
            namespace.clone()
        };
        drop(namespaces);
        namespace.validate().ok()?;
        Some(namespace)
    }

    pub(crate) fn live_docker_namespaces(&self) -> Vec<Arc<EndpointNamespace>> {
        // A container's canonical name and full ID point to the same pinned process.
        let namespaces = self.namespaces.read().unwrap();
        let mut seen = HashSet::new();
        namespaces
            .values()
            .filter(|ns| seen.insert(Arc::as_ptr(ns)) && ns.validate().is_ok())
            .cloned()
            .collect()
    }

    pub fn get(&self, ip: Ipv4Addr) -> Option<String> {
        self.owner(ip, |o| &o.container)
    }

    fn owner(&self, ip: Ipv4Addr, select: impl FnOnce(&OverlayOwner) -> &String) -> Option<String> {
        let owners = self.inner.read().unwrap();
        owners
            .overlays
            .get(&ip)
            .map(select)
            .or_else(|| owners.docker.get(&ip))
            .cloned()
    }

    pub(crate) fn bind_process_egress(&self, namespace: &str, ip: Ipv4Addr, key: String) -> bool {
        let mut owners = self.inner.write().unwrap();
        let Some(owner) = owners
            .overlays
            .get_mut(&ip)
            .filter(|o| o.namespace == namespace)
        else {
            return false;
        };
        owner.process_egress = Some(key);
        true
    }

    pub(crate) fn egress_owner(&self, ip: Ipv4Addr) -> Option<String> {
        self.owner(ip, |o| o.process_egress.as_ref().unwrap_or(&o.container))
    }

    /// Docker-managed addresses retain the policy-reload conntrack flush scope.
    pub(crate) fn expect_encrypted_egress(&self, container: &str, namespace: &str, ip: Ipv4Addr) {
        self.inner
            .write()
            .unwrap()
            .encrypted_egress
            .insert(container.to_string(), (namespace.into(), ip));
    }
    pub(crate) fn allows_egress_source(&self, container: &str, source: Ipv4Addr) -> bool {
        self.inner
            .read()
            .unwrap()
            .encrypted_egress
            .get(container)
            .is_none_or(|(_, ip)| *ip == source)
    }
    pub(crate) fn policy_ips(&self) -> Vec<Ipv4Addr> {
        let owners = self.inner.read().unwrap();
        owners
            .docker
            .keys()
            .copied()
            .chain(
                owners
                    .overlays
                    .iter()
                    .filter_map(|(ip, o)| o.process_egress.as_ref().map(|_| *ip)),
            )
            .chain(owners.encrypted_egress.values().map(|(_, ip)| *ip))
            .collect()
    }

    #[cfg(test)]
    pub fn ips(&self) -> Vec<Ipv4Addr> {
        self.inner.read().unwrap().docker.keys().copied().collect()
    }

    /// Snapshot all address owners, including direct overlay interfaces.
    pub fn owned_ips(&self) -> HashMap<Ipv4Addr, String> {
        let owners = self.inner.read().unwrap();
        let mut addresses = owners.docker.clone();
        addresses.extend(
            owners
                .overlays
                .iter()
                .map(|(ip, owner)| (*ip, owner.container.clone())),
        );
        addresses
    }

    pub(crate) fn add_overlay(&self, namespace: &str, ip: Ipv4Addr, container: &str) {
        self.inner.write().unwrap().overlays.insert(
            ip,
            OverlayOwner {
                process_egress: None,
                namespace: namespace.into(),
                container: container.into(),
            },
        );
    }

    pub(crate) fn add_observed_overlay(
        &self,
        namespace: &str,
        local_ip: Ipv4Addr,
        container: &str,
        net_id: u32,
        interface_index: u32,
        peers: [Ipv4Addr; 2],
    ) {
        let mut owners = self.inner.write().unwrap();
        owners.overlays.insert(
            local_ip,
            OverlayOwner {
                process_egress: None,
                namespace: namespace.into(),
                container: container.into(),
            },
        );
        let entries = owners
            .diagnostic_peers
            .entry(container.to_string())
            .or_default();
        for peer in peers {
            entries.insert(
                peer,
                DiagnosticOwner {
                    local_ip,
                    net_id,
                    interface_index,
                    unreachable_reported: false,
                },
            );
        }
        owners
            .diagnostic_namespaces
            .insert(namespace.to_string(), (container.to_string(), peers));
    }

    pub(crate) fn remove_policy_overlay(&self, namespace: &str, ip: Ipv4Addr) {
        let mut owners = self.inner.write().unwrap();
        if let std::collections::hash_map::Entry::Occupied(entry) = owners.overlays.entry(ip)
            && entry.get().namespace == namespace
        {
            entry.remove();
        }
    }

    pub(crate) fn remove_overlay(&self, namespace: &str) {
        let mut owners = self.inner.write().unwrap();
        owners.encrypted_egress.retain(|_, (ns, _)| ns != namespace);
        owners
            .overlays
            .retain(|_, owner| owner.namespace != namespace);
        if let Some((container, peer_addresses)) = owners.diagnostic_namespaces.remove(namespace) {
            let remove_container = if let Some(peers) = owners.diagnostic_peers.get_mut(&container)
            {
                for peer in peer_addresses {
                    peers.remove(&peer);
                }
                peers.is_empty()
            } else {
                false
            };
            if remove_container {
                owners.diagnostic_peers.remove(&container);
            }
        }
    }

    pub(crate) fn diagnostic_transition(
        &self,
        signal: &NeighbourSignal,
    ) -> Option<(EdgeReachabilityChange, EdgeDiagnosticContext)> {
        let namespace = self.cached_namespace(&signal.container)?;
        let change = self.inner.write().unwrap().diagnostic_transition(signal)?;
        let net_id = change.net_id;
        Some((change, EdgeDiagnosticContext { net_id, namespace }))
    }

    #[cfg(test)]
    fn test_diagnostic_transition(
        &self,
        signal: &NeighbourSignal,
    ) -> Option<EdgeReachabilityChange> {
        self.inner.write().unwrap().diagnostic_transition(signal)
    }

    fn replace(&self, map: HashMap<Ipv4Addr, String>) {
        self.inner.write().unwrap().docker = map;
    }

    async fn refresh_watched(&self) {
        let _refresh = self.refresh_lock.lock().await;
        self.refresh_unlocked().await;
        self.watching.store(true, Ordering::Release);
    }

    async fn refresh_unlocked(&self) {
        match query_docker(self.diagnostics.clone()).await {
            Ok((map, namespaces, conflicts)) => {
                *self.namespaces.write().unwrap() = namespaces;
                *self.conflicts.write().unwrap() = conflicts;
                #[cfg(debug_assertions)]
                let size = map.len();
                self.replace(map);
                #[cfg(debug_assertions)]
                println!("[nfqueue/cache] refresh: {size} container IP(s) loaded");
            }
            Err(e) => {
                self.namespaces.write().unwrap().clear();
                self.conflicts.write().unwrap().clear();
                eprintln!("[nfqueue/cache] refresh failed: {e}");
            }
        }
        self.conflict_revision.fetch_add(1, Ordering::Release);
    }
}

/// Index built from `docker inspect` of running containers, used to resolve
/// network-endpoint names back to container names while enumerating
/// networks.
struct ContainerIndex {
    /// Container names (leading `/` stripped). An endpoint whose `Name`
    /// matches one of these resolves directly to that container.
    names: HashSet<String>,
    identities: Vec<(String, String, u32, String)>,
    /// `SandboxID[..12]` → container name. Resolves the `gateway_<id>`
    /// endpoints docker_gwbridge uses for Swarm task sandboxes — those
    /// sandboxes are attached at the libnetwork level and never appear in
    /// a container's own `.NetworkSettings.Networks`.
    sandbox12_to_name: HashMap<String, String>,
}

/// Build the cache by enumerating every Docker **network** rather than every
/// container. Container-POV inspection (`.NetworkSettings.Networks`) is
/// structurally incomplete: Swarm tasks bind to `docker_gwbridge` at the
/// libnetwork sandbox level, and that attachment never shows up under the
/// container's declared networks — so traffic exiting via gwbridge would
/// always miss the cache. Network-POV inspection (`.Containers`) is the
/// network's own list of attachments and is complete by libnetwork's
/// contract, regardless of network type (bridge, overlay, gwbridge,
/// macvlan, ipvlan, user-defined).
///
/// Endpoint names returned by `docker network inspect` come in three shapes
/// we have to map back to a container:
///   1. `Name = "<container-name>"` — plain Docker, Compose, user-defined
///      bridges, Swarm tasks on their overlays. Direct hit.
///   2. `Name = "gateway_<sandboxid12>"` — Swarm task sandbox on
///      `docker_gwbridge`. Joined via the first 12 hex chars of the
///      container's `NetworkSettings.SandboxID`.
///   3. `Name = "gateway_ingress-sbox"` or `Name = "lb-*"` — Swarm ingress
///      / overlay load-balancer sandboxes. These have no single owning
///      task; whatever traffic comes out of them has already been SNAT'd
///      from the real initiator. Skipped intentionally — the original
///      caller is unrecoverable at PREROUTING.
///
/// Stale `gateway_<id>` endpoints (left behind by a reaped task whose
/// sandbox ID no longer matches any running container) fall through to
/// `None` and get dropped, so the cache never holds dead IPs.
type Discovery = (
    HashMap<Ipv4Addr, String>,
    HashMap<String, Arc<EndpointNamespace>>,
    HashMap<String, Vec<String>>,
);

async fn query_docker(diagnostics: Option<Sender<NeighbourSignal>>) -> Result<Discovery, String> {
    let retired = crate::commands::policy::exited_attachments();
    let ids = list_container_ids().await?;
    if ids.is_empty() {
        crate::commands::policy::prune_exited_attachments(retired, &HashSet::new()).await;
        return Ok((HashMap::new(), HashMap::new(), HashMap::new()));
    }
    let index = inspect_container_index(&ids).await?;

    let mut namespaces = HashMap::new();
    for (name, id, pid, sandbox) in &index.identities {
        let sandbox = if sandbox.is_empty() {
            format!("/proc/{pid}/ns/net")
        } else {
            sandbox.clone()
        };
        let observer = diagnostics
            .as_ref()
            .map(|sender| (name.clone(), sender.clone()));
        match EndpointNamespace::container(*pid, sandbox, observer).await {
            Ok(namespace) => {
                namespaces.insert(name.clone(), namespace.clone());
                namespaces.insert(id.clone(), namespace);
            }
            Err(error) => eprintln!("[nfqueue/cache] namespace {name}: {error}"),
        }
    }
    let mut conflicts = HashMap::with_capacity(index.identities.len());
    for (name, _, _, _) in &index.identities {
        let Some(namespace) = namespaces.get(name) else {
            continue;
        };
        match crate::commands::route_conflicts::collect(&namespace.handle).await {
            Ok(snapshot) => {
                conflicts.insert(name.clone(), snapshot);
            }
            Err(error) => eprintln!("[nfqueue/cache] route snapshot {name}: {error}"),
        }
    }
    let network_ids = list_network_ids().await?;

    let mut map = HashMap::new();
    for (endpoint_name, ip_cidr) in network_endpoints(&network_ids).await {
        let Some(name) = resolve_endpoint(&endpoint_name, &index) else {
            continue;
        };
        let Some(ip) = strip_cidr_to_ipv4(&ip_cidr) else {
            continue;
        };
        map.insert(ip, name);
    }

    if !retired.is_empty()
        && let Some(live) = live_namespace_keys(&index, ids.len())
    {
        crate::commands::policy::prune_exited_attachments(retired, &live).await;
    }
    Ok((map, namespaces, conflicts))
}

// A container sharing another container's namespace has no Docker sandbox
// path of its own. Its running process still protects that namespace.
fn live_namespace_keys(index: &ContainerIndex, expected: usize) -> Option<HashSet<(u64, u64)>> {
    if index.identities.len() != expected {
        return None;
    }
    index
        .identities
        .iter()
        .map(|(_, _, pid, _)| {
            let ns = std::fs::metadata(format!("/proc/{pid}/ns/net")).ok()?;
            Some((ns.dev(), ns.ino()))
        })
        .collect()
}

async fn list_container_ids() -> Result<Vec<String>, String> {
    let out = run_docker(&["ps", "-q", "--no-trunc"], "docker ps").await?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

async fn inspect_container_index(ids: &[String]) -> Result<ContainerIndex, String> {
    let mut args: Vec<&str> = vec![
        "inspect",
        "--format",
        "{{.Name}}|{{.NetworkSettings.SandboxID}}|{{.Id}}|{{.State.Pid}}|{{.NetworkSettings.SandboxKey}}",
    ];
    args.extend(ids.iter().map(String::as_str));
    let out = run_docker(&args, "docker inspect").await?;
    Ok(parse_container_index(&String::from_utf8_lossy(&out.stdout)))
}

fn parse_container_index(s: &str) -> ContainerIndex {
    let mut names = HashSet::new();
    let mut identities = Vec::new();
    let mut sandbox12_to_name = HashMap::new();
    for line in s.lines() {
        let Some((name_part, sandbox_part)) = line.split_once('|') else {
            continue;
        };
        let name = name_part.trim().trim_start_matches('/').to_string();
        if name.is_empty() {
            continue;
        }
        names.insert(name.clone());
        let mut fields = sandbox_part.split('|');
        let sandbox = fields.next().unwrap_or_default().trim();
        if let (Some(id), Some(pid), Some(path)) = (fields.next(), fields.next(), fields.next())
            && let Ok(pid) = pid.parse::<u32>()
            && pid > 0
            && !id.is_empty()
        {
            identities.push((name.clone(), id.into(), pid, path.into()));
        }
        if sandbox.len() >= SANDBOX_PREFIX_LEN {
            sandbox12_to_name.insert(sandbox[..SANDBOX_PREFIX_LEN].to_string(), name);
        }
    }
    ContainerIndex {
        names,
        identities,
        sandbox12_to_name,
    }
}

async fn list_network_ids() -> Result<Vec<String>, String> {
    let out = run_docker(&["network", "ls", "-q", "--no-trunc"], "docker network ls").await?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

async fn network_endpoints(ids: &[String]) -> Vec<(String, String)> {
    let mut endpoints = Vec::new();
    for batch in ids.chunks(16) {
        if batch.len() > 1
            && let Ok(entries) = inspect_network_endpoints(batch).await
        {
            endpoints.extend(entries);
            continue;
        }
        // One vanished network can fail the entire batch. Retry in listing order.
        for id in batch {
            match inspect_network_endpoints(std::slice::from_ref(id)).await {
                Ok(entries) => endpoints.extend(entries),
                Err(e) => {
                    eprintln!("[nfqueue/cache] network inspect {id}: {e}; skipping that network")
                }
            }
        }
    }
    endpoints
}

async fn inspect_network_endpoints(ids: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut args = vec![
        "network",
        "inspect",
        "--format",
        r#"{{range $k, $v := .Containers}}{{$v.Name}}|{{$v.IPv4Address}}{{"\n"}}{{end}}"#,
    ];
    args.extend(ids.iter().map(String::as_str));
    let out = run_docker(&args, "docker network inspect").await?;
    Ok(parse_network_endpoints(&String::from_utf8_lossy(
        &out.stdout,
    )))
}

fn parse_network_endpoints(s: &str) -> Vec<(String, String)> {
    s.lines()
        .filter_map(|line| {
            let (name, ip) = line.split_once('|')?;
            let name = name.trim();
            let ip = ip.trim();
            if name.is_empty() || ip.is_empty() {
                return None;
            }
            Some((name.to_string(), ip.to_string()))
        })
        .collect()
}

/// Resolve a network endpoint's `Name` back to a container name. Returns
/// `None` for endpoints that don't correspond to a single owning container
/// (LB sandboxes, ingress, or stale gateway endpoints whose container was
/// reaped between our `docker ps` and `docker network inspect` calls).
fn resolve_endpoint(endpoint_name: &str, idx: &ContainerIndex) -> Option<String> {
    // Direct match wins. Has to come first so that a user who deliberately
    // names their container `gateway_xxx` still resolves correctly.
    if idx.names.contains(endpoint_name) {
        return Some(endpoint_name.to_string());
    }
    // Swarm task sandbox on docker_gwbridge: endpoint name is
    // `gateway_<sandboxid[..12]>`. The 12-hex check rejects
    // `gateway_ingress-sbox` and anything else with a non-hex tail.
    if let Some(tail) = endpoint_name.strip_prefix("gateway_")
        && tail.len() == SANDBOX_PREFIX_LEN
        && tail.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return idx.sandbox12_to_name.get(tail).cloned();
    }
    None
}

fn strip_cidr_to_ipv4(ip_with_mask: &str) -> Option<Ipv4Addr> {
    let s = ip_with_mask.trim();
    let ip_part = s.split_once('/').map_or(s, |(ip, _)| ip);
    ip_part.parse().ok()
}

/// Spawn the long-running `docker events` watcher. Triggers a refresh after
/// container and network attachment changes and pokes `docker_changed` so the
/// declare-services loop in `main` re-runs immediately. If docker isn't
/// installed or the subprocess can't be spawned, the task logs and exits —
/// listener falls back to the initial cache snapshot. Restarts the
/// subprocess on unexpected exit.
pub fn spawn_events_watcher(cache: BridgeIpCache, docker_changed: Arc<Notify>) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = run_events_loop(&cache, &docker_changed).await {
                cache.namespaces.write().unwrap().clear();
                eprintln!("[nfqueue/cache] events watcher: {e}; restarting in 5s");
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        }
    });
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RefreshEvent {
    Container,
    Network,
}

fn refresh_event(line: &str) -> Option<RefreshEvent> {
    let mut fields = line.split_whitespace();
    let kind = fields.next().unwrap_or_default();
    let action = fields.next().unwrap_or_default();
    match kind {
        "container" if matches!(action, "start" | "die" | "rename" | "destroy") => {
            Some(RefreshEvent::Container)
        }
        "network" if matches!(action, "create" | "connect" | "disconnect" | "destroy") => {
            Some(RefreshEvent::Network)
        }
        _ => None,
    }
}

async fn run_events_loop(cache: &BridgeIpCache, docker_changed: &Notify) -> Result<(), String> {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs()
        .to_string();
    let mut child = tokio::process::Command::new("docker")
        .args([
            "events",
            "--since",
            &since,
            "--filter",
            "type=container",
            "--filter",
            "type=network",
            "--filter",
            "event=start",
            "--filter",
            "event=create",
            "--filter",
            "event=die",
            "--filter",
            "event=rename",
            "--filter",
            "event=destroy",
            "--filter",
            "event=connect",
            "--filter",
            "event=disconnect",
            "--format",
            "{{.Type}} {{.Action}}",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("spawn docker events: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "docker events: no stdout pipe".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "docker events: no stderr pipe".to_string())?;

    // Drain stderr concurrently so we can fold it into the error message
    // when the stream ends. Without this the failure mode (permission
    // denied, bad filter, daemon disconnect, etc.) is invisible.
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut reader = stderr;
        let _ = reader.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    });

    struct Watching(Arc<AtomicBool>);
    impl Drop for Watching {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _watching = Watching(cache.watching.clone());
    cache.refresh_watched().await;
    docker_changed.notify_one();
    let mut lines = BufReader::new(stdout).lines();
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| format!("read docker events: {e}"))?
    {
        let Some(event) = refresh_event(&line) else {
            continue;
        };
        if event == RefreshEvent::Container {
            cache.watching.store(false, Ordering::Release);
            cache.namespaces.write().unwrap().clear();
        }
        routine_log!("[nfqueue/cache] docker event: {line} — refreshing");
        cache.refresh_watched().await;
        // Cache now reflects the new task; kick the declare-services
        // loop so the ipset catches up before the new task dials.
        docker_changed.notify_one();
    }

    cache.watching.store(false, Ordering::Release);
    // stdout closed — wait for the child to exit cleanly so we get an
    // exit status, then collect whatever stderr came through.
    let status = child.wait().await.map_err(|e| format!("wait: {e}"))?;
    let stderr_text = stderr_task.await.unwrap_or_default();
    let stderr_trimmed = stderr_text.trim();
    if stderr_trimmed.is_empty() {
        Err(format!("docker events exited {status} (no stderr)"))
    } else {
        Err(format!("docker events exited {status}: {stderr_trimmed}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_refresh_events_cover_routes_without_duplicate_create_refreshes() {
        assert!(refresh_event("network create") == Some(RefreshEvent::Network));
        assert!(refresh_event("network connect") == Some(RefreshEvent::Network));
        assert!(refresh_event("container start") == Some(RefreshEvent::Container));
        assert!(refresh_event("container create").is_none());
        assert!(refresh_event("container exec_start").is_none());
    }

    #[test]
    fn docker_refresh_preserves_overlay_liveness_addresses() {
        let cache = BridgeIpCache::new();
        let bridge = Ipv4Addr::new(172, 17, 0, 3);
        let overlay = Ipv4Addr::new(10, 0, 3, 43);
        cache.replace(HashMap::from([(bridge, "source".into())]));
        cache.add_overlay("ns_101_c", overlay, "source");
        cache.replace(HashMap::from([(bridge, "source".into())]));

        assert_eq!(cache.get(overlay).as_deref(), Some("source"));
        let addresses: HashSet<_> = cache.owned_ips().into_keys().collect();
        assert_eq!(addresses, HashSet::from([bridge, overlay]));
        assert_eq!(cache.ips(), vec![bridge]);
    }

    #[test]
    fn process_egress_follows_the_exact_overlay_until_retirement() {
        let cache = BridgeIpCache::new();
        let a = Ipv4Addr::new(10, 0, 3, 43);
        let b = Ipv4Addr::new(10, 0, 3, 51);
        cache.add_overlay("ns_101_c", a, "task");
        cache.add_overlay("ns_102_c", b, "task");
        assert!(cache.bind_process_egress("ns_101_c", a, "/task/api".into()));
        assert!(cache.bind_process_egress("ns_102_c", b, "/task/worker".into()));
        assert!(!cache.bind_process_egress("ns_101_c", b, "/task/api".into()));
        assert_eq!(cache.egress_owner(a).as_deref(), Some("/task/api"));
        assert_eq!(cache.get(a).as_deref(), Some("task"));
        cache.remove_overlay("ns_101_c");
        assert_eq!(cache.egress_owner(a), None);
        assert_eq!(cache.egress_owner(b).as_deref(), Some("/task/worker"));
        assert_eq!(cache.policy_ips(), vec![b]);
    }

    #[test]
    fn same_host_teardown_keeps_the_other_endpoint_and_docker_address() {
        let cache = BridgeIpCache::new();
        let source = Ipv4Addr::new(10, 0, 3, 43);
        let peer = Ipv4Addr::new(10, 0, 3, 41);
        let bridge = Ipv4Addr::new(172, 17, 0, 3);
        cache.replace(HashMap::from([(bridge, "source".into())]));
        cache.add_overlay("ns_101_c", source, "source");
        cache.add_overlay("ns_101_s", peer, "api");
        cache.remove_overlay("ns_101_c");

        assert_eq!(cache.get(source), None);
        assert_eq!(cache.get(peer).as_deref(), Some("api"));
        assert_eq!(cache.get(bridge).as_deref(), Some("source"));
        cache.remove_overlay("ns_101_s");
        cache.add_overlay("ns_101_c", source, "replacement");
        assert_eq!(cache.get(source).as_deref(), Some("replacement"));
    }

    #[test]
    fn policy_retirement_removes_only_the_current_address_owner() {
        let cache = BridgeIpCache::new();
        let ip = Ipv4Addr::new(10, 0, 3, 43);
        cache.add_overlay("old", ip, "first");
        cache.add_overlay("new", ip, "second");
        cache.remove_policy_overlay("old", ip);
        assert_eq!(cache.get(ip).as_deref(), Some("second"));
        cache.remove_policy_overlay("new", ip);
        assert!(cache.get(ip).is_none());
    }

    #[test]
    fn rebuild_tracks_the_new_address_without_retaining_the_old_one() {
        let cache = BridgeIpCache::new();
        let old = Ipv4Addr::new(10, 0, 3, 43);
        let new = Ipv4Addr::new(10, 0, 3, 51);
        cache.add_overlay("ns_101_c", old, "source");
        cache.remove_overlay("ns_101_c");
        cache.add_overlay("ns_102_c", new, "source");
        cache.replace(HashMap::new());

        assert_eq!(cache.get(old), None);
        assert_eq!(cache.get(new).as_deref(), Some("source"));
        assert_eq!(cache.owned_ips().into_keys().collect::<Vec<_>>(), vec![new]);
    }

    #[test]
    fn edge_reachability_reports_each_failure_and_recovery_once() {
        let cache = BridgeIpCache::new();
        let local = Ipv4Addr::new(10, 0, 6, 19);
        let peer = Ipv4Addr::new(10, 0, 6, 17);
        cache.add_observed_overlay(
            "ns_194_c",
            local,
            "api3",
            194,
            7,
            [peer, Ipv4Addr::new(10, 0, 6, 18)],
        );

        let failed = NeighbourSignal {
            container: "api3".into(),
            destination: peer,
            interface_index: 7,
            link_layer_address: None,
            probes: Some(3),
            reachability: NeighbourReachability::Failed,
        };
        let change = cache.test_diagnostic_transition(&failed).unwrap();
        assert_eq!(change.net_id, 194);
        assert_eq!(change.local_ip, local);
        assert!(!change.reachable);
        assert!(cache.test_diagnostic_transition(&failed).is_none());

        let unrelated_reachable = NeighbourSignal {
            destination: Ipv4Addr::new(10, 0, 6, 18),
            reachability: NeighbourReachability::Reachable,
            ..failed.clone()
        };
        assert!(
            cache
                .test_diagnostic_transition(&unrelated_reachable)
                .is_none()
        );

        let recovered = NeighbourSignal {
            reachability: NeighbourReachability::Reachable,
            ..failed
        };
        let change = cache.test_diagnostic_transition(&recovered).unwrap();
        assert_eq!(change.net_id, 194);
        assert!(change.reachable);
        assert!(cache.test_diagnostic_transition(&recovered).is_none());
    }

    #[test]
    fn edge_reachability_ignores_unowned_neighbours() {
        let cache = BridgeIpCache::new();
        cache.add_observed_overlay(
            "ns_194_c",
            Ipv4Addr::new(10, 0, 6, 19),
            "api3",
            194,
            7,
            [Ipv4Addr::new(10, 0, 6, 17), Ipv4Addr::new(10, 0, 6, 18)],
        );

        for signal in [
            NeighbourSignal {
                container: "another-container".into(),
                destination: Ipv4Addr::new(10, 0, 6, 17),
                interface_index: 7,
                link_layer_address: None,
                probes: None,
                reachability: NeighbourReachability::Failed,
            },
            NeighbourSignal {
                container: "api3".into(),
                destination: Ipv4Addr::new(10, 0, 6, 20),
                interface_index: 7,
                link_layer_address: None,
                probes: None,
                reachability: NeighbourReachability::Failed,
            },
            NeighbourSignal {
                container: "api3".into(),
                destination: Ipv4Addr::new(10, 0, 6, 17),
                interface_index: 8,
                link_layer_address: None,
                probes: None,
                reachability: NeighbourReachability::Failed,
            },
            NeighbourSignal {
                container: "api3".into(),
                destination: Ipv4Addr::new(172, 18, 0, 1),
                interface_index: 7,
                link_layer_address: None,
                probes: None,
                reachability: NeighbourReachability::Failed,
            },
        ] {
            assert!(cache.test_diagnostic_transition(&signal).is_none());
        }
    }

    #[test]
    fn removing_an_overlay_removes_its_diagnostic_peers() {
        let cache = BridgeIpCache::new();
        let peer = Ipv4Addr::new(10, 0, 6, 17);
        cache.add_observed_overlay(
            "ns_194_c",
            Ipv4Addr::new(10, 0, 6, 19),
            "api3",
            194,
            7,
            [peer, Ipv4Addr::new(10, 0, 6, 18)],
        );
        cache.remove_overlay("ns_194_c");

        assert!(
            cache
                .test_diagnostic_transition(&NeighbourSignal {
                    container: "api3".into(),
                    destination: peer,
                    interface_index: 7,
                    link_layer_address: None,
                    probes: None,
                    reachability: NeighbourReachability::Failed,
                })
                .is_none()
        );
    }

    fn idx_with(name: &str, sandbox_prefix: &str) -> ContainerIndex {
        let mut names = HashSet::new();
        names.insert(name.to_string());
        let mut s = HashMap::new();
        s.insert(sandbox_prefix.to_string(), name.to_string());
        ContainerIndex {
            names,
            identities: Vec::new(),
            sandbox12_to_name: s,
        }
    }

    #[test]
    fn surviving_container_without_sandbox_protects_its_namespace() {
        let pid = std::process::id();
        let index = parse_container_index(&format!("/sidecar||id|{pid}|"));
        let ns = std::fs::metadata("/proc/self/ns/net").unwrap();
        assert_eq!(
            live_namespace_keys(&index, 1),
            Some(HashSet::from([(ns.dev(), ns.ino())]))
        );
        assert_eq!(live_namespace_keys(&index, 2), None);
        let vanished = parse_container_index("/sidecar||id|4294967295|");
        assert_eq!(live_namespace_keys(&vanished, 1), None);
    }

    #[test]
    fn container_index_extracts_name_and_sandbox_prefix() {
        // Real-world sample from a Swarm task: leading "/" on Name and a
        // 64-hex SandboxID we take the first 12 of.
        let s = "/myapp|ff39aaed6ec3af9adb5185fea25d959b3d8c9ce56ac1fb2d018faa45875f67f1\n";
        let idx = parse_container_index(s);
        assert!(idx.names.contains("myapp"));
        assert_eq!(
            idx.sandbox12_to_name.get("ff39aaed6ec3"),
            Some(&"myapp".to_string())
        );
    }

    #[test]
    fn container_index_handles_multiple_lines() {
        let s = "/a|aaaaaaaaaaaaffffffff\n/b|bbbbbbbbbbbbffffffff\n";
        let idx = parse_container_index(s);
        assert_eq!(idx.names.len(), 2);
        assert_eq!(
            idx.sandbox12_to_name.get("aaaaaaaaaaaa"),
            Some(&"a".to_string())
        );
        assert_eq!(
            idx.sandbox12_to_name.get("bbbbbbbbbbbb"),
            Some(&"b".to_string())
        );
    }

    #[test]
    fn container_index_skips_short_sandbox() {
        // A container with no sandbox (or one shorter than 12 chars) still
        // gets its name recorded so direct endpoint-name lookups work.
        let s = "/a|short\n";
        let idx = parse_container_index(s);
        assert!(idx.names.contains("a"));
        assert!(idx.sandbox12_to_name.is_empty());
    }

    #[test]
    fn container_index_skips_empty_name() {
        let s = "|aaaaaaaaaaaa1234567890\n";
        let idx = parse_container_index(s);
        assert!(idx.names.is_empty());
        assert!(idx.sandbox12_to_name.is_empty());
    }

    #[test]
    fn container_index_skips_malformed_lines() {
        let s = "no-pipe-here\n/ok|aaaaaaaaaaaa1234567890\n";
        let idx = parse_container_index(s);
        assert_eq!(idx.names.len(), 1);
        assert!(idx.names.contains("ok"));
    }

    #[tokio::test]
    #[ignore = "requires a stable Docker daemon with at least one network endpoint"]
    async fn network_batches_preserve_order_and_survive_a_missing_network() {
        let ids = list_network_ids().await.unwrap();
        let mut expected = Vec::new();
        for id in &ids {
            expected.extend(
                inspect_network_endpoints(std::slice::from_ref(id))
                    .await
                    .unwrap(),
            );
        }
        assert!(!expected.is_empty());
        assert_eq!(network_endpoints(&ids).await, expected);

        let mut interrupted = ids.clone();
        interrupted.insert(0, "nullnet-missing-network-for-test".into());
        assert_eq!(network_endpoints(&interrupted).await, expected);
    }

    #[test]
    fn network_endpoints_parses_basic() {
        let s = "myapp|172.17.0.5/16\ngateway_abc123def456|172.18.0.5/16\n";
        let v = parse_network_endpoints(s);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], ("myapp".to_string(), "172.17.0.5/16".to_string()));
        assert_eq!(
            v[1],
            (
                "gateway_abc123def456".to_string(),
                "172.18.0.5/16".to_string()
            )
        );
    }

    #[test]
    fn network_endpoints_skips_blanks_and_empty_fields() {
        // Blank lines, lines with no IP, lines with no name — all dropped.
        let s = "\n|\nmyapp|\n|172.17.0.5/16\nmyapp|172.17.0.5/16\n";
        let v = parse_network_endpoints(s);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0], ("myapp".to_string(), "172.17.0.5/16".to_string()));
    }

    #[test]
    fn resolve_direct_match_wins() {
        let idx = idx_with("myapp", "abc123def456");
        assert_eq!(resolve_endpoint("myapp", &idx), Some("myapp".to_string()));
    }

    #[test]
    fn resolve_direct_match_wins_even_when_name_looks_like_gateway() {
        // A user could name their container "gateway_<12hex>". The direct
        // match must take precedence over the SandboxID join so we don't
        // misroute traffic from that container.
        let mut idx = idx_with("real-app", "999999999999");
        idx.names.insert("gateway_abc123def456".to_string());
        assert_eq!(
            resolve_endpoint("gateway_abc123def456", &idx),
            Some("gateway_abc123def456".to_string())
        );
    }

    #[test]
    fn resolve_gateway_prefix_with_sandbox_match() {
        // The Swarm-on-gwbridge case: endpoint name is gateway_<sandbox12>,
        // sandbox12 matches a running task → resolves to the task's name.
        let idx = idx_with("mystack_actix-sample.1.xyz", "ff39aaed6ec3");
        assert_eq!(
            resolve_endpoint("gateway_ff39aaed6ec3", &idx),
            Some("mystack_actix-sample.1.xyz".to_string())
        );
    }

    #[test]
    fn resolve_gateway_ingress_sbox_skipped() {
        // gateway_ingress-sbox is Swarm's ingress sandbox; tail is not hex.
        let idx = idx_with("myapp", "abc123def456");
        assert_eq!(resolve_endpoint("gateway_ingress-sbox", &idx), None);
    }

    #[test]
    fn resolve_gateway_unknown_sandbox_skipped() {
        // 12 hex chars but not in the index — stale endpoint left over from
        // a reaped task. Drop it so the cache doesn't hold dead IPs.
        let idx = idx_with("myapp", "abc123def456");
        assert_eq!(resolve_endpoint("gateway_deadbeef0000", &idx), None);
    }

    #[test]
    fn resolve_lb_endpoint_skipped() {
        // Overlay LB sandbox endpoints (lb-<network>) have no single owning
        // task — they SNAT'd the real initiator out of existence.
        let idx = idx_with("myapp", "abc123def456");
        assert_eq!(resolve_endpoint("lb-some-overlay", &idx), None);
    }

    #[test]
    fn resolve_unknown_name_skipped() {
        let idx = idx_with("myapp", "abc123def456");
        assert_eq!(resolve_endpoint("random-thing", &idx), None);
    }

    #[test]
    fn strip_cidr_with_mask() {
        assert_eq!(
            strip_cidr_to_ipv4("172.18.0.5/16"),
            Some(Ipv4Addr::new(172, 18, 0, 5))
        );
    }

    #[test]
    fn strip_cidr_without_mask() {
        assert_eq!(
            strip_cidr_to_ipv4("172.18.0.5"),
            Some(Ipv4Addr::new(172, 18, 0, 5))
        );
    }

    #[test]
    fn strip_cidr_garbage_returns_none() {
        assert_eq!(strip_cidr_to_ipv4(""), None);
        assert_eq!(strip_cidr_to_ipv4("not-an-ip/16"), None);
        assert_eq!(
            strip_cidr_to_ipv4("172.18.0.5/garbage"),
            Some(Ipv4Addr::new(172, 18, 0, 5))
        );
    }

    #[tokio::test]
    async fn replace_and_get_round_trip() {
        let cache = BridgeIpCache::new();
        assert_eq!(cache.get(Ipv4Addr::new(1, 2, 3, 4)), None);

        let mut m = HashMap::new();
        m.insert(Ipv4Addr::new(1, 2, 3, 4), "alpha".to_string());
        cache.replace(m);
        assert_eq!(cache.get(Ipv4Addr::new(1, 2, 3, 4)), Some("alpha".into()));

        cache.replace(HashMap::new());
        assert_eq!(cache.get(Ipv4Addr::new(1, 2, 3, 4)), None);
    }
}
