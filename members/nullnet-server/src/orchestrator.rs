use crate::env::{ENCRYPTION_ENABLED, NET_TYPE};
use crate::events::{Event, EventStore};
use crate::geo::{GeoCache, GeoInfo};
use crate::net::{EgressRole, NetExt};
use crate::net_id_pool::{ConflictSet, NetIdAllocationError, NetIdPool, generate_key};
use crate::nullnet_grpc_impl::{EDGE_CLAIM_TIMEOUT, RoutingFailure};
use crate::services::changes::{apply_changes, detect_node_disconnect_changes};
use crate::services::input::StackMap;
use crate::services::service_info::ServiceInfo;
use crate::sessions::SessionStore;
use nullnet_grpc_lib::nullnet_grpc::{
    ContainerResume, ContainerSuspend, EgressPolicyChanged, GroupTransport, MsgId, Net, NetMessage,
    NetReady, PolicyHeartbeat, net_message,
};
use nullnet_liberror::{Error, ErrorHandler, Location, location};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tonic::{Request, Status, Streaming};
use uuid::Uuid;

type OutboundStream = mpsc::Sender<Result<NetMessage, Status>>;
type WeakOutboundStream = mpsc::WeakSender<Result<NetMessage, Status>>;
type XfrmTransportMap = HashMap<(IpAddr, IpAddr), (u32, [u8; 32])>;
const SHARED_XFRM_ID_START: u32 = 0x10_0000;
const POLICY_XFRM_ID_START: u32 = 0x20_0000;

#[derive(Debug, Default)]
struct NodeRouteConflicts {
    root: ConflictSet,
    containers: HashMap<String, ConflictSet>,
}

fn endpoint_route_conflicts<'a>(
    registry: &'a HashMap<IpAddr, NodeRouteConflicts>,
    ip: IpAddr,
    container: Option<&str>,
) -> Result<&'a ConflictSet, NetIdAllocationError> {
    let node = registry
        .get(&ip)
        .ok_or(NetIdAllocationError::ConflictDataUnavailable)?;
    match container {
        Some(container) => node
            .containers
            .get(container)
            .ok_or(NetIdAllocationError::ConflictDataUnavailable),
        None => Ok(&node.root),
    }
}

/// Initiator replica identity keying an egress edge: (node IP, docker container).
/// One edge per initiator replica multiplexes all of its external destinations.
type EgressKey = (IpAddr, Option<String>);

/// Identity of one autonomous backend edge: the initiator replica plus the
/// trigger port. One replica can hold several edges that go quiet independently.
pub(crate) type BackendKey = (String, IpAddr, Option<String>, u16);

/// A live trigger-built edge that this server holds **exactly one** refcount on.
///
/// The map entry is the refcount receipt: a session exists if and only if the
/// trigger claimed an increment that nothing has consumed yet. That is what
/// makes the liveness decrement 1:1 — see `claim_backend_session`.
#[derive(Debug, Clone)]
struct BackendSession {
    generation: Uuid,
    history_id: Option<Uuid>,
    building: bool,
    /// Which stack the edge lives in; the reap walks services per stack.
    stack: String,
    /// When the initiator's last connection on this trigger port closed, per
    /// the client's conntrack view. `None` means connections are open, or none
    /// have been reported yet — an edge is never reaped before its first flow.
    idle_since: Option<Instant>,
}

pub(crate) struct PendingBackendHistory {
    key: BackendKey,
    generation: Uuid,
    stack: String,
    net_id: u32,
    destination: String,
    setup_ms: Option<u128>,
}

/// Cap on distinct external destinations tracked per egress edge. When full, the
/// least-recently-contacted destination is evicted. Bounds memory for a service
/// that contacts a very large set of hosts (e.g. a crawler).
const MAX_DESTS_PER_EDGE: usize = 256;

/// Warn when cleanup exceeds its deadline; only completion or a closed
/// connection can release the id. A connected endpoint may still be deleting.
const TEARDOWN_ACK_GRACE: Duration = Duration::from_secs(30);

/// Per-destination stats on an egress edge, reported by the client (which owns
/// the running count and latest-seen time; the server stores them verbatim).
#[derive(Debug, Clone, Copy)]
struct DestStat {
    last_seen: u64,
    count: u64,
    /// Whether the latest attempt was denied by the egress country policy.
    blocked: bool,
    /// Whether the initiator still has a connection open to this destination,
    /// per the client's conntrack view. One edge multiplexes every destination
    /// it carries, so this — not the edge's own liveness — is what says whether
    /// a given destination is still in use.
    active: bool,
}

/// A live egress forward-proxy edge (initiator replica -> proxy host).
#[derive(Debug, Clone)]
struct EgressEdge {
    setup_ms: u128,
    generation: Uuid,
    net_id: u32,
    /// Stack + service the initiator replica is registered under. Resolved once
    /// at trigger time and carried here: the destination reports that feed the
    /// session history arrive with only an `(ip, docker)` key.
    stack: String,
    service: String,
    initiator_ip: IpAddr,
    initiator_docker: Option<String>,
    proxy_ip: IpAddr,
    /// External destinations this edge has carried, keyed by destination IP.
    /// Populated from client destination reports; lives and dies with the edge.
    destinations: HashMap<Ipv4Addr, DestStat>,
    /// When the initiator's last connection closed, per the client's conntrack
    /// view. `None` means connections are open (or none have been reported yet,
    /// which is treated the same — a brand-new edge is never reaped before its
    /// first flow is seen).
    idle_since: Option<Instant>,
    /// When the slot was reserved. Only meaningful while `net_id == 0`: it is
    /// what lets a later trigger tell a build still in flight from one whose
    /// task died without unwinding.
    reserved_at: Instant,
}

/// One contacted external destination, for topology rendering.
#[derive(Debug, Clone)]
pub(crate) struct EgressDestination {
    pub(crate) ip: Ipv4Addr,
    pub(crate) last_seen: u64,
    pub(crate) count: u64,
    /// Whether the latest attempt was denied by the egress country policy.
    pub(crate) blocked: bool,
    /// Whether a connection to this destination is still open.
    pub(crate) active: bool,
    /// Geo/ASN enrichment, if the lookup has resolved yet (else `None`).
    pub(crate) geo: Option<GeoInfo>,
}

/// Read-only snapshot of a live egress edge, for topology rendering.
#[derive(Debug, Clone)]
pub(crate) struct EgressEdgeInfo {
    pub(crate) setup_ms: u128,
    pub(crate) net_id: u32,
    pub(crate) initiator_ip: IpAddr,
    pub(crate) initiator_docker: Option<String>,
    pub(crate) proxy_ip: IpAddr,
    /// Contacted destinations, most-recently-seen first.
    pub(crate) destinations: Vec<EgressDestination>,
}

#[derive(Debug, Clone)]
pub struct Orchestrator {
    clients: Arc<RwLock<HashMap<IpAddr, OutboundStream>>>,
    inner_esp_clients: Arc<StdMutex<std::collections::HashSet<IpAddr>>>,
    /// Keeps replacement registration behind cleanup for the same node only.
    client_lifecycles: Arc<Mutex<HashMap<IpAddr, Arc<Mutex<()>>>>>,
    /// Live certificate streams own the ingress connection counts on their gRPC transport.
    proxies: Arc<RwLock<HashMap<std::net::SocketAddr, std::sync::Weak<()>>>>,
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
    net_id_pool: Arc<StdMutex<NetIdPool>>,
    route_conflicts: Arc<StdRwLock<HashMap<IpAddr, NodeRouteConflicts>>>,
    /// Live egress edges, keyed by initiator replica. Separate from the service
    /// StackMap because the proxy end is infrastructure, not a registered service.
    ///
    /// Never `remove` from this map directly — go through
    /// [`Self::remove_egress_edges`], which is what closes the removed edges'
    /// session-history rows.
    egress_edges: Arc<RwLock<HashMap<EgressKey, EgressEdge>>>,
    /// Trigger-built edges this server holds a refcount on, keyed per trigger port.
    /// The edges themselves live in the service StackMap; this records
    /// only *our* claim on them and when they last went quiet.
    backend_sessions: Arc<RwLock<HashMap<BackendKey, BackendSession>>>,
    /// IP → country/ASN cache enriching contacted egress destinations.
    geo: GeoCache,
    /// Teardowns whose net id has not yet been returned to the pool because
    /// their acks are still outstanding. Lets tests wait for the pool to reach
    /// steady state instead of racing the detached free task.
    inflight_teardowns: Arc<AtomicUsize>,
    xfrm_transports: Arc<StdMutex<XfrmTransportMap>>,
    xfrm_transport_id: Arc<AtomicU32>,
    policy_generation: Arc<AtomicU64>,
    policy_epoch: Arc<[u8; 16]>,
    pub(crate) events: EventStore,
    pub(crate) sessions: SessionStore,
}

impl Orchestrator {
    pub fn new() -> Self {
        let events = EventStore::new();
        Self {
            clients: Arc::new(RwLock::new(HashMap::new())),
            inner_esp_clients: Default::default(),
            client_lifecycles: Arc::new(Mutex::new(HashMap::new())),
            proxies: Arc::new(RwLock::new(HashMap::new())),
            pending: Arc::new(Mutex::new(HashMap::new())),
            net_id_pool: Arc::new(StdMutex::new(NetIdPool::new())),
            route_conflicts: Arc::new(StdRwLock::new(HashMap::new())),
            egress_edges: Arc::new(RwLock::new(HashMap::new())),
            backend_sessions: Arc::new(RwLock::new(HashMap::new())),
            geo: GeoCache::from_env(),
            inflight_teardowns: Arc::new(AtomicUsize::new(0)),
            xfrm_transports: Arc::new(StdMutex::new(HashMap::new())),
            xfrm_transport_id: Arc::new(AtomicU32::new(SHARED_XFRM_ID_START)),
            policy_generation: Arc::new(AtomicU64::new(1)),
            policy_epoch: Arc::new(*Uuid::new_v4().as_bytes()),
            sessions: SessionStore::with_events(events.clone()),
            events,
        }
    }

    pub(crate) async fn add_client(
        &self,
        request: Request<Streaming<MsgId>>,
        outbound: OutboundStream,
        services: Arc<RwLock<StackMap>>,
    ) -> Result<(), Error> {
        let client_ip = request
            .remote_addr()
            .ok_or("Could not get remote address for control channel request")
            .handle_err(location!())?
            .ip();

        outbound
            .send(Ok(self.policy_heartbeat()))
            .await
            .handle_err(location!())?;
        self.replace_client(
            client_ip,
            outbound.clone(),
            request
                .metadata()
                .get("nullnet-inner-esp")
                .is_some_and(|v| v.as_bytes() == b"1"),
        )
        .await;
        let closing_outbound = outbound.downgrade();
        self.policy_heartbeats(client_ip, outbound);
        if crate::routine_diagnostics() {
            self.events
                .emit(Event::node_connected(client_ip.to_string()))
                .await;
        }

        let mut inbound = request.into_inner();
        let orchestrator = self.clone();
        tokio::spawn(async move {
            while let Ok(Some(msg_id)) = inbound.message().await.inspect_err(|error| {
                eprintln!("Control channel from '{client_ip}' failed: {error:?}");
            }) {
                if let Some(tx) = orchestrator.pending.lock().await.remove(&msg_id.id) {
                    let _ = tx.send(());
                }
            }

            orchestrator
                .handle_control_channel_close(client_ip, &closing_outbound, &services)
                .await;
        });

        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn remove_client(&self, ip: &IpAddr) {
        self.clients.write().await.remove(ip);
    }

    async fn client_lifecycle(&self, client_ip: IpAddr) -> Arc<Mutex<()>> {
        self.client_lifecycles
            .lock()
            .await
            .entry(client_ip)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn replace_client(&self, client_ip: IpAddr, outbound: OutboundStream, inner_esp: bool) {
        let lifecycle = self.client_lifecycle(client_ip).await;
        let _guard = lifecycle.lock().await;
        let mut clients = self.clients.write().await;
        let mut capable = self.inner_esp_clients.lock().unwrap();
        if inner_esp {
            capable.insert(client_ip);
        } else {
            capable.remove(&client_ip);
        }
        clients.insert(client_ip, outbound);
    }

    #[cfg(test)]
    pub(crate) async fn handle_node_disconnect(
        &self,
        client_ip: IpAddr,
        services: &Arc<RwLock<StackMap>>,
    ) {
        self.remove_client(&client_ip).await;
        self.apply_node_disconnect(client_ip, services).await;
    }

    async fn handle_control_channel_close(
        &self,
        client_ip: IpAddr,
        closing: &WeakOutboundStream,
        services: &Arc<RwLock<StackMap>>,
    ) {
        let lifecycle = self.client_lifecycle(client_ip).await;
        let lifecycle_guard = lifecycle.lock().await;
        let mut clients = self.clients.write().await;
        if !clients.get(&client_ip).is_some_and(|current| {
            closing
                .upgrade()
                .is_some_and(|closing| current.same_channel(&closing))
        }) {
            return;
        }
        clients.remove(&client_ip);
        self.inner_esp_clients.lock().unwrap().remove(&client_ip);
        drop(clients);

        eprintln!("Control channel from '{client_ip}' closed");
        self.apply_node_disconnect(client_ip, services).await;
        drop(lifecycle_guard);
    }

    async fn apply_node_disconnect(&self, client_ip: IpAddr, services: &Arc<RwLock<StackMap>>) {
        self.route_conflicts.write().unwrap().remove(&client_ip);
        let mut unavailable = Vec::new();
        // A disconnected node may host replicas in multiple stacks; apply
        // the per-stack disconnect logic to each.
        let mut services_guard = services.write().await;
        let stack_names: Vec<String> = services_guard.keys().cloned().collect();
        for stack in stack_names {
            let Some(stack_map) = services_guard.get_mut(&stack) else {
                continue;
            };
            let changes = detect_node_disconnect_changes(stack_map, client_ip);
            let affected: Vec<_> = changes
                .iter()
                .filter_map(|change| {
                    if let crate::services::changes::ServiceChange::ReplicasRemoved {
                        name, ..
                    } = change
                    {
                        Some(name.clone())
                    } else {
                        None
                    }
                })
                .collect();
            apply_changes(changes, stack_map, None, self, &stack).await;
            for name in affected {
                if let Some(ServiceInfo::Unregistered(info)) = stack_map.get_mut(&name) {
                    info.outage_reported = true;
                    unavailable.push(format!("{stack}/{name}"));
                }
            }
        }
        unavailable.sort_unstable();
        self.events
            .emit(Event::node_disconnected(client_ip.to_string(), unavailable))
            .await;
        drop(services_guard);

        // Tear down egress edges anchored on the disconnected node, whether it
        // was an initiator or the proxy itself.
        self.teardown_egress_edges_for_node(client_ip).await;
    }

    /// Ensure a single egress edge exists from `(initiator_ip, initiator_docker)`
    /// to the proxy. Returns `Ok(true)` if a new edge was built, `Ok(false)` if
    /// one already exists (idempotent — one edge per initiator replica serves all
    /// external destinations). Race-safe: the slot is reserved under the write
    /// lock before the async NET setup, so concurrent triggers collapse to one.
    pub(crate) async fn ensure_egress_edge(
        &self,
        stack: &str,
        service: &str,
        initiator_ip: IpAddr,
        initiator_docker: Option<String>,
        proxy_ip: IpAddr,
    ) -> Result<bool, RoutingFailure> {
        let key = (initiator_ip, initiator_docker.clone());
        let generation = Uuid::new_v4();
        // Set when this call reclaimed a stranded reservation; emitted after the
        // write lock is dropped.
        let mut stale = None;

        // Reserve the slot (net_id filled in after allocation).
        {
            let mut edges = self.egress_edges.write().await;
            match edges.get(&key) {
                // A live edge, or a reservation another task is still resolving.
                Some(e) if e.net_id != 0 || e.reserved_at.elapsed() < EDGE_CLAIM_TIMEOUT => {
                    return Ok(false);
                }
                // A reservation older than any build can legitimately take, so
                // its task is gone. Nothing else clears one: it is filtered out
                // of the snapshot and out of the reaper, so without this every
                // later trigger answers Ok(false) and the initiator's egress
                // stays dead until its client restarts. Take it over.
                Some(e) => {
                    let stranded = e.reserved_at.elapsed();
                    eprintln!(
                        "[egress] reclaiming a stale reservation for '{service}' ({initiator_ip}), \
                         stranded {}s",
                        stranded.as_secs()
                    );
                    stale = Some(stranded.as_secs());
                }
                None => {}
            }
            edges.insert(
                key.clone(),
                EgressEdge {
                    setup_ms: 0,
                    generation,
                    net_id: 0,
                    stack: stack.to_string(),
                    service: service.to_string(),
                    initiator_ip,
                    initiator_docker: initiator_docker.clone(),
                    proxy_ip,
                    destinations: HashMap::new(),
                    idle_since: None,
                    reserved_at: Instant::now(),
                },
            );
        }

        if let Some(stranded_secs) = stale {
            self.events
                .emit(Event::egress_reservation_reclaimed(
                    service.to_string(),
                    initiator_ip.to_string(),
                    stranded_secs,
                ))
                .await;
        }

        let net_id = match self.allocate_compatible_net_id(
            initiator_ip,
            initiator_docker.as_deref(),
            proxy_ip,
            None,
        ) {
            Ok(net_id) => net_id,
            Err(error) => {
                self.remove_egress_edges(|k, e| k == &key && e.generation == generation)
                    .await;
                if let Some(reason) = self
                    .events
                    .allocation_failure(error, service, initiator_ip, proxy_ip)
                    .await
                {
                    return Err(RoutingFailure::Reported(reason));
                }
                Err("Endpoint route conflict data is unavailable").handle_err(location!())?
            }
        };

        let encrypted = *ENCRYPTION_ENABLED;
        let xfrm_transport = (encrypted && *NET_TYPE == Net::Vxlan && initiator_ip != proxy_ip)
            .then(|| self.xfrm_transport(initiator_ip, proxy_ip));
        let encryption_key = xfrm_transport
            .map(|(_, key)| key)
            .unwrap_or_else(|| if encrypted { generate_key() } else { [0u8; 32] });
        let xfrm_transport_id = xfrm_transport.map(|(id, _)| id);
        let dstport = None;

        // Gateway is the server side (Intercept -> forward/MASQUERADE); initiator
        // is the client side (Steer -> policy-route + SNAT). docker tuple is (client, server).
        let dockers = (initiator_docker.clone(), None);
        let proxy_res = self.send_net_setup(
            proxy_ip,
            None,
            net_id,
            initiator_ip,
            dockers.clone(),
            None,
            encryption_key,
            xfrm_transport_id,
            dstport,
            encrypted,
            EgressRole::Intercept,
            None,
        );
        let init_res = self.send_net_setup(
            initiator_ip,
            Some("nullnet-egress".to_string()),
            net_id,
            proxy_ip,
            dockers,
            None,
            encryption_key,
            xfrm_transport_id,
            dstport,
            encrypted,
            EgressRole::Steer,
            None,
        );
        let (proxy_ok, init_ok) = tokio::join!(proxy_res, init_res);

        if proxy_ok.is_none()
            || init_ok.is_none()
            || !self.send_net_ready(initiator_ip, net_id).await
        {
            self.events
                .emit(Event::edge_setup_unconfirmed(net_id, service.to_string()))
                .await;
            self.send_net_teardown(initiator_ip, initiator_docker, proxy_ip, None, net_id)
                .await;
            self.remove_egress_edges(|k, e| k == &key && e.generation == generation)
                .await;
            return Err(RoutingFailure::Reported(
                "Egress endpoint setup or activation was not confirmed",
            ));
        }

        // Promote the reservation to a live edge with its allocated net_id.
        // If a concurrent teardown (container death / node disconnect) removed
        // the reservation during the async build above, the slot is gone: reap
        // the tunnel we just built and free the id, rather than leaking an
        // orphaned edge that no map entry can ever reap.
        let promoted = {
            let mut edges = self.egress_edges.write().await;
            match edges.get_mut(&key) {
                Some(edge) if edge.generation == generation => {
                    edge.net_id = net_id;
                    edge.setup_ms = edge.reserved_at.elapsed().as_millis();
                    true
                }
                _ => false,
            }
        };
        if !promoted {
            self.send_net_teardown(initiator_ip, initiator_docker, proxy_ip, None, net_id)
                .await;
            return Ok(false);
        }
        self.persist_edge_destinations(&key).await;
        Ok(true)
    }

    /// Kick off (cached, once-per-IP) geo/ASN enrichment for an ingress client IP.
    /// Fire-and-forget; the resolved value is read later via `geo_get`.
    pub(crate) fn ensure_geo(&self, ip: Ipv4Addr) {
        self.geo.ensure(ip);
    }

    /// Cached geo/ASN for `ip`, if resolved yet — inlined into session JSON so the
    /// UI can render an ingress IP's flag + org (mirrors egress destinations).
    pub(crate) fn geo_get(&self, ip: Ipv4Addr) -> Option<GeoInfo> {
        self.geo.get(ip)
    }

    /// Snapshot the live egress edges (initiator replica -> proxy) for topology
    /// rendering. Reservations that never completed (`net_id == 0`) are omitted.
    pub(crate) async fn egress_edges_snapshot(&self) -> Vec<EgressEdgeInfo> {
        self.egress_edges
            .read()
            .await
            .values()
            .filter(|e| e.net_id != 0)
            .map(|e| {
                let mut destinations: Vec<EgressDestination> = e
                    .destinations
                    .iter()
                    .map(|(ip, s)| EgressDestination {
                        ip: *ip,
                        last_seen: s.last_seen,
                        count: s.count,
                        blocked: s.blocked,
                        active: s.active,
                        geo: self.geo.get(*ip),
                    })
                    .collect();
                // Live destinations first — like the Sessions page, where a
                // session still running sorts above every finished one.
                destinations.sort_by(|a, b| {
                    b.active
                        .cmp(&a.active)
                        .then(b.last_seen.cmp(&a.last_seen))
                        .then(a.ip.cmp(&b.ip))
                });
                EgressEdgeInfo {
                    setup_ms: e.setup_ms,
                    net_id: e.net_id,
                    initiator_ip: e.initiator_ip,
                    initiator_docker: e.initiator_docker.clone(),
                    proxy_ip: e.proxy_ip,
                    destinations,
                }
            })
            .collect()
    }

    /// Record a client-reported external destination on the edge keyed by
    /// `(initiator_ip, initiator_docker)` — the SAME key `ensure_egress_edge` uses,
    /// so the report lands on the correct edge. `count`/`last_seen` are the
    /// client's authoritative values and stored verbatim. No-op if no edge exists
    /// (the client re-sends on its next flush once the edge is up). Bounded by
    /// `MAX_DESTS_PER_EDGE` with least-recently-seen eviction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn record_egress_destination(
        &self,
        initiator_ip: IpAddr,
        initiator_docker: Option<String>,
        dst_ip: Ipv4Addr,
        count: u64,
        last_seen: u64,
        blocked: bool,
        active: bool,
    ) {
        let key = (initiator_ip, initiator_docker);
        let mut edges = self.egress_edges.write().await;
        let persist = {
            let Some(edge) = edges.get_mut(&key) else {
                return;
            };
            // Kick off (cached, once-per-IP) geo/ASN enrichment for the UI.
            self.geo.ensure(dst_ip);
            match edge.destinations.get_mut(&dst_ip) {
                Some(stat) => {
                    stat.last_seen = last_seen;
                    stat.count = count;
                    stat.blocked = blocked;
                    stat.active = active;
                }
                None => {
                    if edge.destinations.len() >= MAX_DESTS_PER_EDGE
                        && let Some(oldest) = edge
                            .destinations
                            .iter()
                            .min_by_key(|(_, s)| s.last_seen)
                            .map(|(ip, _)| *ip)
                    {
                        edge.destinations.remove(&oldest);
                    }
                    edge.destinations.insert(
                        dst_ip,
                        DestStat {
                            last_seen,
                            count,
                            blocked,
                            active,
                        },
                    );
                }
            }
            // A reservation still being built has no id to file the row under.
            // The client will not re-send an unchanged entry, so the row is
            // written from the map instead, by `persist_edge_destinations` at
            // promotion. Mirrors `egress_edges_snapshot`.
            (edge.net_id != 0).then(|| {
                (
                    edge.stack.clone(),
                    edge.service.clone(),
                    edge.net_id,
                    edge.proxy_ip,
                    edge.setup_ms,
                    edge.generation,
                )
            })
        };

        let Some((stack, service, net_id, proxy_ip, setup_ms, generation)) = persist else {
            return;
        };
        self.sessions
            .record_egress_destination(
                &stack,
                &service,
                net_id,
                &dst_ip.to_string(),
                &key.0.to_string(),
                key.1.as_deref(),
                &proxy_ip.to_string(),
                setup_ms,
                generation,
                last_seen as i64,
                blocked,
                active,
                self.geo.get(dst_ip),
            )
            .await;
    }

    /// Write session rows for the destinations an edge accumulated while it was
    /// still a reservation.
    ///
    /// Those reports arrived with no net id to file them under, and the client
    /// only re-sends a destination whose counts changed — so without this they
    /// stay in the topology map and never reach the history at all.
    async fn persist_edge_destinations(&self, key: &EgressKey) {
        let edges = self.egress_edges.read().await;
        let pending = {
            let Some(edge) = edges.get(key).filter(|e| e.net_id != 0) else {
                return;
            };
            let dests: Vec<(Ipv4Addr, DestStat)> =
                edge.destinations.iter().map(|(ip, s)| (*ip, *s)).collect();
            (
                edge.stack.clone(),
                edge.service.clone(),
                edge.net_id,
                edge.proxy_ip,
                edge.setup_ms,
                edge.generation,
                dests,
            )
        };
        let (stack, service, net_id, proxy_ip, setup_ms, generation, dests) = pending;
        for (dst_ip, stat) in dests {
            self.sessions
                .record_egress_destination(
                    &stack,
                    &service,
                    net_id,
                    &dst_ip.to_string(),
                    &key.0.to_string(),
                    key.1.as_deref(),
                    &proxy_ip.to_string(),
                    setup_ms,
                    generation,
                    stat.last_seen as i64,
                    stat.blocked,
                    stat.active,
                    self.geo.get(dst_ip),
                )
                .await;
        }
    }

    /// Geo/ASN data for `ip`, for a traffic filter check — awaits the
    /// (cached, once-per-IP) geo lookup. `None` = unresolved.
    pub(crate) async fn destination_geo(&self, ip: Ipv4Addr) -> Option<GeoInfo> {
        self.geo.lookup_now(ip).await
    }

    /// The single way an egress edge leaves `egress_edges`, and therefore the
    /// single place its session-history rows are closed. Every reap path funnels
    /// through here so that a future one cannot remove an edge and leave its
    /// destinations reading as live forever — which a recycled net id would then
    /// be adopted onto.
    ///
    /// Reservations (`net_id == 0`) carry no rows yet, so they are just dropped.
    /// Tunnel teardown is deliberately *not* part of this: the rollback paths in
    /// `ensure_egress_edge` unwind a tunnel whose edge never got its net id, so
    /// they own that half themselves.
    async fn remove_egress_edges(
        &self,
        pred: impl Fn(&EgressKey, &EgressEdge) -> bool,
    ) -> Vec<EgressEdge> {
        let mut edges = self.egress_edges.write().await;
        let removed: Vec<EgressEdge> = {
            let keys: Vec<EgressKey> = edges
                .iter()
                .filter(|(k, e)| pred(k, e))
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter().filter_map(|k| edges.remove(&k)).collect()
        };
        for e in &removed {
            if e.net_id != 0 {
                self.sessions.close_egress_edge(e.net_id).await;
            }
        }
        removed
    }

    /// Tear down every egress edge anchored on `node_ip` (as initiator or proxy).
    async fn teardown_egress_edges_for_node(&self, node_ip: IpAddr) {
        let removed = self
            .remove_egress_edges(|_, e| e.initiator_ip == node_ip || e.proxy_ip == node_ip)
            .await;
        for e in removed {
            // Skip reservations that never completed (net_id still 0).
            if e.net_id == 0 {
                continue;
            }
            self.send_net_teardown(
                e.initiator_ip,
                e.initiator_docker,
                e.proxy_ip,
                None,
                e.net_id,
            )
            .await;
        }
    }

    /// Record an egress open-connection transition reported by the client.
    ///
    /// `active` is the client's conntrack-backed answer to "does any connection
    /// still exist", not "has traffic moved recently" — see
    /// docs/uniform-edge-liveness-plan.md §3.
    pub(crate) async fn set_egress_liveness(
        &self,
        initiator_ip: IpAddr,
        initiator_docker: Option<String>,
        active: bool,
    ) {
        let key: EgressKey = (initiator_ip, initiator_docker);
        let mut edges = self.egress_edges.write().await;
        if let Some(edge) = edges.get_mut(&key) {
            edge.idle_since = (!active).then(Instant::now);
        }
    }

    /// Reap egress edges that have had no open connection for `debounce`.
    ///
    /// The debounce is not an idle timeout: the client only reports idle once
    /// the kernel says the flows are gone. It exists because *how promptly*
    /// conntrack says so swings between ~10s and ~120s depending on which peer
    /// closed first (§4d.2), and rebuilding a tunnel per burst of traffic is
    /// wasteful. It makes the reap rate depend on us rather than on the remote
    /// peer.
    pub(crate) async fn reap_idle_egress_edges(&self, debounce: Duration) {
        let now = Instant::now();
        let removed = self
            .remove_egress_edges(|_, e| {
                e.net_id != 0
                    && e.idle_since
                        .is_some_and(|since| now.duration_since(since) >= debounce)
            })
            .await;
        for e in removed {
            routine_log!(
                "Egress edge for '{}' ({}) idle past the debounce; tearing down net {}",
                e.initiator_docker.as_deref().unwrap_or("<host>"),
                e.initiator_ip,
                e.net_id
            );
            self.send_net_teardown(
                e.initiator_ip,
                e.initiator_docker,
                e.proxy_ip,
                None,
                e.net_id,
            )
            .await;
        }
    }

    /// How long until the nearest egress edge becomes reapable, if any.
    /// Keeps the timeout loop from sleeping past a due reap.
    ///
    /// Must apply the **same** `net_id != 0` filter as `reap_idle_egress_edges`.
    /// An edge still being built holds a placeholder id, and an idle report can
    /// land on it while the VXLAN setup is in flight; counting it here while the
    /// reap skips it makes the loop compute a zero sleep, decline to reap, and
    /// spin at full tilt until the build finishes.
    pub(crate) async fn nearest_egress_expiry(&self, debounce: Duration) -> Option<Duration> {
        let now = Instant::now();
        self.egress_edges
            .read()
            .await
            .values()
            .filter(|e| e.net_id != 0)
            .filter_map(|e| e.idle_since)
            .map(|since| debounce.saturating_sub(now.duration_since(since)))
            .min()
    }

    /// Outbound reservations and live sessions also keep their source running.
    pub(crate) async fn has_outgoing_work(&self, ip: IpAddr, container: &str) -> bool {
        if self
            .backend_sessions
            .read()
            .await
            .keys()
            .any(|(_, source_ip, docker, _)| {
                *source_ip == ip && docker.as_deref() == Some(container)
            })
        {
            return true;
        }
        self.egress_edges
            .read()
            .await
            .contains_key(&(ip, Some(container.to_string())))
    }

    /// Called under the services lock, before any edge can be reserved.
    pub(crate) async fn claim_backend_session(&self, key: BackendKey, stack: &str) -> Option<Uuid> {
        let mut sessions = self.backend_sessions.write().await;
        if sessions.contains_key(&key) {
            return None;
        }
        let generation = Uuid::new_v4();
        sessions.insert(
            key,
            BackendSession {
                generation,
                history_id: None,
                building: true,
                stack: stack.to_string(),
                idle_since: None,
            },
        );
        Some(generation)
    }

    /// Called under the services lock; storage is deferred until that lock drops.
    pub(crate) async fn finish_backend_session(
        &self,
        key: &BackendKey,
        generation: Uuid,
        net_id: u32,
        destination: &str,
        setup_ms: Option<u128>,
    ) -> Option<PendingBackendHistory> {
        let mut sessions = self.backend_sessions.write().await;
        let session = sessions
            .get_mut(key)
            .filter(|s| s.generation == generation)?;
        session.building = false;
        Some(PendingBackendHistory {
            key: key.clone(),
            generation,
            stack: session.stack.clone(),
            net_id,
            destination: destination.to_string(),
            setup_ms,
        })
    }

    pub(crate) async fn persist_backend_session(&self, pending: PendingBackendHistory) {
        let history_id = self
            .sessions
            .open_backend(
                &pending.stack,
                &pending.key,
                pending.net_id,
                &pending.destination,
                pending.setup_ms,
            )
            .await;
        let mut sessions = self.backend_sessions.write().await;
        if let Some(session) = sessions
            .get_mut(&pending.key)
            .filter(|s| s.generation == pending.generation)
        {
            session.history_id = history_id;
        } else {
            drop(sessions);
            self.sessions.close_backend(history_id).await;
        }
    }

    pub(crate) async fn cancel_backend_session(&self, key: &BackendKey, generation: Uuid) {
        let removed = {
            let mut sessions = self.backend_sessions.write().await;
            if sessions
                .get(key)
                .is_some_and(|s| s.generation == generation)
            {
                sessions.remove(key)
            } else {
                None
            }
        };
        if let Some(session) = removed {
            self.sessions.close_backend(session.history_id).await;
        }
    }

    /// Invalidate a build and leave its increments for its own unwind.
    pub(crate) async fn cancel_backend_build(&self, key: &BackendKey) -> bool {
        let mut sessions = self.backend_sessions.write().await;
        if sessions.get(key).is_some_and(|s| s.building) {
            sessions.remove(key);
            true
        } else {
            false
        }
    }

    /// Record a backend edge's open-connection transition reported by the client.
    ///
    /// A report for a session we hold no refcount on is ignored: there is
    /// nothing for us to release, and inventing an entry would let the next
    /// decrement land on a refcount somebody else contributed.
    pub(crate) async fn set_backend_liveness(&self, key: &BackendKey, active: bool) {
        if let Some(session) = self.backend_sessions.write().await.get_mut(key) {
            session.idle_since = (!active).then(Instant::now);
        }
    }

    /// Take the sessions whose last connection closed at least `debounce` ago.
    ///
    /// Removing them here is what makes the reap exactly once: the caller then
    /// performs the single matching decrement, and a later duplicate report
    /// finds no session.
    pub(crate) async fn take_due_backend_sessions(
        &self,
        debounce: Duration,
    ) -> Vec<(BackendKey, String, Option<Uuid>)> {
        let now = Instant::now();
        let mut sessions = self.backend_sessions.write().await;
        let due: Vec<BackendKey> = sessions
            .iter()
            .filter(|(_, s)| {
                !s.building
                    && s.idle_since
                        .is_some_and(|since| now.duration_since(since) >= debounce)
            })
            .map(|(k, _)| k.clone())
            .collect();
        let mut expired = Vec::new();
        for key in due {
            if let Some(session) = sessions.remove(&key) {
                expired.push((key, session));
            }
        }
        drop(sessions);
        expired
            .into_iter()
            .map(|(key, session)| (key, session.stack, session.history_id))
            .collect()
    }

    /// How long until the nearest backend edge becomes reapable, if any.
    pub(crate) async fn nearest_backend_expiry(&self, debounce: Duration) -> Option<Duration> {
        let now = Instant::now();
        self.backend_sessions
            .read()
            .await
            .values()
            .filter(|s| !s.building)
            .filter_map(|s| s.idle_since)
            .map(|since| debounce.saturating_sub(now.duration_since(since)))
            .min()
    }

    /// Whether we currently hold a refcount for this trigger session.
    #[cfg(test)]
    pub(crate) async fn holds_backend_session(&self, key: &BackendKey) -> bool {
        self.backend_sessions.read().await.contains_key(key)
    }

    /// Drop our claim on `ports`' edges for one initiator replica.
    ///
    /// Called from every teardown path that decrements a backend edge from
    /// somewhere else: that teardown consumed our increment, so keeping the
    /// session would let a later close decrement a second time.
    pub(crate) async fn forget_backend_sessions(
        &self,
        service: &str,
        ip: IpAddr,
        docker: Option<&str>,
        ports: &[u16],
    ) {
        let mut sessions = self.backend_sessions.write().await;
        let mut removed = Vec::new();
        for port in ports {
            if let Some(session) =
                sessions.remove(&(service.to_string(), ip, docker.map(String::from), *port))
            {
                removed.push(session);
            }
        }
        drop(sessions);
        for session in removed {
            self.sessions.close_backend(session.history_id).await;
        }
    }

    /// Tear down egress edges on `node_ip` whose initiator container is no longer
    /// in `live` (container died / dereg'd with the node still up). Host-process
    /// edges (no container) are left alone.
    pub(crate) async fn teardown_egress_edges_for_missing_containers(
        &self,
        node_ip: IpAddr,
        live: &std::collections::HashSet<String>,
    ) {
        let removed = self
            .remove_egress_edges(|_, e| {
                e.initiator_ip == node_ip
                    && e.initiator_docker
                        .as_ref()
                        .is_some_and(|c| !live.contains(c))
            })
            .await;
        for e in removed {
            if e.net_id == 0 {
                continue;
            }
            eprintln!(
                "[egress] reaping edge for gone container {:?} on {}",
                e.initiator_docker, e.initiator_ip
            );
            self.send_net_teardown(
                e.initiator_ip,
                e.initiator_docker,
                e.proxy_ip,
                None,
                e.net_id,
            )
            .await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_net_setup(
        &self,
        dest: IpAddr,
        remote_server_name: Option<String>,
        net_id: u32,
        remote: IpAddr,
        docker_containers: (Option<String>, Option<String>),
        dnat_port: Option<u32>,
        encryption_key: [u8; 32],
        xfrm_transport_id: Option<u32>,
        dstport: Option<u32>,
        encrypted: bool,
        egress: EgressRole,
        group_transport: Option<GroupTransport>,
    ) -> Option<Ipv4Addr> {
        self.send_control(dest, |msg_id| {
            NET_TYPE.setup(
                msg_id.id,
                dest,
                remote_server_name,
                net_id,
                remote,
                docker_containers,
                dnat_port,
                encryption_key,
                xfrm_transport_id,
                dstport,
                encrypted,
                egress,
                group_transport,
            )
        })
        .await
    }

    async fn send_control<T>(
        &self,
        dest: IpAddr,
        message: impl FnOnce(MsgId) -> Option<(T, NetMessage)>,
    ) -> Option<T> {
        let outbound = self.clients.read().await.get(&dest).cloned()?;
        let id = Uuid::new_v4().to_string();
        let (value, message) = message(MsgId { id: id.clone() })?;
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id.clone(), tx);
        if outbound.send(Ok(message)).await.is_err() {
            self.pending.lock().await.remove(&id);
            return None;
        }
        match tokio::time::timeout(Duration::from_secs(30), rx).await {
            Ok(Ok(())) => Some(value),
            _ => {
                self.pending.lock().await.remove(&id);
                None
            }
        }
    }

    pub(crate) async fn send_net_ready(&self, dest: IpAddr, net_id: u32) -> bool {
        self.send_control(dest, |msg_id| {
            Some((
                (),
                NetMessage {
                    message: Some(net_message::Message::NetReady(NetReady {
                        msg_id: Some(msg_id),
                        net_id,
                    })),
                },
            ))
        })
        .await
        .is_some()
    }

    /// Fire-and-forget: tell the host running `docker_container` to `docker pause` it.
    /// Mirrors `send_net_teardown` — no ack; the caller marks the replica suspended.
    pub(crate) async fn send_container_suspend(&self, dest: IpAddr, docker_container: String) {
        let outbound = self.clients.read().await.get(&dest).cloned();
        if let Some(outbound) = outbound {
            routine_log!("Suspending container '{docker_container}' on {dest}");
            let message = NetMessage {
                message: Some(net_message::Message::ContainerSuspend(ContainerSuspend {
                    docker_container,
                })),
            };
            let _ = outbound.send(Ok(message)).await.handle_err(location!());
        }
    }

    /// Fire-and-forget broadcast: an egress country policy changed on a config
    /// reload. Every client drops its cached policy verdicts and flushes
    /// conntrack, so live flows re-verdict (newly-denied ones die). Coarse by
    /// design — reloads are rare and re-verdicting is cheap.
    pub(crate) async fn broadcast_egress_policy_changed(&self) {
        let outbounds: Vec<(IpAddr, OutboundStream)> = self
            .clients
            .read()
            .await
            .iter()
            .map(|(ip, o)| (*ip, o.clone()))
            .collect();
        for (ip, outbound) in outbounds {
            routine_log!("Notifying {ip} of egress policy change");
            let message = NetMessage {
                message: Some(net_message::Message::EgressPolicyChanged(
                    EgressPolicyChanged {},
                )),
            };
            let _ = outbound.send(Ok(message)).await.handle_err(location!());
        }
    }

    /// Ack'd: tell the host to `docker unpause` `docker_container` and wait until it
    /// confirms the container is running again. Mirrors `send_net_setup`'s pending-map
    /// + 30s timeout. Returns `true` once the client acks (service is serving).
    pub(crate) async fn send_container_resume(
        &self,
        dest: IpAddr,
        docker_container: String,
    ) -> bool {
        routine_log!("Resuming container '{docker_container}' on {dest}");
        self.send_control(dest, |msg_id| {
            Some((
                (),
                NetMessage {
                    message: Some(net_message::Message::ContainerResume(ContainerResume {
                        msg_id: Some(msg_id),
                        docker_container,
                    })),
                },
            ))
        })
        .await
        .is_some()
    }

    #[cfg(test)]
    pub(crate) async fn allocate_net_id(&self) -> Option<u32> {
        self.net_id_pool.lock().unwrap().allocate()
    }

    pub(crate) fn replace_route_conflicts(
        &self,
        node: IpAddr,
        root_cidrs: &[String],
        containers: &[(String, Vec<String>)],
    ) -> Result<(), String> {
        let root = ConflictSet::from_cidrs(root_cidrs)?;
        let mut container_sets = HashMap::with_capacity(containers.len());
        for (container, cidrs) in containers {
            let conflicts = root.union(&ConflictSet::from_cidrs(cidrs)?);
            container_sets.insert(container.clone(), conflicts);
        }
        self.route_conflicts.write().unwrap().insert(
            node,
            NodeRouteConflicts {
                root,
                containers: container_sets,
            },
        );
        Ok(())
    }

    pub(crate) fn allocate_compatible_net_id(
        &self,
        first_ip: IpAddr,
        first_container: Option<&str>,
        second_ip: IpAddr,
        second_container: Option<&str>,
    ) -> Result<u32, NetIdAllocationError> {
        let registry = self.route_conflicts.read().unwrap();
        let first = endpoint_route_conflicts(&registry, first_ip, first_container)?;
        let second = endpoint_route_conflicts(&registry, second_ip, second_container)?;
        let mut pool = self.net_id_pool.lock().unwrap();
        if let Some(net_id) = pool.allocate_avoiding(&[first, second]) {
            return Ok(net_id);
        }
        Err(if pool.has_available() {
            NetIdAllocationError::RouteConflicts
        } else {
            NetIdAllocationError::Exhausted
        })
    }

    pub(crate) fn xfrm_transport(&self, first: IpAddr, second: IpAddr) -> (u32, [u8; 32]) {
        let hosts = if first < second {
            (first, second)
        } else {
            (second, first)
        };
        *self
            .xfrm_transports
            .lock()
            .unwrap()
            .entry(hosts)
            .or_insert_with(|| {
                (
                    self.xfrm_transport_id.fetch_add(1, Ordering::Relaxed),
                    generate_key(),
                )
            })
    }

    pub(crate) fn inner_esp_pair(&self, a: IpAddr, b: IpAddr) -> bool {
        let clients = self.inner_esp_clients.lock().unwrap();
        clients.contains(&a) && clients.contains(&b)
    }

    pub(crate) fn group_transport(&self, net_id: u32, carrier: Option<u64>) -> GroupTransport {
        let generation = self.policy_generation.fetch_add(1, Ordering::Relaxed);
        GroupTransport {
            id: POLICY_XFRM_ID_START + net_id,
            encryption_key: generate_key().to_vec(),
            peer_container: false,
            generation,
            carrier_id: carrier.unwrap_or(generation),
            dedicated_local: false,
            inner_esp: false,
        }
    }

    fn policy_heartbeat(&self) -> NetMessage {
        NetMessage {
            message: Some(net_message::Message::PolicyHeartbeat(PolicyHeartbeat {
                server_epoch: self.policy_epoch.to_vec(),
            })),
        }
    }

    fn policy_heartbeats(&self, ip: IpAddr, outbound: OutboundStream) {
        let clients = self.clients.clone();
        let epoch = self.policy_epoch.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if !clients
                    .read()
                    .await
                    .get(&ip)
                    .is_some_and(|current| current.same_channel(&outbound))
                {
                    break;
                }
                let message = NetMessage {
                    message: Some(net_message::Message::PolicyHeartbeat(PolicyHeartbeat {
                        server_epoch: epoch.to_vec(),
                    })),
                };
                if outbound.send(Ok(message)).await.is_err() {
                    break;
                }
            }
        });
    }

    /// Release a `net_id` that was allocated but never dispatched to either
    /// endpoint (e.g. a follow-up allocation failed). No teardown messages
    /// are sent — nothing was ever set up on either client.
    pub(crate) async fn free_net_id(&self, net_id: u32) {
        self.net_id_pool.lock().unwrap().free(net_id);
    }

    pub(crate) async fn connected_node_ips(&self) -> Vec<IpAddr> {
        self.clients.read().await.keys().copied().collect()
    }

    pub(crate) async fn proxy_connected(&self, peer: std::net::SocketAddr) -> Arc<()> {
        let mut proxies = self.proxies.write().await;
        let entry = proxies.entry(peer).or_default();
        let owner = entry.upgrade().unwrap_or_default();
        *entry = Arc::downgrade(&owner);
        owner
    }

    pub(crate) async fn proxy_owner(
        &self,
        peer: std::net::SocketAddr,
    ) -> Option<std::sync::Weak<()>> {
        self.proxies.read().await.get(&peer).cloned()
    }

    pub(crate) async fn proxy_disconnected(&self, peer: std::net::SocketAddr, owner: Arc<()>) {
        let mut proxies = self.proxies.write().await;
        drop(owner);
        if proxies
            .get(&peer)
            .is_some_and(|entry| entry.strong_count() == 0)
        {
            proxies.remove(&peer);
        }
    }

    pub(crate) async fn connected_proxy_ips(&self) -> Vec<IpAddr> {
        let mut ips: Vec<_> = self
            .proxies
            .read()
            .await
            .keys()
            .map(|peer| peer.ip())
            .collect();
        ips.sort_unstable();
        ips.dedup();
        ips
    }

    /// Tear an edge down on both endpoints and return the net id to its pool — but only **after** the endpoints confirm the
    /// teardown actually ran.
    ///
    /// Freeing on enqueue, as this used to do, is the root of the net-id reuse
    /// races: the id names every kernel object the edge owns, so handing it
    /// straight back out lets the next generation collide with an edge that is
    /// still being dismantled. The free is therefore deferred to a detached
    /// task that waits on the endpoints' acks.
    ///
    /// Detached deliberately — callers `.await` this in teardown loops, so
    /// blocking here would serialize acknowledgement timeouts.
    /// Caller-visible latency is unchanged.
    ///
    /// A disconnected endpoint purges old state before registering again.
    /// A connected endpoint must finish cleanup even if its deadline expires.
    pub(crate) async fn send_net_teardown(
        &self,
        client: IpAddr,
        client_docker: Option<String>,
        server: IpAddr,
        server_docker: Option<String>,
        net_id: u32,
    ) {
        self.send_net_teardown_kind(client, client_docker, server, server_docker, net_id, false)
            .await;
    }

    pub(crate) async fn send_net_teardown_kind(
        &self,
        client: IpAddr,
        client_docker: Option<String>,
        server: IpAddr,
        server_docker: Option<String>,
        net_id: u32,
        group: bool,
    ) {
        let mut acks = Vec::new();
        for (dest, remote, side, docker) in [
            (client, server, "c", client_docker),
            (server, client, "s", server_docker),
        ] {
            let outbound = self.clients.read().await.get(&dest).cloned();
            if let Some(outbound) = outbound {
                routine_log!("Sending network {net_id} teardown to client {dest}");

                let (tx, rx) = oneshot::channel();
                let msg_id = Uuid::new_v4().to_string();
                self.pending.lock().await.insert(msg_id.clone(), tx);

                let message = NET_TYPE.teardown(
                    net_id,
                    side,
                    docker,
                    dest,
                    remote,
                    None,
                    msg_id.clone(),
                    group,
                );

                acks.push((dest, msg_id, rx, outbound, message));
            }
        }

        if acks.is_empty() {
            // Neither endpoint was reachable, so nothing was sent and there is
            // nothing to wait for — deferring would hold the id without
            // learning anything. Same behaviour as before this change; the
            // edge's kernel state, if any survives, is reconciled by the
            // client's startup purge when that node comes back.
            self.free_net_id(net_id).await;
        } else {
            self.spawn_deferred_net_id_free(net_id, acks);
        }
    }

    /// Keep ids reserved until every sent teardown is complete or
    /// its connection closes. A deadline only raises an operator warning.
    fn spawn_deferred_net_id_free(
        &self,
        net_id: u32,
        acks: Vec<(
            IpAddr,
            String,
            oneshot::Receiver<()>,
            OutboundStream,
            NetMessage,
        )>,
    ) {
        let orchestrator = self.clone();
        let pending = self.pending.clone();
        let events = self.events.clone();
        let inflight = self.inflight_teardowns.clone();

        // Counted before the spawn so a caller that awaits `send_net_teardown`
        // and then waits for quiescence can never observe zero prematurely.
        inflight.fetch_add(1, Ordering::SeqCst);

        tokio::spawn(async move {
            let mut sent = Vec::with_capacity(acks.len());
            for (dest, msg_id, rx, outbound, message) in acks {
                // Queue backpressure must not hold the caller's topology lock.
                if outbound
                    .send(Ok(message))
                    .await
                    .handle_err(location!())
                    .is_err()
                {
                    pending.lock().await.remove(&msg_id);
                } else {
                    sent.push((dest, msg_id, rx, outbound));
                }
            }
            for (dest, msg_id, rx, outbound) in sent {
                let completed = async {
                    tokio::select! {
                        result = rx => {
                            if result.is_err() { outbound.closed().await; }
                        }
                        () = outbound.closed() => {}
                    }
                };
                tokio::pin!(completed);
                if tokio::time::timeout(TEARDOWN_ACK_GRACE, &mut completed)
                    .await
                    .is_err()
                {
                    eprintln!(
                        "Network {net_id} teardown was not acked by {dest} within {}s; keeping the id reserved",
                        TEARDOWN_ACK_GRACE.as_secs()
                    );
                    events
                        .emit(Event::net_teardown_unconfirmed(net_id, dest.to_string()))
                        .await;
                    completed.await;
                }
                pending.lock().await.remove(&msg_id);
            }

            orchestrator.free_net_id(net_id).await;
            routine_log!("Network {net_id} teardown complete; ID released");
            inflight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

#[cfg(test)]
impl Orchestrator {
    pub(crate) async fn net_ids_in_use(&self) -> u32 {
        self.net_id_pool.lock().unwrap().in_use()
    }

    pub(crate) async fn register_fake_client(&self, ip: IpAddr) {
        self.register_fake_route_node(ip);
        self.register_recording_client(ip).await;
    }

    fn register_fake_route_node(&self, ip: IpAddr) {
        self.route_conflicts.write().unwrap().entry(ip).or_default();
    }

    pub(crate) fn register_fake_container(&self, ip: IpAddr, container: &str) {
        let mut registry = self.route_conflicts.write().unwrap();
        let node = registry.entry(ip).or_default();
        node.containers
            .insert(container.to_string(), node.root.clone());
    }

    /// Wait until every in-flight teardown has returned its net id to the pool.
    /// Production code never needs to observe the deferred free; assertions
    /// about pool state do, and must not race the detached task.
    pub(crate) async fn settle_teardowns(&self) {
        // Tests must explicitly ack or disconnect every endpoint before settling.
        for _ in 0..10_000 {
            if self.inflight_teardowns.load(Ordering::SeqCst) == 0 {
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    /// A connected client that receives messages but never acks any of them —
    /// a node that is wedged rather than gone. Distinct from simply not being
    /// registered, which means nothing is sent at all.
    pub(crate) async fn register_silent_client(&self, ip: IpAddr) {
        self.register_fake_route_node(ip);
        let (tx, mut rx) = mpsc::channel::<Result<NetMessage, Status>>(64);
        self.clients.write().await.insert(ip, tx);
        tokio::spawn(async move { while rx.recv().await.is_some() {} });
    }

    /// Like `register_recording_client`, but every ack is withheld until the
    /// test hands out a permit. Lets a test park an edge in the
    /// window between its placeholder reservation and its promotion, which is
    /// where setup holds no lock and a teardown can interleave.
    pub(crate) async fn register_gated_client(
        &self,
        ip: IpAddr,
    ) -> (Arc<Mutex<Vec<NetMessage>>>, Arc<tokio::sync::Semaphore>) {
        use nullnet_grpc_lib::nullnet_grpc::net_message;

        self.register_fake_route_node(ip);
        let log = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (tx, mut rx) = mpsc::channel::<Result<NetMessage, Status>>(64);
        self.clients.write().await.insert(ip, tx);

        let pending = self.pending.clone();
        let log_task = log.clone();
        let gate_task = gate.clone();
        tokio::spawn(async move {
            while let Some(Ok(msg)) = rx.recv().await {
                let ack_id = match &msg.message {
                    Some(net_message::Message::VlanSetup(
                        nullnet_grpc_lib::nullnet_grpc::VlanSetup { msg_id, .. },
                    ))
                    | Some(net_message::Message::VxlanSetup(
                        nullnet_grpc_lib::nullnet_grpc::VxlanSetup { msg_id, .. },
                    ))
                    | Some(net_message::Message::NetReady(NetReady { msg_id, .. }))
                    | Some(net_message::Message::ContainerResume(ContainerResume {
                        msg_id, ..
                    }))
                    | Some(net_message::Message::VlanTeardown(
                        nullnet_grpc_lib::nullnet_grpc::VlanTeardown { msg_id, .. },
                    ))
                    | Some(net_message::Message::VxlanTeardown(
                        nullnet_grpc_lib::nullnet_grpc::VxlanTeardown { msg_id, .. },
                    )) => msg_id.clone(),
                    _ => None,
                };
                let activation = matches!(msg.message, Some(net_message::Message::NetReady(_)));
                log_task.lock().await.push(msg);
                if let Some(msg_id) = ack_id {
                    if !activation && let Ok(permit) = gate_task.acquire().await {
                        permit.forget();
                    }
                    if let Some(tx) = pending.lock().await.remove(&msg_id.id) {
                        let _ = tx.send(());
                    }
                }
            }
        });

        (log, gate)
    }

    /// Like `register_fake_client`, but returns a log of every `NetMessage` sent
    /// to the client so tests can assert suspend/resume commands were issued.
    pub(crate) async fn register_recording_client(
        &self,
        ip: IpAddr,
    ) -> Arc<Mutex<Vec<NetMessage>>> {
        use nullnet_grpc_lib::nullnet_grpc::net_message;

        self.register_fake_route_node(ip);
        let log = Arc::new(Mutex::new(Vec::new()));
        let (tx, mut rx) = mpsc::channel::<Result<NetMessage, Status>>(64);
        self.clients.write().await.insert(ip, tx);

        let pending = self.pending.clone();
        let log_task = log.clone();
        tokio::spawn(async move {
            while let Some(Ok(msg)) = rx.recv().await {
                // Record before acking so a caller blocked on the ack (resume)
                // is guaranteed to observe the message once it unblocks.
                let ack_id = match &msg.message {
                    Some(net_message::Message::VlanSetup(
                        nullnet_grpc_lib::nullnet_grpc::VlanSetup { msg_id, .. },
                    ))
                    | Some(net_message::Message::VxlanSetup(
                        nullnet_grpc_lib::nullnet_grpc::VxlanSetup { msg_id, .. },
                    ))
                    | Some(net_message::Message::NetReady(NetReady { msg_id, .. }))
                    | Some(net_message::Message::ContainerResume(ContainerResume {
                        msg_id, ..
                    })) => msg_id.clone(),
                    // Teardowns are ack'd too, mirroring the real client: the
                    // server holds the net id out of the pool until this lands.
                    Some(net_message::Message::VlanTeardown(
                        nullnet_grpc_lib::nullnet_grpc::VlanTeardown { msg_id, .. },
                    ))
                    | Some(net_message::Message::VxlanTeardown(
                        nullnet_grpc_lib::nullnet_grpc::VxlanTeardown { msg_id, .. },
                    )) => msg_id.clone(),
                    _ => None,
                };
                log_task.lock().await.push(msg);
                if let Some(msg_id) = ack_id
                    && let Some(tx) = pending.lock().await.remove(&msg_id.id)
                {
                    let _ = tx.send(());
                }
            }
        });

        log
    }
}

#[cfg(test)]
mod route_conflict_tests {
    use super::*;
    use crate::net_id_pool::{MIN_NET_ID, NetIdAllocationError};
    use std::collections::HashSet;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn net_id_cidr(net_id: u32) -> String {
        let (block_size, prefix) = match *NET_TYPE {
            Net::Vlan => (4, 30),
            Net::Vxlan => (8, 29),
        };
        let address = u32::from(Ipv4Addr::new(10, 0, 0, 0)) + net_id * block_size;
        format!("{}/{prefix}", Ipv4Addr::from(address))
    }

    fn report_empty(orchestrator: &Orchestrator, node: IpAddr) {
        orchestrator
            .replace_route_conflicts(node, &[], &[])
            .unwrap();
    }

    #[tokio::test]
    async fn root_and_container_routes_are_both_excluded() {
        let orchestrator = Orchestrator::new();
        let root = vec![net_id_cidr(MIN_NET_ID)];
        let container = vec![net_id_cidr(MIN_NET_ID + 1)];
        orchestrator
            .replace_route_conflicts(ip(1), &root, &[("app".to_string(), container)])
            .unwrap();
        report_empty(&orchestrator, ip(2));

        assert_eq!(
            orchestrator.allocate_compatible_net_id(ip(1), Some("app"), ip(2), None),
            Ok(MIN_NET_ID + 2)
        );
    }

    #[tokio::test]
    async fn conflicts_on_either_endpoint_are_excluded() {
        let orchestrator = Orchestrator::new();
        report_empty(&orchestrator, ip(1));
        orchestrator
            .replace_route_conflicts(ip(2), &[net_id_cidr(MIN_NET_ID)], &[])
            .unwrap();

        assert_eq!(
            orchestrator.allocate_compatible_net_id(ip(1), None, ip(2), None),
            Ok(MIN_NET_ID + 1)
        );
    }

    #[tokio::test]
    async fn available_but_incompatible_ids_have_a_distinct_error() {
        let orchestrator = Orchestrator::new();
        orchestrator
            .replace_route_conflicts(ip(1), &["10.0.0.0/8".to_string()], &[])
            .unwrap();
        report_empty(&orchestrator, ip(2));

        assert_eq!(
            orchestrator.allocate_compatible_net_id(ip(1), None, ip(2), None),
            Err(NetIdAllocationError::RouteConflicts)
        );
        assert_eq!(orchestrator.net_ids_in_use().await, 0);
    }

    #[tokio::test]
    async fn concurrent_allocations_remain_unique() {
        let orchestrator = Orchestrator::new();
        report_empty(&orchestrator, ip(1));
        report_empty(&orchestrator, ip(2));
        let mut tasks = Vec::new();
        for _ in 0..256 {
            let orchestrator = orchestrator.clone();
            tasks.push(tokio::spawn(async move {
                orchestrator
                    .allocate_compatible_net_id(ip(1), None, ip(2), None)
                    .unwrap()
            }));
        }
        let mut ids = HashSet::new();
        for task in tasks {
            assert!(ids.insert(task.await.unwrap()));
        }
        assert_eq!(ids.len(), 256);
    }

    #[tokio::test]
    async fn missing_node_conflicts_fail_closed() {
        let orchestrator = Orchestrator::new();
        report_empty(&orchestrator, ip(1));

        assert_eq!(
            orchestrator.allocate_compatible_net_id(ip(1), None, ip(2), None),
            Err(NetIdAllocationError::ConflictDataUnavailable)
        );
        assert_eq!(orchestrator.net_ids_in_use().await, 0);
    }

    #[tokio::test]
    async fn missing_container_conflicts_fail_closed() {
        let orchestrator = Orchestrator::new();
        report_empty(&orchestrator, ip(1));
        report_empty(&orchestrator, ip(2));

        assert_eq!(
            orchestrator.allocate_compatible_net_id(ip(1), Some("missing"), ip(2), None),
            Err(NetIdAllocationError::ConflictDataUnavailable)
        );
        assert_eq!(orchestrator.net_ids_in_use().await, 0);
    }
}

#[cfg(test)]
mod control_channel_tests {
    use super::*;

    #[tokio::test]
    async fn stale_channel_close_does_not_remove_replacement() {
        let orchestrator = Orchestrator::new();
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let (old, _old_rx) = mpsc::channel(1);
        orchestrator
            .clients
            .write()
            .await
            .insert(client_ip, old.clone());

        let (replacement, _replacement_rx) = mpsc::channel(1);
        orchestrator
            .clients
            .write()
            .await
            .insert(client_ip, replacement.clone());

        let services = Arc::new(RwLock::new(StackMap::new()));
        orchestrator
            .handle_control_channel_close(client_ip, &old.downgrade(), &services)
            .await;

        assert!(
            orchestrator
                .clients
                .read()
                .await
                .get(&client_ip)
                .is_some_and(|current| current.same_channel(&replacement)),
            "closing the old channel removed its replacement"
        );
    }

    #[tokio::test]
    async fn current_channel_close_removes_current_client() {
        let orchestrator = Orchestrator::new();
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let (current, _current_rx) = mpsc::channel(1);
        orchestrator
            .clients
            .write()
            .await
            .insert(client_ip, current.clone());

        let services = Arc::new(RwLock::new(StackMap::new()));
        orchestrator
            .handle_control_channel_close(client_ip, &current.downgrade(), &services)
            .await;

        assert!(!orchestrator.clients.read().await.contains_key(&client_ip));
    }

    #[tokio::test]
    async fn close_started_before_replacement_serializes_cleanup() {
        let orchestrator = Orchestrator::new();
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let (old, _old_rx) = mpsc::channel(1);
        orchestrator
            .clients
            .write()
            .await
            .insert(client_ip, old.clone());

        let services = Arc::new(RwLock::new(StackMap::new()));
        let services_guard = services.write().await;
        let closing_orchestrator = orchestrator.clone();
        let closing_services = services.clone();
        let old_identity = old.downgrade();
        let close = tokio::spawn(async move {
            closing_orchestrator
                .handle_control_channel_close(client_ip, &old_identity, &closing_services)
                .await;
        });

        tokio::time::timeout(Duration::from_secs(1), async {
            while orchestrator.clients.read().await.contains_key(&client_ip) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("close did not remove the old channel");

        let (replacement, _replacement_rx) = mpsc::channel(1);
        let replacement_install =
            orchestrator.replace_client(client_ip, replacement.clone(), false);
        tokio::pin!(replacement_install);
        tokio::select! {
            biased;
            () = &mut replacement_install => {
                panic!("replacement installed before old cleanup completed");
            }
            () = tokio::task::yield_now() => {}
        }
        assert!(!orchestrator.clients.read().await.contains_key(&client_ip));

        drop(services_guard);
        close.await.unwrap();
        replacement_install.await;

        assert!(
            orchestrator
                .clients
                .read()
                .await
                .get(&client_ip)
                .is_some_and(|current| current.same_channel(&replacement))
        );
    }
}

/// A net id names every kernel object its edge owns, so returning it to the
/// pool before the edge is actually gone is what lets the next generation
/// collide with the previous one. These cover when the id comes back.
#[cfg(test)]
mod teardown_ack_tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// Both endpoints ack, so the id returns to the pool.
    #[tokio::test]
    async fn acked_teardown_returns_the_net_id() {
        let orch = Orchestrator::new();
        let (a, b) = (ip(10, 0, 0, 1), ip(10, 0, 0, 2));
        orch.register_fake_client(a).await;
        orch.register_fake_client(b).await;

        let id = orch.allocate_net_id().await.unwrap();
        assert_eq!(orch.net_ids_in_use().await, 1);

        orch.send_net_teardown(a, None, b, None, id).await;
        orch.settle_teardowns().await;

        assert_eq!(orch.net_ids_in_use().await, 0);
    }

    /// A connected but unresponsive endpoint must hold the id out of the pool.
    /// Freeing here is precisely the race: the edge is still up on that node.
    #[tokio::test]
    async fn unacked_teardown_withholds_the_net_id() {
        let orch = Orchestrator::new();
        let (a, b) = (ip(10, 0, 0, 1), ip(10, 0, 0, 2));
        orch.register_silent_client(a).await;
        orch.register_silent_client(b).await;

        let id = orch.allocate_net_id().await.unwrap();
        orch.send_net_teardown(a, None, b, None, id).await;

        // Give the detached task every chance to run; it must still be parked
        // on the ack rather than freeing.
        for _ in 0..256 {
            tokio::task::yield_now().await;
        }

        assert_eq!(
            orch.net_ids_in_use().await,
            1,
            "id must stay out of the pool until the teardown is confirmed"
        );
        // And it must not be handed to the next edge.
        assert_ne!(orch.allocate_net_id().await.unwrap(), id);
    }

    #[tokio::test]
    async fn a_late_teardown_ack_keeps_the_id_reserved_until_completion() {
        let orch = Orchestrator::new();
        let (a, b) = (ip(10, 0, 0, 1), ip(10, 0, 0, 2));
        let (tx, mut rx) = mpsc::channel(64);
        orch.clients.write().await.insert(a, tx);
        let id = orch.allocate_net_id().await.unwrap();
        orch.send_net_teardown(a, None, b, None, id).await;
        let message = rx.recv().await.unwrap().unwrap();
        let msg_id = match message.message.unwrap() {
            net_message::Message::VlanTeardown(m) => m.msg_id.unwrap(),
            net_message::Message::VxlanTeardown(m) => m.msg_id.unwrap(),
            _ => panic!("expected teardown"),
        };
        tokio::time::sleep(TEARDOWN_ACK_GRACE + Duration::from_millis(100)).await;
        assert_eq!(
            orch.net_ids_in_use().await,
            1,
            "an expired deadline is not completed cleanup"
        );
        orch.pending
            .lock()
            .await
            .remove(&msg_id.id)
            .unwrap()
            .send(())
            .unwrap();
        orch.settle_teardowns().await;
        assert_eq!(orch.net_ids_in_use().await, 0);
    }

    #[tokio::test]
    async fn a_closed_connection_releases_its_pending_teardown() {
        let orch = Orchestrator::new();
        let (a, b) = (ip(10, 0, 0, 1), ip(10, 0, 0, 2));
        let (tx, rx) = mpsc::channel(64);
        orch.clients.write().await.insert(a, tx);
        let id = orch.allocate_net_id().await.unwrap();
        orch.send_net_teardown(a, None, b, None, id).await;
        drop(rx);
        orch.settle_teardowns().await;
        assert_eq!(orch.net_ids_in_use().await, 0);
        assert!(orch.pending.lock().await.is_empty());
    }

    /// Neither endpoint is connected, so nothing was sent and there is nothing
    /// to wait for — the id comes back immediately, as before this change.
    /// `teardown_egress_edges_for_node` runs in exactly this state.
    #[tokio::test]
    async fn teardown_to_absent_endpoints_frees_immediately() {
        let orch = Orchestrator::new();
        let (a, b) = (ip(10, 0, 0, 1), ip(10, 0, 0, 2));

        let id = orch.allocate_net_id().await.unwrap();
        orch.send_net_teardown(a, None, b, None, id).await;

        assert_eq!(orch.net_ids_in_use().await, 0);
    }
}

#[cfg(test)]
mod policy_group_tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn overflow_edges_get_distinct_transports_keys_and_generations() {
        let orchestrator = Orchestrator::new();
        let host_a = ip(192, 0, 2, 1);
        let host_b = ip(192, 0, 2, 2);
        let first = orchestrator.group_transport(101, None);
        let second = orchestrator.group_transport(102, Some(first.carrier_id));
        let recycled = orchestrator.group_transport(101, None);
        let dedicated = orchestrator.xfrm_transport(host_a, host_b);

        assert_eq!(first.id, POLICY_XFRM_ID_START + 101);
        assert_eq!(second.id, POLICY_XFRM_ID_START + 102);
        assert_ne!(first.id, second.id);
        assert_ne!(first.encryption_key, second.encryption_key);
        assert_ne!(first.generation, second.generation);
        assert_eq!(first.carrier_id, first.generation);
        assert_eq!(second.carrier_id, first.carrier_id);
        assert_eq!(first.id, recycled.id);
        assert_ne!(first.encryption_key, recycled.encryption_key);
        assert_ne!(first.generation, recycled.generation);
        assert_ne!(first.id, dedicated.0);
    }
}

#[cfg(test)]
mod egress_liveness_tests {
    use super::*;

    #[tokio::test]
    async fn trigger_atomic_old_egress_build_cannot_promote_replacement() {
        let orch = Orchestrator::new();
        let initiator = ip(10, 0, 0, 1);
        let proxy = ip(10, 0, 0, 9);
        let key = (initiator, Some("c1".to_string()));
        orch.register_fake_client(initiator).await;
        orch.register_fake_container(initiator, "c1");
        let (log, gate) = orch.register_gated_client(proxy).await;
        let builder = orch.clone();
        let build = tokio::spawn(async move {
            builder
                .ensure_egress_edge("s", "svc", initiator, Some("c1".into()), proxy)
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while log.lock().await.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        orch.teardown_egress_edges_for_missing_containers(initiator, &Default::default())
            .await;
        insert_reservation(&orch, key.clone(), Duration::ZERO).await;
        gate.add_permits(64);
        let result = build.await.unwrap().unwrap();
        let replacement_net = orch.egress_edges.read().await[&key].net_id;
        assert!(!result, "removed build incorrectly reported success");
        assert_eq!(
            replacement_net, 0,
            "old build promoted the replacement reservation"
        );
        orch.settle_teardowns().await;
        assert_eq!(orch.net_ids_in_use().await, 0, "old tunnel leaked");
    }

    #[tokio::test]
    async fn trigger_atomic_failed_egress_build_cannot_remove_replacement() {
        let orch = Orchestrator::new();
        let mut events = orch.events.subscribe();
        let initiator = ip(10, 0, 0, 1);
        let proxy = ip(10, 0, 0, 9);
        let key = (initiator, Some("c1".to_string()));
        orch.register_fake_client(initiator).await;
        orch.register_fake_container(initiator, "c1");
        let (log, gate) = orch.register_gated_client(proxy).await;
        let builder = orch.clone();
        let build = tokio::spawn(async move {
            builder
                .ensure_egress_edge("s", "svc", initiator, Some("c1".into()), proxy)
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while log.lock().await.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        orch.teardown_egress_edges_for_missing_containers(initiator, &Default::default())
            .await;
        insert_reservation(&orch, key.clone(), Duration::ZERO).await;
        orch.pending.lock().await.clear();
        gate.add_permits(64);
        assert!(build.await.unwrap().is_err());
        assert!(
            std::iter::from_fn(|| events.try_recv().ok())
                .any(|event| matches!(event, Event::EdgeSetupUnconfirmed { .. }))
        );
        assert!(
            orch.egress_edges.read().await.contains_key(&key),
            "old failure deleted the new reservation"
        );
        orch.settle_teardowns().await;
        assert_eq!(orch.net_ids_in_use().await, 0);
    }

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// Insert an edge directly, so a half-built one (placeholder net id) can be
    /// observed without standing up a real VXLAN setup.
    async fn insert_edge(orch: &Orchestrator, key: EgressKey, net_id: u32, idle_for: Duration) {
        orch.egress_edges.write().await.insert(
            key.clone(),
            EgressEdge {
                setup_ms: 0,
                generation: Uuid::new_v4(),
                net_id,
                stack: "s".to_string(),
                service: "svc".to_string(),
                initiator_ip: key.0,
                initiator_docker: key.1,
                proxy_ip: ip(10, 0, 0, 9),
                destinations: HashMap::new(),
                idle_since: Some(Instant::now() - idle_for),
                reserved_at: Instant::now(),
            },
        );
    }

    /// Insert a reservation (placeholder net id) that was taken `age` ago.
    async fn insert_reservation(orch: &Orchestrator, key: EgressKey, age: Duration) {
        orch.egress_edges.write().await.insert(
            key.clone(),
            EgressEdge {
                setup_ms: 0,
                generation: Uuid::new_v4(),
                net_id: 0,
                stack: "s".to_string(),
                service: "svc".to_string(),
                initiator_ip: key.0,
                initiator_docker: key.1,
                proxy_ip: ip(10, 0, 0, 9),
                destinations: HashMap::new(),
                idle_since: None,
                reserved_at: Instant::now() - age,
            },
        );
    }

    /// A reservation whose task died is invisible to the snapshot and to the
    /// reaper, so before this it made every later trigger answer `Ok(false)` and
    /// that initiator's egress stayed dead until its client restarted. Past
    /// `EDGE_CLAIM_TIMEOUT` a trigger must reclaim it and build again.
    ///
    /// A/B on the same call: a *fresh* reservation still collapses to
    /// `Ok(false)` (a real build is in flight), while a stale one proceeds —
    /// here as far as the NET setup, which fails because the test registers no
    /// client. Reaching that error is what proves the early return was skipped.
    #[tokio::test]
    async fn a_stale_egress_reservation_is_reclaimed_but_a_fresh_one_is_not() {
        let orch = Orchestrator::new();
        let key = (ip(10, 0, 0, 1), Some("c1".to_string()));

        insert_reservation(&orch, key.clone(), Duration::from_secs(1)).await;
        let fresh = orch
            .ensure_egress_edge("s", "svc", key.0, key.1.clone(), ip(10, 0, 0, 9))
            .await;
        assert!(
            matches!(fresh, Ok(false)),
            "a reservation younger than EDGE_CLAIM_TIMEOUT means a build is in \
             flight and must collapse to Ok(false), got {fresh:?}"
        );

        insert_reservation(
            &orch,
            key.clone(),
            EDGE_CLAIM_TIMEOUT + Duration::from_secs(1),
        )
        .await;
        let stale = orch
            .ensure_egress_edge("s", "svc", key.0, key.1.clone(), ip(10, 0, 0, 9))
            .await;
        assert!(
            stale.is_err(),
            "a stale reservation must be reclaimed and the build retried, not \
             answered Ok(false) forever, got {stale:?}"
        );
        assert!(
            !orch.egress_edges.read().await.contains_key(&key),
            "the failed rebuild must unwind its own reservation"
        );
    }

    /// `nearest_egress_expiry` and `reap_idle_egress_edges` must agree on which
    /// edges count. An edge still being built holds a placeholder net id and the
    /// reap skips it; if the expiry counted it, the timeout loop would compute a
    /// zero sleep, decline to reap, and spin at full tilt until the build ended.
    #[tokio::test]
    async fn a_half_built_edge_does_not_drive_the_sleep_to_zero() {
        let orch = Orchestrator::new();
        let debounce = Duration::from_secs(30);
        insert_edge(&orch, (ip(10, 0, 0, 1), None), 0, Duration::from_secs(600)).await;

        assert_eq!(
            orch.nearest_egress_expiry(debounce).await,
            None,
            "a placeholder edge must not be counted as due"
        );
        orch.reap_idle_egress_edges(debounce).await;
        assert_eq!(
            orch.nearest_egress_expiry(debounce).await,
            None,
            "and the reap must not have made it due either"
        );
    }

    /// The other half of the pair: a fully built idle edge *is* due, and the
    /// reap clears it. Without this the fix above could pass by never reaping.
    #[tokio::test]
    async fn a_built_idle_edge_is_due_and_gets_reaped() {
        let orch = Orchestrator::new();
        let debounce = Duration::from_secs(30);
        insert_edge(
            &orch,
            (ip(10, 0, 0, 2), None),
            101,
            Duration::from_secs(600),
        )
        .await;

        assert_eq!(
            orch.nearest_egress_expiry(debounce).await,
            Some(Duration::ZERO),
            "a built edge idle past the debounce is due now"
        );
        orch.reap_idle_egress_edges(debounce).await;
        assert_eq!(
            orch.nearest_egress_expiry(debounce).await,
            None,
            "reaping it removes the deadline, so the loop can sleep again"
        );
    }
}

#[cfg(test)]
mod session_history_tests {
    use super::*;
    use crate::db::Db;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    async fn orch_with_db() -> (Orchestrator, Db) {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nullnet-server-egress-history-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(dir.join("test.db").to_str().unwrap())
            .await
            .unwrap();
        let orch = Orchestrator::new();
        orch.sessions.attach_db(db.clone());
        (orch, db)
    }

    async fn finish_backend(
        orch: &Orchestrator,
        key: &BackendKey,
        generation: Uuid,
        net_id: u32,
        destination: &str,
        setup_ms: Option<u128>,
    ) -> bool {
        let Some(pending) = orch
            .finish_backend_session(key, generation, net_id, destination, setup_ms)
            .await
        else {
            return false;
        };
        orch.persist_backend_session(pending).await;
        true
    }

    #[tokio::test]
    async fn backend_history_wait_does_not_block_liveness() {
        let (orch, db) = orch_with_db().await;
        let key = ("api".to_string(), ip(10, 0, 0, 1), None, 8080);
        let generation = orch
            .claim_backend_session(key.clone(), "prod")
            .await
            .unwrap();
        let db_guard = db.hold_connection().await;
        let finish = finish_backend(&orch, &key, generation, 42, "db", Some(7));
        tokio::pin!(finish);
        assert!(matches!(
            futures::poll!(&mut finish),
            std::task::Poll::Ready(true)
        ));
        let liveness = orch.set_backend_liveness(&key, false);
        tokio::pin!(liveness);
        assert!(futures::poll!(&mut liveness).is_ready());
        drop(db_guard);
        orch.sessions.flush().await;
        assert!(
            orch.backend_sessions.read().await[&key]
                .idle_since
                .is_some()
        );
    }

    #[tokio::test]
    async fn backend_history_late_open_cannot_overwrite_replacement() {
        let (orch, db) = orch_with_db().await;
        let key = ("api".to_string(), ip(10, 0, 0, 1), None, 8080);
        let generation = orch
            .claim_backend_session(key.clone(), "prod")
            .await
            .unwrap();
        let db_guard = db.hold_connection().await;
        let finish = finish_backend(&orch, &key, generation, 42, "db", Some(7));
        tokio::pin!(finish);
        assert!(matches!(
            futures::poll!(&mut finish),
            std::task::Poll::Ready(true)
        ));
        orch.cancel_backend_session(&key, generation).await;
        let replacement = orch
            .claim_backend_session(key.clone(), "prod")
            .await
            .unwrap();
        drop(db_guard);
        orch.sessions.flush().await;
        assert!(orch.backend_sessions.read().await[&key].building);
        assert_eq!(db.sessions().count_active("prod").await.unwrap(), 0);
        assert!(finish_backend(&orch, &key, replacement, 43, "db", Some(8)).await);
        orch.sessions.flush().await;
        assert_eq!(db.sessions().count_active("prod").await.unwrap(), 1);
    }

    #[tokio::test]
    async fn backend_history_close_wait_does_not_block_other_generations() {
        for mode in 0..3 {
            let (orch, db) = orch_with_db().await;
            let key = ("api".to_string(), ip(10, 0, 0, 1), None, 8080);
            let other = (key.0.clone(), key.1, None, 9090);
            let generation = orch
                .claim_backend_session(key.clone(), "prod")
                .await
                .unwrap();
            let other_generation = orch
                .claim_backend_session(other.clone(), "prod")
                .await
                .unwrap();
            assert!(finish_backend(&orch, &key, generation, 42, "db", Some(7)).await);
            assert!(finish_backend(&orch, &other, other_generation, 42, "db", Some(7)).await);
            orch.set_backend_liveness(&key, false).await;
            let db_guard = db.hold_connection().await;
            let close = async {
                match mode {
                    0 => orch.cancel_backend_session(&key, generation).await,
                    1 => {
                        let expired = orch.take_due_backend_sessions(Duration::ZERO).await;
                        assert_eq!(expired.len(), 1);
                        orch.sessions.close_backend(expired[0].2).await;
                    }
                    _ => {
                        orch.forget_backend_sessions("api", key.1, None, &[8080])
                            .await
                    }
                }
            };
            tokio::pin!(close);
            assert!(futures::poll!(&mut close).is_ready());
            let liveness = orch.set_backend_liveness(&other, false);
            tokio::pin!(liveness);
            assert!(futures::poll!(&mut liveness).is_ready());
            let replacement = orch
                .claim_backend_session(key.clone(), "prod")
                .await
                .unwrap();
            drop(db_guard);
            orch.sessions.flush().await;
            assert!(finish_backend(&orch, &key, replacement, 43, "db", Some(8)).await);
            orch.sessions.flush().await;
            assert_eq!(db.sessions().count_active("prod").await.unwrap(), 2);
            assert_eq!(
                orch.backend_sessions.read().await[&key].generation,
                replacement
            );
        }
    }

    #[tokio::test]
    async fn backend_history_tracks_independent_edges_and_generations() {
        let (orch, db) = orch_with_db().await;
        let key = (
            "api".to_string(),
            ip(10, 0, 0, 1),
            Some("api_1".to_string()),
            8080,
        );
        let other = (key.0.clone(), key.1, key.2.clone(), 9090);
        let generation = orch
            .claim_backend_session(key.clone(), "prod")
            .await
            .unwrap();
        let other_generation = orch
            .claim_backend_session(other.clone(), "prod")
            .await
            .unwrap();
        orch.sessions.flush().await;
        assert_eq!(db.sessions().count_active("prod").await.unwrap(), 0);
        assert!(finish_backend(&orch, &key, generation, 42, "db", Some(7)).await);
        assert!(finish_backend(&orch, &other, other_generation, 42, "db", Some(7)).await);
        orch.sessions.flush().await;
        assert_eq!(db.sessions().count_active("prod").await.unwrap(), 2);
        let rows = db
            .sessions()
            .query(
                "prod",
                Some("backend"),
                None,
                Some(true),
                None,
                None,
                None,
                None,
                10,
            )
            .await
            .unwrap();
        assert!(
            rows.iter()
                .all(|row| row.service == "api" && row.peer_ip == "db" && row.net_id == 42)
        );
        assert!(rows.iter().all(|row| {
            serde_json::from_str::<serde_json::Value>(&row.detail).unwrap()["setup_ms"] == 7
        }));
        for blocked in [true, false] {
            assert!(
                db.sessions()
                    .query(
                        "prod",
                        None,
                        None,
                        None,
                        Some(blocked),
                        None,
                        None,
                        None,
                        10
                    )
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        orch.set_backend_liveness(&key, false).await;
        let expired = orch.take_due_backend_sessions(Duration::ZERO).await;
        assert_eq!(expired.len(), 1);
        orch.sessions.close_backend(expired[0].2).await;
        orch.sessions.flush().await;
        assert_eq!(db.sessions().count_active("prod").await.unwrap(), 1);
        let replacement = orch
            .claim_backend_session(key.clone(), "prod")
            .await
            .unwrap();
        assert!(finish_backend(&orch, &key, replacement, 42, "db", Some(7)).await);
        orch.cancel_backend_session(&key, generation).await;
        orch.sessions.flush().await;
        assert_eq!(db.sessions().count_active("prod").await.unwrap(), 2);
        orch.forget_backend_sessions("api", key.1, key.2.as_deref(), &[8080])
            .await;
        orch.sessions.flush().await;
        assert_eq!(db.sessions().count_active("prod").await.unwrap(), 1);
        orch.sessions.close_stale_on_startup().await;
        orch.sessions.flush().await;
        assert_eq!(db.sessions().count_active("prod").await.unwrap(), 0);
        let rows = db
            .sessions()
            .query(
                "prod",
                Some("backend"),
                None,
                Some(false),
                None,
                None,
                None,
                None,
                10,
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 3);
    }

    #[tokio::test]
    async fn cancelled_backend_build_never_opens_history() {
        let (orch, db) = orch_with_db().await;
        let key = ("api".to_string(), ip(10, 0, 0, 1), None, 8080);
        let generation = orch
            .claim_backend_session(key.clone(), "prod")
            .await
            .unwrap();
        assert!(orch.cancel_backend_build(&key).await);
        assert!(!finish_backend(&orch, &key, generation, 42, "db", Some(7)).await);
        assert!(
            db.sessions()
                .query("prod", None, None, None, None, None, None, None, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }

    async fn insert_edge(orch: &Orchestrator, key: EgressKey, net_id: u32, idle_for: Duration) {
        orch.egress_edges.write().await.insert(
            key.clone(),
            EgressEdge {
                setup_ms: 0,
                generation: Uuid::new_v4(),
                net_id,
                stack: "prod".to_string(),
                service: "api".to_string(),
                initiator_ip: key.0,
                initiator_docker: key.1,
                proxy_ip: ip(10, 0, 0, 9),
                destinations: HashMap::new(),
                idle_since: Some(Instant::now() - idle_for),
                reserved_at: Instant::now(),
            },
        );
    }

    /// A destination reported while the edge is still a reservation has no net
    /// id to file under, so it cannot be written when it arrives — and the
    /// client will never re-send an entry whose counts have not changed. The
    /// row is written from the map at promotion instead; without that step the
    /// destination shows in the topology panel and never in the history.
    #[tokio::test]
    async fn destinations_seen_during_a_reservation_are_written_at_promotion() {
        let (orch, db) = orch_with_db().await;
        let key = (ip(10, 0, 0, 1), Some("c1".to_string()));
        insert_edge(&orch, key.clone(), 0, Duration::ZERO).await;

        orch.record_egress_destination(
            key.0,
            key.1.clone(),
            Ipv4Addr::new(8, 8, 8, 8),
            1,
            100,
            false,
            true,
        )
        .await;
        assert!(
            db.sessions()
                .query("prod", None, None, None, None, None, None, None, 10)
                .await
                .unwrap()
                .is_empty(),
            "no net id yet, so nothing to file the row under"
        );

        orch.egress_edges
            .write()
            .await
            .get_mut(&key)
            .unwrap()
            .net_id = 5;
        orch.persist_edge_destinations(&key).await;

        orch.sessions.flush().await;

        let rows = db
            .sessions()
            .query("prod", None, None, None, None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].service, "api");
        assert_eq!(rows[0].net_id, 5);
        assert_eq!(rows[0].peer_ip, "8.8.8.8");
        assert_eq!(rows[0].last_seen, 100);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&rows[0].detail).unwrap()["setup_ms"],
            0
        );
        assert!(rows[0].ended_at.is_none());

        // Idempotent: promotion is not the only writer, so a later report of the
        // same destination must land on that row rather than a second one.
        orch.record_egress_destination(
            key.0,
            key.1.clone(),
            Ipv4Addr::new(8, 8, 8, 8),
            2,
            110,
            false,
            true,
        )
        .await;
        orch.sessions.flush().await;
        let rows = db
            .sessions()
            .query("prod", None, None, None, None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].last_seen, 110);
    }

    /// The defect in #179: one edge carries every destination, so closing the
    /// rows only at edge teardown left each destination reading live until the
    /// *last* one on that edge finished. A destination now ends on its own.
    #[tokio::test]
    async fn a_destination_ends_while_the_edge_keeps_carrying_the_others() {
        let (orch, db) = orch_with_db().await;
        let key = (ip(10, 0, 0, 1), Some("c1".to_string()));
        insert_edge(&orch, key.clone(), 9, Duration::ZERO).await;

        let (done, busy) = (Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1));
        for dst in [done, busy] {
            orch.record_egress_destination(key.0, key.1.clone(), dst, 1, 100, false, true)
                .await;
        }
        // The client's conntrack view: everything to `done` has closed.
        orch.record_egress_destination(key.0, key.1.clone(), done, 1, 150, false, false)
            .await;

        orch.sessions.flush().await;

        let open = db
            .sessions()
            .query("prod", None, None, Some(true), None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(open.len(), 1, "only the still-busy destination is live");
        assert_eq!(open[0].peer_ip, "1.1.1.1");
        orch.sessions.flush().await;
        let closed = db
            .sessions()
            .query("prod", None, None, Some(false), None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(closed[0].peer_ip, "8.8.8.8");
        // Ended when the close was reported, not at its last new connection —
        // one long-lived connection would otherwise read as zero duration.
        assert!(closed[0].ended_at.unwrap() >= closed[0].started_at);

        // Contacted again later: a new period, so a new row, not a revival.
        orch.record_egress_destination(key.0, key.1.clone(), done, 2, 200, false, true)
            .await;
        orch.sessions.flush().await;
        let rows = db
            .sessions()
            .query("prod", None, None, None, None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(rows.iter().filter(|r| r.peer_ip == "8.8.8.8").count(), 2);
    }

    /// A destination whose only report says "closed" — a denied attempt, whose
    /// packet is dropped and never enters the client's open-flow set — still
    /// belongs in the history, as a row that started and ended. Its repeats
    /// fold into that row: a scanner reported every flush would otherwise
    /// leave one row per interval behind.
    #[tokio::test]
    async fn a_denied_destination_folds_into_one_already_ended_row() {
        let (orch, db) = orch_with_db().await;
        let key = (ip(10, 0, 0, 1), Some("c1".to_string()));
        insert_edge(&orch, key.clone(), 11, Duration::ZERO).await;
        let dst = Ipv4Addr::new(5, 5, 5, 5);

        for (count, last_seen) in [(1, 100), (9, 105), (20, 110)] {
            orch.record_egress_destination(
                key.0,
                key.1.clone(),
                dst,
                count,
                last_seen,
                true,
                false,
            )
            .await;
        }

        orch.sessions.flush().await;

        let rows = db
            .sessions()
            .query("prod", None, None, None, None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "one row for the whole run of denials");
        assert!(rows[0].blocked);
        assert_eq!(rows[0].started_at, 100);
        assert_eq!(rows[0].ended_at, Some(110));

        // Traffic that actually connects is a new period, so it opens a row.
        orch.record_egress_destination(key.0, key.1.clone(), dst, 21, 120, false, true)
            .await;
        orch.sessions.flush().await;
        let open = db
            .sessions()
            .query("prod", None, None, Some(true), None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].started_at, 120);
    }

    #[tokio::test]
    async fn a_short_flow_on_a_reused_egress_network_has_its_own_history() {
        let (orch, db) = orch_with_db().await;
        let key = (ip(10, 0, 0, 1), Some("c1".to_string()));
        let dst = Ipv4Addr::new(5, 5, 5, 5);
        for seen in [100, 200] {
            insert_edge(&orch, key.clone(), 11, Duration::ZERO).await;
            orch.record_egress_destination(key.0, key.1.clone(), dst, 1, seen, false, false)
                .await;
            orch.sessions.flush().await;
        }
        let rows = db
            .sessions()
            .query("prod", None, None, None, None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(
            rows.iter()
                .map(|r| (r.started_at, r.ended_at))
                .collect::<Vec<_>>(),
            [(200, Some(200)), (100, Some(100))]
        );
    }

    /// Repeat reports of the same destination update one row; distinct
    /// destinations each get their own; the reap closes all of the edge's.
    #[tokio::test]
    async fn destinations_get_one_row_each_and_close_together_on_reap() {
        let (orch, db) = orch_with_db().await;
        let key = (ip(10, 0, 0, 1), Some("c1".to_string()));
        insert_edge(&orch, key.clone(), 7, Duration::from_secs(600)).await;

        for (dst, last_seen, blocked) in [
            (Ipv4Addr::new(8, 8, 8, 8), 100, false),
            (Ipv4Addr::new(8, 8, 8, 8), 150, false),
            (Ipv4Addr::new(1, 1, 1, 1), 120, false),
        ] {
            orch.record_egress_destination(key.0, key.1.clone(), dst, 1, last_seen, blocked, true)
                .await;
        }

        orch.sessions.flush().await;

        let rows = db
            .sessions()
            .query("prod", None, None, None, None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        let google = rows.iter().find(|r| r.peer_ip == "8.8.8.8").unwrap();
        assert_eq!(google.last_seen, 150);
        assert!(rows.iter().all(|r| r.ended_at.is_none()));

        orch.reap_idle_egress_edges(Duration::from_secs(1)).await;
        orch.sessions.flush().await;
        let rows = db
            .sessions()
            .query("prod", None, None, None, None, None, None, None, 10)
            .await
            .unwrap();
        assert!(rows.iter().all(|r| r.ended_at.is_some()));

        // The next generation of the same net id opens fresh rows rather than
        // reviving the closed ones.
        insert_edge(&orch, key.clone(), 7, Duration::ZERO).await;
        orch.record_egress_destination(
            key.0,
            key.1.clone(),
            Ipv4Addr::new(8, 8, 8, 8),
            1,
            300,
            false,
            true,
        )
        .await;
        orch.sessions.flush().await;
        let open = db
            .sessions()
            .query("prod", None, None, Some(true), None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].started_at, 300);
    }

    /// The third reap path (container died, node still up). All three now share
    /// `remove_egress_edges`, so this is really asserting the choke point holds
    /// for every caller of it.
    #[tokio::test]
    async fn a_dead_container_closes_its_destination_rows() {
        let (orch, db) = orch_with_db().await;
        let dead = (ip(10, 0, 0, 1), Some("gone".to_string()));
        let alive = (ip(10, 0, 0, 1), Some("still-here".to_string()));
        insert_edge(&orch, dead.clone(), 21, Duration::ZERO).await;
        insert_edge(&orch, alive.clone(), 22, Duration::ZERO).await;
        for (k, dst) in [
            (&dead, Ipv4Addr::new(8, 8, 8, 8)),
            (&alive, Ipv4Addr::new(9, 9, 9, 9)),
        ] {
            orch.record_egress_destination(k.0, k.1.clone(), dst, 1, 100, false, true)
                .await;
        }

        let live: std::collections::HashSet<String> =
            ["still-here".to_string()].into_iter().collect();
        orch.teardown_egress_edges_for_missing_containers(ip(10, 0, 0, 1), &live)
            .await;

        orch.sessions.flush().await;

        let open = db
            .sessions()
            .query("prod", None, None, Some(true), None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].net_id, 22);
    }

    /// A node going away takes its edges down; the history must follow.
    #[tokio::test]
    async fn a_node_teardown_closes_that_nodes_destination_rows() {
        let (orch, db) = orch_with_db().await;
        let gone = (ip(10, 0, 0, 1), Some("c1".to_string()));
        let survivor = (ip(10, 0, 0, 2), Some("c2".to_string()));
        insert_edge(&orch, gone.clone(), 11, Duration::ZERO).await;
        insert_edge(&orch, survivor.clone(), 12, Duration::ZERO).await;
        orch.record_egress_destination(
            gone.0,
            gone.1.clone(),
            Ipv4Addr::new(8, 8, 8, 8),
            1,
            100,
            false,
            true,
        )
        .await;
        orch.record_egress_destination(
            survivor.0,
            survivor.1.clone(),
            Ipv4Addr::new(9, 9, 9, 9),
            1,
            100,
            false,
            true,
        )
        .await;

        orch.teardown_egress_edges_for_node(gone.0).await;

        orch.sessions.flush().await;

        let open = db
            .sessions()
            .query("prod", None, None, Some(true), None, None, None, None, 10)
            .await
            .unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].net_id, 12);
    }
}
