//! Persistent attachments and permission groups for encrypted IPv4 ingress.
use super::endpoint_tc::PolicyBlocks;
use super::netlink::{add_link_echo, get_link_by_name};
use super::{RtNetLinkHandle, endpoint_namespace::EndpointNamespace, native_vxlan};
use crate::nfqueue::BridgeIpCache;
use aya::{
    Ebpf,
    maps::{Array, MapData},
    programs::SchedClassifier,
};
use futures::TryStreamExt;
use nullnet_grpc_lib::nullnet_grpc::{GroupTransport, VxlanSetup};
use rtnetlink::{
    Handle, IpVersion, LinkUnspec, LinkVeth, LinkVxlan, RouteMessageBuilder,
    packet_route::{
        link::{InfoData, InfoVeth, LinkAttribute},
        rule::{RuleAttribute, RuleMessage},
    },
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::Ipv4Addr,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
};
use tokio::sync::{Mutex as AsyncMutex, OnceCell};

#[path = "../../../../shared/policy.rs"]
#[allow(dead_code)]
pub(crate) mod types;
use types::{APP_IP, GROUP, GROUP_PORT, MAX_GENERATION, OutKey, Rule};
unsafe impl aya::Pod for OutKey {}
unsafe impl aya::Pod for Rule {}

const LOCAL_EDGE_GROUP_BASE: u32 = 0x5000_0000;

pub(super) fn owns_link_group(group: u32) -> bool {
    group == GROUP || group & !0x1f_ffff == LOCAL_EDGE_GROUP_BASE
}

const APP_NAME: &str = "nnp_app";
const DELIVERY_NAME: &str = "nnp_delivery";
// The reserved policy prefix keeps carrier churn out of host hotplug consumers.
const VXLAN_PREFIX: &str = "nnp_g";
const LEGACY_XFRM_ROUTE_MARK: u32 = 0xce80_0000;
const LEGACY_XFRM_RULE_PRIORITY: std::ops::RangeInclusive<u32> = 12_000..=12_064;
static ENGINE: AsyncMutex<Option<Arc<Engine>>> = AsyncMutex::const_new(None);
static HEARTBEAT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static SERVER_EPOCH: AsyncMutex<Option<Vec<u8>>> = AsyncMutex::const_new(None);
static ROOT_NAMESPACE: OnceCell<Arc<EndpointNamespace>> = OnceCell::const_new();
static ROOT_DELIVERY: OnceCell<Arc<Attachment>> = OnceCell::const_new();
static ATTACH_ID: AtomicU32 = AtomicU32::new(1);
type AttachmentKey = (u64, u64);
type AttachmentCell = Arc<OnceCell<Arc<Attachment>>>;
static HOST_APP: LazyLock<AsyncMutex<AttachmentCell>> = LazyLock::new(Default::default);
static ATTACHMENTS: LazyLock<Mutex<HashMap<AttachmentKey, AttachmentCell>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

mod shards;
use shards::Sharded;

struct Maps {
    outgoing: Sharded<OutKey, Rule>,
    incoming: Sharded<u32, Rule>,
    deadline: Array<MapData, u64>,
    tx: Sharded<u64, [u64; 6]>,
    rx: Sharded<u64, [u64; 262]>,
}
struct Engine {
    _programs: Ebpf,
    handle: Handle,
    blocks: PolicyBlocks,
    pages: shards::Pages,
    maps: Mutex<Maps>,
    carriers: Mutex<HashMap<u64, Arc<Carrier>>>,
    local_carriers: Mutex<LocalCarriers>,
    edges: Mutex<HashMap<String, GroupEdge>>,
}
const EDGES_PER_LOCAL_CARRIER: usize = 64;

struct CarrierPair {
    links: [u32; 2],
}

#[derive(Clone, Copy)]
struct LocalParent {
    index: u32,
}

#[derive(Default)]
struct LocalCarrier {
    links: Arc<OnceCell<CarrierPair>>,
    users: usize,
}

#[derive(Default)]
struct LocalCarriers {
    next: u32,
    available: BTreeSet<u32>,
    pairs: HashMap<u32, LocalCarrier>,
    assignments: HashMap<u32, u32>,
}

impl LocalCarriers {
    fn reserve(&mut self, edge: u32) -> (u32, Arc<OnceCell<CarrierPair>>, bool) {
        if let Some(&id) = self.assignments.get(&edge) {
            return (id, self.pairs[&id].links.clone(), false);
        }
        let id = self.available.first().copied().unwrap_or_else(|| {
            self.next = self.next.wrapping_add(1);
            self.available.insert(self.next);
            self.next
        });
        let pair = self.pairs.entry(id).or_default();
        pair.users += 1;
        if pair.users == EDGES_PER_LOCAL_CARRIER {
            self.available.remove(&id);
        }
        self.assignments.insert(edge, id);
        (id, pair.links.clone(), true)
    }
}

struct Carrier {
    state: AsyncMutex<Option<Arc<CarrierState>>>,
}
struct CarrierState {
    index: u32,
    vnis: Mutex<HashSet<u32>>,
    operations: AtomicUsize,
}
struct Attachment {
    gateway: Option<u32>,
    app_ip: u32,
    namespace: Arc<EndpointNamespace>,
    outer: u32,
    inner: u32,
    mac: [u8; 6],
    routes: AsyncMutex<HashMap<u32, usize>>,
}
struct GroupEdge {
    dedicated_wire: Option<u32>,
    key: OutKey,
    rule: Rule,
    attachment: Arc<Attachment>,
    local: bool,
    carrier_id: u64,
    vni: u32,
}
impl GroupEdge {
    fn output_ready(&self) -> bool {
        !self.local || self.rule.output != 0
    }
}

impl Attachment {
    async fn delete(&self) -> Result<(), String> {
        match self.namespace.handle.link().del(self.inner).execute().await {
            Ok(()) => Ok(()),
            Err(rtnetlink::Error::NetlinkError(e))
                if e.code.map(std::num::NonZeroI32::get) == Some(-libc::ENODEV) =>
            {
                Ok(())
            }
            Err(e) => Err(format!("retire ingress attachment · {e}")),
        }
    }

    fn dedicated_app_ip(peer: u32, client: bool) -> u32 {
        (peer & !7) + if client { 6 } else { 5 }
    }

    async fn assign_address(&self, prefix: u8) -> Result<(), String> {
        self.namespace
            .handle
            .address()
            .add(self.inner, Ipv4Addr::from(self.app_ip).into(), prefix)
            .execute()
            .await
            .map_err(|e| format!("assign attachment address · {e}"))
    }

    async fn add_neighbor(&self, peer: u32, mac: &[u8]) -> Result<(), String> {
        self.namespace
            .handle
            .neighbours()
            .add(self.inner, Ipv4Addr::from(peer).into())
            .link_layer_address(mac)
            .state(rtnetlink::packet_route::neighbour::NeighbourState::Permanent)
            .execute()
            .await
            .map_err(|e| format!("install gateway neighbor · {e}"))
    }

    fn route(&self, peer: u32) -> rtnetlink::packet_route::route::RouteMessage {
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::from(peer), 32)
            .output_interface(self.inner)
            .pref_source(Ipv4Addr::from(self.app_ip));
        if let Some(gateway) = self.gateway {
            route.gateway(Ipv4Addr::from(gateway)).build()
        } else {
            route
                .scope(rtnetlink::packet_route::route::RouteScope::Link)
                .build()
        }
    }

    async fn acquire_route(&self, peer: u32) -> Result<(), String> {
        let mut routes = self.routes.lock().await;
        if let Some(count) = routes.get_mut(&peer) {
            *count += 1;
            return Ok(());
        }
        self.namespace
            .handle
            .route()
            .add(self.route(peer))
            .execute()
            .await
            .map_err(|e| format!("install peer route · {e}"))?;
        routes.insert(peer, 1);
        Ok(())
    }

    async fn release_route(&self, peer: u32) -> Result<(), String> {
        let mut routes = self.routes.lock().await;
        let Some(count) = routes.get_mut(&peer) else {
            return Ok(());
        };
        if *count > 1 {
            *count -= 1;
            return Ok(());
        }
        self.namespace
            .handle
            .route()
            .del(self.route(peer))
            .execute()
            .await
            .map_err(error)?;
        routes.remove(&peer);
        Ok(())
    }
}
fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn cleanup_error(primary: String, cleanup: Vec<String>) -> String {
    if cleanup.is_empty() {
        primary
    } else {
        format!("{primary}; cleanup: {}", cleanup.join("; "))
    }
}
fn clock() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now);
    }
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

fn policy_maps(bpf: &mut Ebpf) -> Result<(Maps, shards::Pages), String> {
    let mut deadline = Array::try_from(
        bpf.take_map("POLICY_DEADLINE")
            .ok_or("Policy deadline map missing")?,
    )
    .map_err(error)?;
    deadline
        .set(0, &HEARTBEAT.load(Ordering::Acquire), 0)
        .map_err(error)?;
    let factory = shards::Factory::new(bpf)?;
    let maps = Maps {
        tx: factory.table(bpf, "POLICY_TX")?,
        rx: factory.table(bpf, "POLICY_RX")?,
        outgoing: factory.table(bpf, "POLICY_OUT")?,
        incoming: factory.table(bpf, "POLICY_IN")?,
        deadline,
    };
    let pages = shards::Pages::new([
        maps.tx.directory.clone(),
        maps.rx.directory.clone(),
        maps.incoming.directory.clone(),
        maps.outgoing.directory.clone(),
    ]);
    Ok((maps, pages))
}

pub(crate) async fn check_kernel() -> Result<(), String> {
    let mut bpf = crate::load_edge_crypto()?;
    let (_maps, pages) = policy_maps(&mut bpf)?;
    let guard = pages.change(0, pages.lock(0).await, true).await?;
    drop(pages.change(0, guard, false).await?);
    Ok(())
}

async fn engine(handle: &Handle) -> Result<Arc<Engine>, String> {
    let mut current = ENGINE.lock().await;
    if let Some(engine) = &*current {
        return Ok(engine.clone());
    }
    let handle = handle.clone();
    let value = tokio::task::spawn_blocking(move || {
        let mut bpf = crate::load_edge_crypto()?;
        let load = |name| -> Result<OwnedFd, String> {
            let program: &SchedClassifier = bpf
                .program(name)
                .ok_or("Missing policy classifier")?
                .try_into()
                .map_err(error)?;
            program
                .fd()
                .map_err(error)?
                .as_fd()
                .try_clone_to_owned()
                .map_err(error)
        };
        let outgoing = load("nullnet_policy_out")?;
        let incoming = load("nullnet_policy_in")?;
        let (maps, pages) = policy_maps(&mut bpf)?;
        Ok::<_, String>(Arc::new(Engine {
            _programs: bpf,
            handle,
            blocks: PolicyBlocks::new(outgoing.as_raw_fd(), incoming).map_err(error)?,
            pages,
            maps: Mutex::new(maps),
            carriers: Mutex::new(HashMap::new()),
            local_carriers: Mutex::default(),
            edges: Mutex::new(HashMap::new()),
        }))
    })
    .await
    .map_err(error)??;
    *current = Some(value.clone());
    Ok(value)
}

impl Engine {
    fn forget_page(&self, page: u32) {
        let mut maps = self.maps.lock().unwrap();
        maps.tx.forget(page);
        maps.rx.forget(page);
        maps.incoming.forget(page);
        maps.outgoing.forget(page);
    }

    async fn create_local_pair(
        &self,
        handle: &Handle,
        s: &str,
        c: &str,
        group: u32,
    ) -> Result<[u32; 2], String> {
        let peer = LinkUnspec::new_with_name(c)
            .mtu(1200)
            .link_group(group)
            .build();
        let index = add_link_echo(
            handle,
            LinkVeth::new(s, c)
                .mtu(1200)
                .link_group(group)
                .set_info_data(InfoData::Veth(InfoVeth::Peer(peer)))
                .build(),
        )
        .await
        .map_err(error)?
        .header
        .index;
        let setup = async {
            let other = get_link_by_name(handle, c)
                .await
                .map_err(|e| e.to_str().to_owned())?
                .header
                .index;
            for i in [index, other] {
                PolicyBlocks::bind(i, self.blocks.incoming, None)
                    .await
                    .map_err(error)?;
                handle
                    .link()
                    .set(LinkUnspec::new_with_index(i).up().build())
                    .execute()
                    .await
                    .map_err(error)?;
            }
            Ok::<_, String>([index, other])
        }
        .await;
        if setup.is_err() {
            native_vxlan::remove_link(index).await.map_err(error)?;
        }
        setup
    }

    async fn shared_local_pair(&self, id: u32) -> Result<CarrierPair, String> {
        let links = self
            .create_local_pair(
                &self.handle,
                &format!("nnp_m{id:x}s"),
                &format!("nnp_m{id:x}c"),
                GROUP,
            )
            .await?;
        Ok(CarrierPair { links })
    }

    async fn release_local_carrier(&self, edge: u32) -> Result<(), String> {
        let (id, index) = {
            let mut carriers = self.local_carriers.lock().unwrap();
            let Some(&id) = carriers.assignments.get(&edge) else {
                return Ok(());
            };
            let pair = carriers.pairs.get_mut(&id).unwrap();
            if pair.users > 1 {
                pair.users -= 1;
                carriers.available.insert(id);
                carriers.assignments.remove(&edge);
                return Ok(());
            }
            let index = pair.links.get().map(|pair| pair.links[0]);
            // Closing the last user's pair excludes it from concurrent reservations.
            carriers.available.remove(&id);
            (id, index)
        };
        if let Some(index) = index {
            native_vxlan::remove_link(index).await.map_err(error)?;
        }
        let mut carriers = self.local_carriers.lock().unwrap();
        carriers.assignments.remove(&edge);
        carriers.pairs.remove(&id);
        Ok(())
    }

    async fn local_endpoint(
        &self,
        handle: &Handle,
        id: u32,
        client: bool,
        shared_parent: Option<LocalParent>,
    ) -> Result<(u32, Option<u32>), String> {
        let group = LOCAL_EDGE_GROUP_BASE | id;
        let parent = if let Some(parent) = shared_parent {
            parent.index
        } else {
            let s = format!("nnp_w{id}s");
            let c = format!("nnp_w{id}c");
            let other = if client { "s" } else { "c" };
            let peer_exists = self
                .edges
                .lock()
                .unwrap()
                .contains_key(&format!("ns_{id}_{other}"));
            if peer_exists {
                get_link_by_name(handle, if client { &c } else { &s })
                    .await
                    .map_err(|e| e.to_str().to_owned())?
                    .header
                    .index
            } else {
                self.create_local_pair(handle, &s, &c, group).await?[usize::from(client)]
            }
        };
        Ok((parent, shared_parent.is_none().then_some(parent)))
    }

    async fn carrier(&self, handle: &Handle, id: u64, vni: u32) -> Result<u32, String> {
        let carrier = self
            .carriers
            .lock()
            .unwrap()
            .entry(id)
            .or_insert_with(|| {
                Arc::new(Carrier {
                    state: AsyncMutex::new(None),
                })
            })
            .clone();
        let active = {
            let mut state = carrier.state.lock().await;
            if let Some(active) = state.as_ref() {
                active.operations.fetch_add(1, Ordering::Relaxed);
                active.clone()
            } else {
                let name = format!("{VXLAN_PREFIX}{id:x}");
                let link = LinkVxlan::new(&name, 0)
                    .collect_metadata(true)
                    .vnifilter(true)
                    .gbp()
                    .learning(false)
                    .port(GROUP_PORT)
                    .mtu(1126)
                    .link_group(GROUP)
                    .build();
                let index = add_link_echo(handle, link)
                    .await
                    .map_err(|e| format!("create VXLAN carrier · {e}"))?
                    .header
                    .index;
                let setup = async {
                    PolicyBlocks::bind(index, self.blocks.incoming, None)
                        .await
                        .map_err(|e| format!("attach inbound policy · {e}"))?;
                    handle
                        .link()
                        .set(LinkUnspec::new_with_index(index).up().build())
                        .execute()
                        .await
                        .map_err(|e| format!("bring up VXLAN carrier · {e}"))
                }
                .await;
                if let Err(setup_error) = setup {
                    let cleanup = handle
                        .link()
                        .del(index)
                        .execute()
                        .await
                        .err()
                        .map(error)
                        .into_iter()
                        .collect();
                    return Err(cleanup_error(setup_error, cleanup));
                }
                let active = Arc::new(CarrierState {
                    index,
                    vnis: Mutex::new(HashSet::new()),
                    operations: AtomicUsize::new(1),
                });
                *state = Some(active.clone());
                active
            }
        };
        let result = native_vxlan::add_vni(active.index, vni)
            .await
            .map_err(|e| format!("install VNI filter · {e}"));
        if result.is_ok() {
            active.vnis.lock().unwrap().insert(vni);
        }
        let cleanup = self.finish_carrier_operation(id, &carrier, &active).await;
        match result {
            Ok(()) => cleanup.map(|()| active.index),
            Err(setup_error) => Err(cleanup_error(
                setup_error,
                cleanup.err().into_iter().collect(),
            )),
        }
    }

    async fn release_carrier(&self, id: u64, vni: u32) -> Result<(), String> {
        let Some(carrier) = self.carriers.lock().unwrap().get(&id).cloned() else {
            return Ok(());
        };
        let active = {
            let mut state = carrier.state.lock().await;
            let Some(active) = state.as_ref() else {
                return Ok(());
            };
            let last = active.operations.load(Ordering::Acquire) == 0 && {
                let vnis = active.vnis.lock().unwrap();
                vnis.len() == 1 && vnis.contains(&vni)
            };
            if last {
                super::vxlan_cleanup::remove_carrier(&self.handle, active.index).await?;
                *state = None;
                let mut carriers = self.carriers.lock().unwrap();
                if carriers
                    .get(&id)
                    .is_some_and(|current| Arc::ptr_eq(current, &carrier))
                    && Arc::strong_count(&carrier) == 2
                {
                    carriers.remove(&id);
                }
                return Ok(());
            }
            active.operations.fetch_add(1, Ordering::Relaxed);
            active.clone()
        };
        let result = native_vxlan::remove_vni(active.index, vni)
            .await
            .map_err(error);
        if result.is_ok() {
            active.vnis.lock().unwrap().remove(&vni);
        }
        let cleanup = self.finish_carrier_operation(id, &carrier, &active).await;
        match result {
            Ok(()) => cleanup,
            Err(remove_error) => Err(cleanup_error(
                remove_error,
                cleanup.err().into_iter().collect(),
            )),
        }
    }

    async fn finish_carrier_operation(
        &self,
        id: u64,
        carrier: &Arc<Carrier>,
        active: &Arc<CarrierState>,
    ) -> Result<(), String> {
        if active.operations.fetch_sub(1, Ordering::AcqRel) != 1
            || !active.vnis.lock().unwrap().is_empty()
        {
            return Ok(());
        }
        let mut state = carrier.state.lock().await;
        if state
            .as_ref()
            .is_none_or(|current| !Arc::ptr_eq(current, active))
            || active.operations.load(Ordering::Acquire) != 0
            || !active.vnis.lock().unwrap().is_empty()
        {
            return Ok(());
        }
        super::vxlan_cleanup::remove_carrier(&self.handle, active.index).await?;
        *state = None;
        let mut carriers = self.carriers.lock().unwrap();
        if carriers
            .get(&id)
            .is_some_and(|current| Arc::ptr_eq(current, carrier))
            && Arc::strong_count(carrier) == 2
        {
            carriers.remove(&id);
        }
        Ok(())
    }
}

async fn attachment_pair(
    handle: &Handle,
    namespace: &EndpointNamespace,
    outer_name: &str,
    inner_name: &str,
    serial: u32,
    group: u32,
) -> Result<(u32, u32, [u8; 6]), String> {
    let peer = LinkUnspec::new_with_name(inner_name)
        .address(super::vxlan::veth_mac(serial, 0x70))
        .mtu(1080)
        .link_group(group)
        .setns_by_fd(namespace.file.as_raw_fd())
        .build();
    let outer = add_link_echo(
        handle,
        LinkVeth::new(outer_name, inner_name)
            .address(super::vxlan::veth_mac(serial, 0x71))
            .mtu(1080)
            .link_group(group)
            .set_info_data(InfoData::Veth(InfoVeth::Peer(peer)))
            .build(),
    )
    .await
    .map_err(|e| format!("create attachment veth · {e}"))?
    .header
    .index;
    let result = async {
        namespace
            .software_checksums(inner_name)
            .await
            .map_err(error)?;
        let inner = get_link_by_name(&namespace.handle, inner_name)
            .await
            .map_err(|e| format!("look up attachment peer · {}", e.to_str()))?;
        let mac = inner
            .attributes
            .iter()
            .find_map(|a| match a {
                LinkAttribute::Address(mac) => <[u8; 6]>::try_from(mac.as_slice()).ok(),
                _ => None,
            })
            .ok_or("Application MAC missing")?;
        Ok::<_, String>((inner.header.index, mac))
    }
    .await;
    match result {
        Ok((inner, mac)) => Ok((outer, inner, mac)),
        Err(value) => {
            let cleanup = handle
                .link()
                .del(outer)
                .execute()
                .await
                .err()
                .map(error)
                .into_iter()
                .collect();
            Err(cleanup_error(value, cleanup))
        }
    }
}

pub(crate) struct ExitedAttachment {
    key: AttachmentKey,
    attachment: Arc<Attachment>,
}

// Snapshot exited owners before Docker lists the containers that might still
// share their namespaces. Keep each exact attachment alive through cleanup.
pub(crate) fn exited_attachments() -> Vec<ExitedAttachment> {
    ATTACHMENTS
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(key, cell)| {
            let attachment = cell.get()?;
            matches!(attachment.namespace.exited(), Ok(true)).then(|| ExitedAttachment {
                key: *key,
                attachment: attachment.clone(),
            })
        })
        .collect()
}

pub(crate) async fn prune_exited_attachments(
    retired: Vec<ExitedAttachment>,
    live: &HashSet<AttachmentKey>,
) {
    for ExitedAttachment { key, attachment } in retired {
        if live.contains(&key) {
            continue;
        }
        let mut routes = attachment.routes.lock().await;
        if let Err(error) = attachment.delete().await {
            eprintln!(
                "Could not retire policy veth {} in namespace {}: {error}",
                attachment.inner, key.1
            );
            continue;
        }
        // Link removal also removes its routes. Late edge teardown still
        // clears its map entries and may safely release its route reference.
        routes.clear();
        let mut attachments = ATTACHMENTS.lock().unwrap();
        if attachments
            .get(&key)
            .and_then(|cell| cell.get())
            .is_some_and(|current| Arc::ptr_eq(current, &attachment))
        {
            attachments.remove(&key);
        }
    }
}

async fn shared_subnet(handle: &Handle) -> Result<u32, String> {
    use ipnetwork::Ipv4Network;
    use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteHeader};

    // Exclude the reserved first and last /24 of IPv4 link-local space.
    const FIRST: u32 = u32::from_be_bytes([169, 254, 1, 0]);
    const LAST: u32 = u32::from_be_bytes([169, 254, 254, 255]);
    let mut available = vec![true; ((LAST - FIRST + 1) / 4) as usize];
    let mut request = RouteMessageBuilder::<Ipv4Addr>::new().build();
    request.header.table = RouteHeader::RT_TABLE_UNSPEC;
    let mut routes = handle.route().get(request).execute();
    while let Some(route) = routes.try_next().await.map_err(error)? {
        let prefix = route.header.destination_prefix_length;
        if prefix == 0 {
            continue;
        }
        for attr in &route.attributes {
            if let RouteAttribute::Destination(RouteAddress::Inet(ip)) = attr {
                let existing = Ipv4Network::new(*ip, prefix).map_err(error)?;
                let start = u32::from(existing.network()).max(FIRST);
                let end = u32::from(existing.broadcast()).min(LAST);
                if start <= end {
                    available[((start - FIRST) / 4) as usize..=((end - FIRST) / 4) as usize]
                        .fill(false);
                }
            }
        }
    }
    let preferred = ((APP_IP - FIRST) / 4) as usize;
    (preferred..available.len())
        .chain(0..preferred)
        .find(|&slot| available[slot])
        .map(|slot| FIRST + slot as u32 * 4)
        .ok_or_else(|| {
            "no unused link-local /30 for shared attachment in endpoint namespace".into()
        })
}

async fn attachment(
    handle: &Handle,
    cache: &BridgeIpCache,
    container: Option<&str>,
    engine: &Engine,
    dedicated: Option<(u32, bool, u32)>,
) -> Result<Arc<Attachment>, String> {
    let namespace = match container {
        Some(name) => cache
            .namespace(name)
            .await
            .map_err(|e| format!("resolve container namespace · {e}"))?,
        None => ROOT_NAMESPACE
            .get_or_try_init(EndpointNamespace::root)
            .await
            .map_err(|e| format!("open host namespace · {e}"))?
            .clone(),
    };
    namespace
        .validate()
        .map_err(|e| format!("validate namespace · {e}"))?;
    let cell = if dedicated.is_some() {
        Arc::new(OnceCell::new())
    } else if container.is_none() {
        HOST_APP.lock().await.clone()
    } else {
        let metadata = namespace.file.metadata().map_err(error)?;
        let key = (metadata.dev(), metadata.ino());
        ATTACHMENTS.lock().unwrap().entry(key).or_default().clone()
    };
    cell.get_or_try_init(|| async {
        let serial = ATTACH_ID.fetch_add(1, Ordering::Relaxed);
        let name = format!("nnp_a{serial}");
        let (inner_name, app_ip, prefix, neighbor, group) = match dedicated {
            Some((id, client, peer)) => (
                format!("nnp_{id}{}", if client { "c" } else { "s" }),
                Attachment::dedicated_app_ip(peer, client),
                32,
                peer,
                LOCAL_EDGE_GROUP_BASE | id,
            ),
            None => {
                let base = shared_subnet(&namespace.handle).await?;
                (APP_NAME.into(), base + 2, 30, base + 1, GROUP)
            }
        };
        let (outer, inner, mac) =
            attachment_pair(handle, &namespace, &name, &inner_name, serial, group).await?;
        let link = Attachment {
            gateway: dedicated.is_none().then_some(neighbor),
            app_ip,
            namespace: namespace.clone(),
            outer,
            inner,
            mac,
            routes: AsyncMutex::new(HashMap::new()),
        };
        let setup = async {
            PolicyBlocks::bind(outer, engine.blocks.outgoing, None)
                .await
                .map_err(error)?;
            link.assign_address(prefix).await?;
            namespace
                .handle
                .link()
                .set(LinkUnspec::new_with_index(inner).up().build())
                .execute()
                .await
                .map_err(|e| format!("bring up namespace link · {e}"))?;
            handle
                .link()
                .set(LinkUnspec::new_with_index(outer).up().build())
                .execute()
                .await
                .map_err(|e| format!("bring up host link · {e}"))?;
            link.add_neighbor(neighbor, &[2, 0x4e, 0x70, 0, 0, 1])
                .await?;
            get_link_by_name(handle, &name)
                .await
                .map_err(|e| format!("look up attachment link · {}", e.to_str()))?;
            get_link_by_name(&namespace.handle, &inner_name)
                .await
                .map_err(|e| format!("look up attachment link · {}", e.to_str()))?;
            Ok::<_, String>(Arc::new(link))
        }
        .await;
        match setup {
            Ok(value) => Ok(value),
            Err(primary) => {
                let cleanup = handle
                    .link()
                    .del(outer)
                    .execute()
                    .await
                    .err()
                    .map(error)
                    .into_iter()
                    .collect();
                Err(cleanup_error(primary, cleanup))
            }
        }
    })
    .await
    .cloned()
}

// Setup holds a cell reference until it owns an attachment reference.
// Holding the host slot prevents a new lookup racing deletion of nnp_app.
pub(crate) async fn retire_idle_host() -> Result<(), String> {
    let mut slot = HOST_APP.lock().await;
    let Some(app) = Arc::get_mut(&mut slot)
        .and_then(OnceCell::get_mut)
        .and_then(Arc::get_mut)
    else {
        return Ok(());
    };
    app.delete().await?;
    *slot = AttachmentCell::default();
    Ok(())
}

async fn root_delivery(
    handle: &Handle,
    app_ip: u32,
    namespace: &Arc<EndpointNamespace>,
) -> Result<Arc<Attachment>, String> {
    ROOT_DELIVERY
        .get_or_try_init(|| async {
            let serial = ATTACH_ID.fetch_add(1, Ordering::Relaxed);
            let name = format!("nnp_d{serial}");
            let (outer, inner, mac) =
                attachment_pair(handle, namespace, &name, DELIVERY_NAME, serial, GROUP).await?;
            let setup = async {
                let path = format!("/proc/sys/net/ipv4/conf/{DELIVERY_NAME}/rp_filter");
                tokio::fs::write(path, b"0\n").await.map_err(error)?;
                namespace
                    .handle
                    .link()
                    .set(LinkUnspec::new_with_index(inner).up().build())
                    .execute()
                    .await
                    .map_err(error)?;
                handle
                    .link()
                    .set(LinkUnspec::new_with_index(outer).up().build())
                    .execute()
                    .await
                    .map_err(error)?;
                get_link_by_name(handle, &name)
                    .await
                    .map_err(|e| e.to_str().to_owned())?;
                get_link_by_name(&namespace.handle, DELIVERY_NAME)
                    .await
                    .map_err(|e| e.to_str().to_owned())?;
                Ok::<_, String>(Arc::new(Attachment {
                    app_ip,
                    gateway: None,
                    namespace: namespace.clone(),
                    outer,
                    inner,
                    mac,
                    routes: AsyncMutex::new(HashMap::new()),
                }))
            }
            .await;
            match setup {
                Ok(value) => Ok(value),
                Err(primary) => {
                    let cleanup = handle
                        .link()
                        .del(outer)
                        .execute()
                        .await
                        .err()
                        .map(error)
                        .into_iter()
                        .collect();
                    Err(cleanup_error(primary, cleanup))
                }
            }
        })
        .await
        .cloned()
}

pub(crate) async fn setup(
    message: &VxlanSetup,
    rtnetlink: &RtNetLinkHandle,
    cache: &BridgeIpCache,
) -> Result<(), String> {
    if !super::vxlan_environment::ready() {
        return Err("Host plaintext protection is not ready".into());
    }
    let transport = message
        .group_transport
        .as_ref()
        .ok_or("Missing group transport")?;
    if transport.generation == 0
        || transport.generation > MAX_GENERATION
        || transport.carrier_id == 0
        || transport.carrier_id > MAX_GENERATION
    {
        return Err("Group generation exhausted".into());
    }
    let local: Ipv4Addr = message
        .local_ip
        .parse()
        .map_err(|e| format!("parse local address · {e}"))?;
    let remote: Ipv4Addr = message
        .remote_ip
        .parse()
        .map_err(|e| format!("parse remote address · {e}"))?;
    if message.egress_steer.unwrap_or(false)
        || message.egress_intercept.unwrap_or(false)
        || message.dnat_port.is_some()
    {
        return Err("Unsupported group placement".into());
    }
    let engine = engine(&rtnetlink.handle)
        .await
        .map_err(|e| format!("initialize policy engine · {e}"))?;
    if engine.edges.lock().unwrap().contains_key(&message.ns_name) {
        return Err("Group endpoint is already active".into());
    }
    let dedicated = transport.dedicated_local && local == remote;
    let _setup = super::vxlan_cleanup::track_setup();
    let mut new_reservation = false;
    let result = async {
        let shared_parent = if local == remote && !dedicated {
            let (id, pair, fresh) = engine
                .local_carriers
                .lock()
                .unwrap()
                .reserve(message.vxlan_id);
            new_reservation = fresh;
            let indices = pair
                .get_or_try_init(|| engine.shared_local_pair(id))
                .await?;
            Some(LocalParent {
                index: indices.links[usize::from(message.ns_name.ends_with("_c"))],
            })
        } else {
            None
        };
        install_group(
            message,
            transport,
            cache,
            &engine,
            local,
            remote,
            shared_parent,
        )
        .await
    }
    .await;
    if new_reservation && let Err(primary) = result {
        let cleanup = engine
            .release_local_carrier(message.vxlan_id)
            .await
            .err()
            .into_iter()
            .collect();
        return Err(cleanup_error(primary, cleanup));
    }
    if dedicated && let Err(primary) = result {
        let group = LOCAL_EDGE_GROUP_BASE | message.vxlan_id;
        let cleanup = super::vxlan_cleanup::delete_group(&rtnetlink.handle, group)
            .await
            .err()
            .into_iter()
            .collect();
        return Err(cleanup_error(primary, cleanup));
    }
    result
}

async fn install_group(
    message: &VxlanSetup,
    transport: &GroupTransport,
    cache: &BridgeIpCache,
    engine: &Engine,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    shared_parent: Option<LocalParent>,
) -> Result<(), String> {
    let dedicated = local == remote && shared_parent.is_none();
    let block = u32::from(Ipv4Addr::new(10, 0, 0, 0)) + message.vxlan_id * 8;
    let client = message.ns_name.ends_with("_c");
    let local_ip =
        block + if client { 3 } else { 1 } + u32::from(message.docker_container.is_none());
    let peer_ip = block + if client { 1 } else { 3 } + u32::from(!transport.peer_container);
    let master: [u8; 32] = transport
        .encryption_key
        .as_slice()
        .try_into()
        .map_err(error)?;
    let carrier_id = transport.carrier_id;
    let output = attachment(
        &engine.handle,
        cache,
        message.docker_container.as_deref(),
        engine,
        dedicated.then_some((message.vxlan_id, client, peer_ip)),
    )
    .await?;
    output
        .namespace
        .validate()
        .map_err(|e| format!("validate endpoint namespace · {e}"))?;
    output.acquire_route(peer_ip).await?;
    let local_transport = local == remote;
    let (vxlan, dedicated_wire) = if local_transport {
        match engine
            .local_endpoint(&engine.handle, message.vxlan_id, client, shared_parent)
            .await
        {
            Ok(result) => result,
            Err(e) => {
                output.release_route(peer_ip).await?;
                return Err(e);
            }
        }
    } else {
        let vxlan = match engine
            .carrier(&engine.handle, carrier_id, message.vxlan_id)
            .await
        {
            Ok(value) => value,
            Err(value) => {
                let cleanup = output
                    .release_route(peer_ip)
                    .await
                    .err()
                    .into_iter()
                    .collect();
                return Err(cleanup_error(value, cleanup));
            }
        };
        (vxlan, None)
    };
    let key = OutKey {
        interface: output.outer,
        peer: peer_ip,
    };
    let rule = Rule {
        app_ip: output.app_ip,
        generation: transport.generation,
        vni: message.vxlan_id,
        local: local_ip,
        peer: peer_ip,
        underlay_local: local.into(),
        underlay_remote: remote.into(),
        transport: vxlan,
        output: if local_transport { 0 } else { output.outer },
        mac: if local_transport { [0; 6] } else { output.mac },
        ..Default::default()
    };
    let delivery = if local_transport
        && !dedicated
        && message.docker_container.is_none()
        && !transport.peer_container
    {
        match root_delivery(&engine.handle, output.app_ip, &output.namespace).await {
            Ok(value) => Some(value),
            Err(value) => {
                let cleanup = output
                    .release_route(peer_ip)
                    .await
                    .err()
                    .into_iter()
                    .collect();
                return Err(cleanup_error(
                    format!("prepare local delivery · {value}"),
                    cleanup,
                ));
            }
        }
    } else {
        None
    };
    let page = types::shard(local_ip);
    let map_result = async {
        let mut users = engine.pages.lock(page).await;
        if *users == 0 {
            users = engine.pages.change(page, users, true).await?;
        }
        let result = {
            let mut edges = engine.edges.lock().unwrap();
            let mut maps = engine.maps.lock().unwrap();
            (|| -> Result<(), String> {
                let mut rule = rule;
                if local_transport {
                    let target = delivery.as_ref().unwrap_or(&output);
                    rule.output = target.outer;
                    rule.mac = target.mac;
                }
                let tx = types::wire_id(rule.generation, peer_ip);
                let rx = types::wire_id(rule.generation, local_ip);
                maps.tx
                    .insert(&tx, &super::edge_crypto::key(&master, tx), 1)
                    .map_err(error)?;
                if let Err(e) = maps
                    .rx
                    .insert(&rx, &super::edge_crypto::key(&master, rx), 1)
                {
                    maps.tx.remove(&tx).map_err(error)?;
                    return Err(error(e));
                }
                let install = maps.outgoing.insert(&key, &rule, 1).and_then(|_| {
                    maps.incoming.insert(&local_ip, &rule, 1).inspect_err(|_| {
                        let _ = maps.outgoing.remove(&key);
                    })
                });
                if let Err(e) = install {
                    maps.rx.remove(&rx).map_err(error)?;
                    maps.tx.remove(&tx).map_err(error)?;
                    return Err(error(e));
                }
                edges.insert(
                    message.ns_name.clone(),
                    GroupEdge {
                        dedicated_wire,
                        key,
                        rule,
                        attachment: output.clone(),
                        local: local_transport,
                        carrier_id,
                        vni: message.vxlan_id,
                    },
                );
                Ok(())
            })()
        };
        if result.is_ok() {
            *users += 1;
        } else if *users == 0 {
            engine.forget_page(page);
            drop(engine.pages.change(page, users, false).await?);
        }
        result
    }
    .await;
    if let Err(map_error) = map_result {
        let mut cleanup = output
            .release_route(peer_ip)
            .await
            .err()
            .into_iter()
            .collect::<Vec<_>>();
        if !local_transport {
            if let Err(value) = engine.release_carrier(carrier_id, message.vxlan_id).await {
                cleanup.push(value);
            }
            return Err(cleanup_error(map_error, cleanup));
        }

        return Err(cleanup_error(map_error, cleanup));
    }
    if let Some(container) = &message.docker_container {
        cache.add_overlay(&message.ns_name, Ipv4Addr::from(local_ip), container);
    }
    Ok(())
}

pub(crate) fn heartbeat_valid() -> Option<bool> {
    let deadline = HEARTBEAT.load(Ordering::Acquire);
    (deadline != 0).then(|| deadline > clock())
}

pub(crate) async fn heartbeat(server_epoch: &[u8], cache: &BridgeIpCache) -> Result<(), String> {
    if server_epoch.len() != 16 {
        return Err("Invalid policy server epoch".into());
    }
    let changed = {
        let current = SERVER_EPOCH.lock().await;
        current
            .as_deref()
            .is_some_and(|value| value != server_epoch)
    };
    if changed {
        disable().await?;
        let names: Vec<String> = ENGINE
            .lock()
            .await
            .as_ref()
            .map(|engine| engine.edges.lock().unwrap().keys().cloned().collect())
            .unwrap_or_default();
        let mut first_error = None;
        for name in names {
            if let Err(error) = retire(&name, cache).await {
                first_error.get_or_insert(error);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
    }
    *SERVER_EPOCH.lock().await = Some(server_epoch.to_vec());
    let deadline = clock() + 3_000_000_000;
    HEARTBEAT.store(deadline, Ordering::Release);
    if let Some(engine) = &*ENGINE.lock().await {
        engine
            .maps
            .lock()
            .unwrap()
            .deadline
            .set(0, &deadline, 0)
            .map_err(error)?;
    }
    Ok(())
}
pub(crate) async fn disable() -> Result<(), String> {
    HEARTBEAT.store(0, Ordering::Release);
    if let Some(engine) = &*ENGINE.lock().await {
        engine
            .maps
            .lock()
            .unwrap()
            .deadline
            .set(0, &0, 0)
            .map_err(error)?;
    }
    Ok(())
}
pub(crate) async fn ready(id: u32) -> Result<bool, String> {
    let engine = ENGINE.lock().await.clone();
    let Some(engine) = engine else {
        return Ok(false);
    };
    let mut found = false;
    let mut edges = engine.edges.lock().unwrap();
    let mut maps = engine.maps.lock().unwrap();
    let both =
        edges.contains_key(&format!("ns_{id}_s")) && edges.contains_key(&format!("ns_{id}_c"));
    for name in [format!("ns_{id}_s"), format!("ns_{id}_c")] {
        let Some(edge) = edges.get_mut(&name) else {
            continue;
        };
        if edge.output_ready() && (!edge.local || both) {
            edge.rule.enabled = 1;
        }
        maps.outgoing
            .insert(&edge.key, &edge.rule, 2)
            .map_err(error)?;
        maps.incoming
            .insert(&edge.rule.local, &edge.rule, 2)
            .map_err(error)?;
        found = true;
    }
    Ok(found)
}

pub(crate) async fn retire(name: &str, cache: &BridgeIpCache) -> Result<bool, String> {
    let engine = ENGINE.lock().await.clone();
    let Some(engine) = engine else {
        return Ok(false);
    };
    let (local, dedicated, carrier_id, vni, removed, map_error) = {
        let mut edges = engine.edges.lock().unwrap();
        let Some(edge) = edges.get(name) else {
            return Ok(false);
        };
        let local = edge.local;
        let dedicated = edge.dedicated_wire;
        let carrier_id = edge.carrier_id;
        let vni = edge.vni;
        let id = name
            .strip_prefix("ns_")
            .and_then(|value| {
                value
                    .strip_suffix("_s")
                    .or_else(|| value.strip_suffix("_c"))
            })
            .and_then(|value| value.parse::<u32>().ok());
        let names: Vec<String> = if local {
            let Some(id) = id else {
                return Err("Malformed local policy edge name".into());
            };
            vec![format!("ns_{id}_s"), format!("ns_{id}_c")]
        } else {
            vec![name.to_string()]
        };
        let mut maps = engine.maps.lock().unwrap();
        let mut map_error = None;
        let mut removed = Vec::new();
        for name in names {
            let Some(edge) = edges.remove(&name) else {
                continue;
            };
            let mut results = vec![maps.outgoing.remove(&edge.key)];
            results.push(maps.incoming.remove(&edge.rule.local));
            results.push(
                maps.tx
                    .remove(&types::wire_id(edge.rule.generation, edge.rule.peer)),
            );
            results.push(
                maps.rx
                    .remove(&types::wire_id(edge.rule.generation, edge.rule.local)),
            );
            for result in results {
                if let Err(error) = result
                    && !matches!(error, aya::maps::MapError::KeyNotFound)
                    && !matches!(&error, aya::maps::MapError::SyscallError(e) if e.io_error.raw_os_error() == Some(libc::ENOENT))
                {
                    map_error.get_or_insert_with(|| error.to_string());
                }
            }
            removed.push((name, edge));
        }
        (local, dedicated, carrier_id, vni, removed, map_error)
    };
    let mut cleanup_errors = Vec::new();
    if let Some(value) = map_error {
        cleanup_errors.push(value);
    }
    for (_, edge) in &removed {
        if dedicated.is_none()
            && let Err(value) = edge.attachment.release_route(edge.key.peer).await
        {
            cleanup_errors.push(value);
        }
    }
    if let Some(wire) = dedicated {
        let links = std::iter::once(wire)
            .chain(removed.iter().map(|(_, edge)| edge.attachment.outer))
            .collect();
        if let Err(value) =
            super::vxlan_cleanup::remove_policy(&engine.handle, LOCAL_EDGE_GROUP_BASE | vni, links)
                .await
        {
            cleanup_errors.push(value);
        }
    }
    if !local && let Err(value) = engine.release_carrier(carrier_id, vni).await {
        cleanup_errors.push(value);
    }
    if local
        && dedicated.is_none()
        && cleanup_errors.is_empty()
        && let Err(value) = engine.release_local_carrier(vni).await
    {
        cleanup_errors.push(value);
    }
    // Keep page ownership until every retryable cleanup step succeeds.
    if cleanup_errors.is_empty() {
        let page = types::shard(removed[0].1.rule.local);
        let mut users = engine.pages.lock(page).await;
        if *users == removed.len() {
            engine.forget_page(page);
            match engine.pages.change(page, users, false).await {
                Ok(mut users) => *users = 0,
                Err(error) => cleanup_errors.push(error),
            }
        } else {
            *users -= removed.len();
        }
    }
    let result = if cleanup_errors.is_empty() {
        Ok(true)
    } else {
        Err(cleanup_errors.join("; "))
    };
    if result.is_err() {
        let mut edges = engine.edges.lock().unwrap();
        for (name, edge) in removed {
            edges.entry(name).or_insert(edge);
        }
    } else {
        for (name, edge) in removed {
            cache.remove_policy_overlay(&name, Ipv4Addr::from(edge.rule.local));
        }
    }
    result
}

fn legacy_xfrm_rule(rule: &RuleMessage) -> bool {
    let mut priority = None;
    let mut mark = None;
    let mut mask = None;
    for attribute in &rule.attributes {
        match attribute {
            RuleAttribute::Priority(value) => priority = Some(*value),
            RuleAttribute::FwMark(value) => mark = Some(*value),
            RuleAttribute::FwMask(value) => mask = Some(*value),
            _ => {}
        }
    }
    priority.is_some_and(|value| LEGACY_XFRM_RULE_PRIORITY.contains(&value))
        && mark.is_some_and(|value| value & 0xffc0_0000 == LEGACY_XFRM_ROUTE_MARK)
        && mask.is_some_and(|value| matches!(value, 0xffc0_0000 | 0xffc0_003f))
}

pub(crate) async fn recover(handle: &Handle) -> Result<(), String> {
    // A previous client may have moved links into the batch before exiting.
    super::vxlan_cleanup::delete_group(handle, super::vxlan_cleanup::RETIRING_GROUP).await?;
    let rules: Vec<_> = handle
        .rule()
        .get(IpVersion::V4)
        .execute()
        .try_collect()
        .await
        .map_err(error)?;
    for rule in rules.into_iter().filter(legacy_xfrm_rule) {
        handle.rule().del(rule).execute().await.map_err(error)?;
    }
    let links: Vec<_> = handle
        .link()
        .get()
        .execute()
        .try_collect()
        .await
        .map_err(error)?;
    for link in links {
        if !link
            .attributes
            .iter()
            .any(|a| matches!(a, LinkAttribute::Group(group) if owns_link_group(*group)))
        {
            continue;
        }
        match handle.link().del(link.header.index).execute().await {
            Ok(()) => (),
            Err(rtnetlink::Error::NetlinkError(e))
                if e.code.map(std::num::NonZeroI32::get) == Some(-libc::ENODEV) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}
#[cfg(test)]
pub(crate) async fn destroy_all(rtnetlink: &RtNetLinkHandle) -> Result<(), String> {
    disable().await?;
    recover(&rtnetlink.handle).await?;
    let mut current = ENGINE.lock().await;
    *current = None;
    *HOST_APP.lock().await = AttachmentCell::default();
    ATTACHMENTS.lock().unwrap().clear();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn failed_peer_route_reports_operation_and_kernel_error() {
        let endpoint = Attachment {
            gateway: Some(types::GATEWAY_IP),
            app_ip: APP_IP,
            namespace: EndpointNamespace::root().await.unwrap(),
            inner: u32::MAX,
            outer: 0,
            mac: [0; 6],
            routes: AsyncMutex::new(HashMap::new()),
        };
        let detail = endpoint
            .acquire_route(u32::from(Ipv4Addr::LOCALHOST))
            .await
            .unwrap_err();
        let cause = detail.strip_prefix("install peer route · ").unwrap();
        assert!(!cause.is_empty());
        assert!(endpoint.routes.lock().await.is_empty());
        eprintln!("{detail}");
    }

    #[test]
    fn recovery_identifies_only_legacy_xfrm_rules() {
        let rule = |priority, mark, mask| {
            let mut rule = RuleMessage::default();
            rule.attributes = vec![
                RuleAttribute::Priority(priority),
                RuleAttribute::FwMark(mark),
                RuleAttribute::FwMask(mask),
            ];
            rule
        };

        assert!(legacy_xfrm_rule(&rule(12_000, 0xce80_0000, 0xffc0_0000)));
        assert!(legacy_xfrm_rule(&rule(12_063, 0xce80_003f, 0xffc0_003f)));
        assert!(!legacy_xfrm_rule(&rule(11_999, 0xce80_0000, 0xffc0_0000)));
        assert!(!legacy_xfrm_rule(&rule(12_000, 0x4e80_0000, 0xffc0_0000)));
    }

    fn same_host_message(net_id: u32, side: &str, container: &str, generation: u64) -> VxlanSetup {
        VxlanSetup {
            vxlan_id: net_id,
            ns_name: format!("ns_{net_id}_{side}"),
            ns_net: "10.0.0.1/29".into(),
            br_name: format!("br_{net_id}_{side}"),
            br_net: "10.0.0.2/29".into(),
            local_ip: "192.0.2.1".into(),
            remote_ip: "192.0.2.1".into(),
            docker_container: Some(container.into()),
            encryption_key: net_id.to_be_bytes().repeat(8),
            dstport: u32::from(GROUP_PORT),
            group_transport: Some(GroupTransport {
                dedicated_local: false,
                encryption_key: net_id.to_be_bytes().repeat(8),
                peer_container: true,
                generation,
                carrier_id: generation,
            }),
            ..Default::default()
        }
    }

    fn server_ip(net_id: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + net_id * 8 + 1)
    }

    async fn ping(namespace: &str, destination: Ipv4Addr) -> bool {
        tokio::process::Command::new("ip")
            .args([
                "netns",
                "exec",
                namespace,
                "ping",
                "-c",
                "1",
                "-W",
                "1",
                &destination.to_string(),
            ])
            .status()
            .await
            .is_ok_and(|status| status.success())
    }

    async fn netns_ip(namespace: &str, args: &[&str]) -> bool {
        tokio::process::Command::new("ip")
            .args(["netns", "exec", namespace, "ip"])
            .args(args)
            .status()
            .await
            .is_ok_and(|status| status.success())
    }

    async fn route_device(namespace: &str, destination: Ipv4Addr) -> Option<String> {
        let output = tokio::process::Command::new("ip")
            .args([
                "netns",
                "exec",
                namespace,
                "ip",
                "route",
                "get",
                &destination.to_string(),
            ])
            .output()
            .await
            .ok()?;
        output.status.success().then_some(())?;
        let words: Vec<_> = String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        words
            .windows(2)
            .find(|pair| pair[0] == "dev")
            .map(|pair| pair[1].clone())
    }

    fn python(namespace: Option<&str>, script: &str, args: &[String]) -> tokio::process::Command {
        let mut command = if let Some(namespace) = namespace {
            let mut command = tokio::process::Command::new("ip");
            command.args(["netns", "exec", namespace, "python3"]);
            command
        } else {
            tokio::process::Command::new("python3")
        };
        command.arg("-c").arg(script).args(args);
        command
    }

    async fn tcp_listener(namespace: Option<&str>, port: u16) -> tokio::process::Child {
        // The external coordinator may legitimately wait up to 45 seconds.
        let script = "import socket,sys; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',int(sys.argv[1]))); s.listen(1); s.settimeout(60); c,_=s.accept(); d=c.recv(64); c.sendall(d); c.close(); s.close()";
        let mut child = python(namespace, script, &[port.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            let mut command = if let Some(namespace) = namespace {
                let mut command = tokio::process::Command::new("ip");
                command.args(["netns", "exec", namespace, "ss"]);
                command
            } else {
                tokio::process::Command::new("ss")
            };
            let output = command
                .args(["-H", "-ltn", "sport", "=", &format!(":{port}")])
                .output()
                .await
                .unwrap();
            if output.status.success() && !output.stdout.is_empty() {
                return child;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        child.kill().await.unwrap();
        panic!("TCP listener did not start");
    }

    async fn tcp_echo(namespace: Option<&str>, destination: Ipv4Addr, port: u16) -> bool {
        let script = "import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),3); s.sendall(b'policy-tcp'); assert s.recv(64)==b'policy-tcp'; s.close()";
        python(
            namespace,
            script,
            &[destination.to_string(), port.to_string()],
        )
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
    }

    async fn finish_tcp_listener(child: tokio::process::Child) {
        let output =
            tokio::time::timeout(std::time::Duration::from_secs(10), child.wait_with_output())
                .await
                .expect("TCP listener timed out")
                .unwrap();
        assert!(
            output.status.success(),
            "TCP listener failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn cross_host_message(
        net_id: u32,
        side: &str,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        key: u8,
    ) -> VxlanSetup {
        let mut message = same_host_message(
            net_id,
            side,
            &format!("ns_{net_id}_{side}"),
            (1 << 24) + u64::from(net_id),
        );
        message.local_ip = local.to_string();
        message.remote_ip = remote.to_string();
        message.encryption_key = vec![key; 32];
        let transport = message.group_transport.as_mut().unwrap();
        transport.encryption_key = vec![key; 32];
        transport.carrier_id = 42;
        message
    }

    async fn wait_for(path: &str, cache: &BridgeIpCache) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(45);
        while !std::path::Path::new(path).exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "coordinator timeout"
            );
            heartbeat(&[1; 16], cache).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    #[tokio::test]
    #[ignore = "requires coordinated execution on both lab hosts"]
    async fn cross_host_groups_encrypt_isolate_and_retire_independently() {
        let side = std::env::var("NN_POLICY_TEST_SIDE").unwrap();
        let local: Ipv4Addr = std::env::var("NN_POLICY_TEST_LOCAL")
            .unwrap()
            .parse()
            .unwrap();
        let remote: Ipv4Addr = std::env::var("NN_POLICY_TEST_REMOTE")
            .unwrap()
            .parse()
            .unwrap();
        super::super::vxlan_environment::initialize_test()
            .await
            .unwrap();
        let cache = BridgeIpCache::new();
        heartbeat(&[1; 16], &cache).await.unwrap();
        let handle = RtNetLinkHandle::new().unwrap();
        recover(&handle.handle).await.unwrap();
        let probe = std::net::UdpSocket::bind((local, 0)).unwrap();
        let blocked = probe
            .send_to(b"plaintext", (remote, GROUP_PORT))
            .unwrap_err();
        assert_eq!(blocked.kind(), std::io::ErrorKind::PermissionDenied);
        let keys = if side == "s" {
            [0x42, 0x43, 0x44]
        } else {
            [0x42, 0x43, 0x45]
        };
        let mut messages = Vec::new();
        for (net_id, key) in [711, 712, 713].into_iter().zip(keys) {
            let name = format!("ns_{net_id}_{side}");
            let namespace = super::super::endpoint_namespace::create(&name)
                .await
                .unwrap();
            cache.test_namespace(name, namespace);
            let message = cross_host_message(net_id, &side, local, remote, key);
            setup(&message, &handle, &cache).await.unwrap();
            messages.push(message);
        }
        assert_eq!(
            engine(&handle.handle)
                .await
                .unwrap()
                .carriers
                .lock()
                .unwrap()
                .len(),
            1
        );
        assert_ne!(
            messages[0].group_transport.as_ref().unwrap().encryption_key,
            messages[1].group_transport.as_ref().unwrap().encryption_key
        );
        std::fs::write("/tmp/nn-policy-cross-ready", "ok").unwrap();
        wait_for("/tmp/nn-policy-cross-go", &cache).await;

        for net_id in [711, 712, 713] {
            assert!(ready(net_id).await.unwrap());
        }
        let tcp = if side == "s" {
            Some(tcp_listener(Some("ns_712_s"), 24712).await)
        } else {
            None
        };
        std::fs::write("/tmp/nn-policy-cross-activated", "ok").unwrap();
        wait_for("/tmp/nn-policy-cross-traffic-go", &cache).await;
        let peer = |net_id: u32| {
            let offset = if side == "c" { 1u32 } else { 3u32 };
            Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + net_id * 8 + offset)
        };
        assert!(ping(&format!("ns_711_{side}"), peer(711)).await);
        assert!(ping(&format!("ns_712_{side}"), peer(712)).await);
        assert!(!ping(&format!("ns_711_{side}"), peer(712)).await);
        assert!(!ping(&format!("ns_713_{side}"), peer(713)).await);
        if side == "c" {
            assert!(tcp_echo(Some("ns_712_c"), peer(712), 24712).await);
        } else {
            finish_tcp_listener(tcp.unwrap()).await;
        }

        assert!(retire(&format!("ns_711_{side}"), &cache).await.unwrap());
        std::fs::write("/tmp/nn-policy-cross-retired", "ok").unwrap();
        wait_for("/tmp/nn-policy-cross-survivor-go", &cache).await;
        heartbeat(&[1; 16], &cache).await.unwrap();
        assert!(ping(&format!("ns_712_{side}"), peer(712)).await);
        std::fs::write("/tmp/nn-policy-cross-survived", "ok").unwrap();
        wait_for("/tmp/nn-policy-cross-cleanup-go", &cache).await;

        for net_id in [712, 713] {
            assert!(
                retire(&format!("ns_{net_id}_{side}"), &cache)
                    .await
                    .unwrap()
            );
        }
        destroy_all(&handle).await.unwrap();
        for message in messages {
            super::super::endpoint_namespace::remove(&message.ns_name)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "requires root in an isolated network namespace"]
    async fn same_host_groups_redirect_isolate_and_revoke() {
        super::super::vxlan_environment::initialize_test()
            .await
            .unwrap();
        let cache = BridgeIpCache::new();
        heartbeat(&[1; 16], &cache).await.unwrap();
        let handle = RtNetLinkHandle::new().unwrap();
        for name in ["nnpc1", "nnps1", "nnpc2", "nnps2"] {
            let namespace = super::super::endpoint_namespace::create(name)
                .await
                .unwrap();
            cache.test_namespace(name.into(), namespace);
        }
        assert!(netns_ip("nnpc1", &["link", "add", "normal0", "type", "dummy"]).await);
        assert!(netns_ip("nnpc1", &["addr", "add", "192.0.2.2/24", "dev", "normal0"]).await);
        assert!(netns_ip("nnpc1", &["link", "set", "normal0", "up"]).await);
        assert!(netns_ip("nnpc1", &["route", "add", "default", "via", "192.0.2.1"]).await);
        let private_service = Ipv4Addr::new(10, 130, 216, 95);
        assert_eq!(
            route_device("nnpc1", private_service).await.as_deref(),
            Some("normal0")
        );
        for message in [
            same_host_message(701, "c", "nnpc1", 11),
            same_host_message(701, "s", "nnps1", 11),
            same_host_message(768, "c", "nnpc2", 12),
            same_host_message(768, "s", "nnps2", 12),
        ] {
            setup(&message, &handle, &cache).await.unwrap();
        }
        ready(701).await.unwrap();
        ready(768).await.unwrap();

        assert_eq!(
            route_device("nnpc1", private_service).await.as_deref(),
            Some("normal0")
        );
        assert_eq!(
            route_device("nnpc1", server_ip(701)).await.as_deref(),
            Some(APP_NAME)
        );
        assert!(ping("nnpc1", server_ip(701)).await);
        assert!(ping("nnpc2", server_ip(768)).await);
        assert!(!ping("nnpc1", server_ip(768)).await);
        let tcp = tcp_listener(Some("nnps2"), 24768).await;
        assert!(tcp_echo(Some("nnpc2"), server_ip(768), 24768).await);
        finish_tcp_listener(tcp).await;
        let active = engine(&handle.handle).await.unwrap();
        {
            let maps = active.maps.lock().unwrap();
            for (id, generation) in [(701, 11), (768, 12)] {
                let server = u32::from(server_ip(id));
                for direction in [
                    types::wire_id(generation, server + 2),
                    types::wire_id(generation, server),
                ] {
                    assert!(maps.tx.get(&direction, 4).unwrap()[5] > 0);
                    assert!(maps.rx.get(&direction, 4).unwrap()[5] > 0);
                }
            }
        }

        let client_701 = Ipv4Addr::from(u32::from(server_ip(701)) + 2);
        assert_eq!(cache.get(server_ip(701)).as_deref(), Some("nnps1"));
        assert_eq!(cache.get(client_701).as_deref(), Some("nnpc1"));
        // A failed route deletion must leave a retryable edge and its neighbor's shard intact.
        for (side, task) in [("c", "nnpc2"), ("s", "nnps2")] {
            setup(&same_host_message(702, side, task, 14), &handle, &cache)
                .await
                .unwrap();
        }
        ready(702).await.unwrap();
        let (attachment, peer) = {
            let edges = active.edges.lock().unwrap();
            let edge = &edges["ns_701_c"];
            (edge.attachment.clone(), edge.key.peer)
        };
        let routes = attachment.namespace.handle.route();
        routes.del(attachment.route(peer)).execute().await.unwrap();
        assert!(retire("ns_701_c", &cache).await.is_err());
        routes.add(attachment.route(peer)).execute().await.unwrap();
        assert!(retire("ns_701_c", &cache).await.unwrap());
        heartbeat(&[1; 16], &cache).await.unwrap();
        assert!(ping("nnpc2", server_ip(702)).await);
        assert!(retire("ns_702_s", &cache).await.unwrap());
        assert!(cache.get(server_ip(701)).is_none());
        assert!(cache.get(client_701).is_none());
        assert!(!ping("nnpc1", server_ip(701)).await);
        assert_eq!(
            route_device("nnpc1", server_ip(701)).await.as_deref(),
            Some("normal0")
        );
        heartbeat(&[1; 16], &cache).await.unwrap();
        // Reuse this slot with a new group key on only one side. edge authentication
        // must reject the traffic even though the policy and route are ready.
        let client = same_host_message(701, "c", "nnpc1", 13);
        let mut server = same_host_message(701, "s", "nnps1", 13);
        server.group_transport.as_mut().unwrap().encryption_key[0] ^= 1;
        setup(&client, &handle, &cache).await.unwrap();
        setup(&server, &handle, &cache).await.unwrap();
        assert!(ready(701).await.unwrap());
        assert!(!ping("nnpc1", server_ip(701)).await);
        assert!(ping("nnpc2", server_ip(768)).await);
        assert!(get_link_by_name(&handle.handle, "nnp_m1s").await.is_ok());
        assert!(retire("ns_701_s", &cache).await.unwrap());
        let client_768 = Ipv4Addr::from(u32::from(server_ip(768)) + 2);
        heartbeat(&[2; 16], &cache).await.unwrap();
        assert!(cache.get(server_ip(768)).is_none());
        assert!(cache.get(client_768).is_none());
        assert!(!ping("nnpc2", server_ip(768)).await);
        assert!(!retire("ns_768_s", &cache).await.unwrap());
        assert!(get_link_by_name(&handle.handle, "nnp_m1s").await.is_err());
        destroy_all(&handle).await.unwrap();
        for name in ["nnpc1", "nnps1", "nnpc2", "nnps2"] {
            super::super::endpoint_namespace::remove(name)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "requires root in an isolated network namespace"]
    async fn same_host_root_attachment_redirects() {
        super::super::vxlan_environment::initialize_test()
            .await
            .unwrap();
        let cache = BridgeIpCache::new();
        heartbeat(&[1; 16], &cache).await.unwrap();
        let handle = RtNetLinkHandle::new().unwrap();
        let mut client = same_host_message(703, "c", "unused", 13);
        let mut server = same_host_message(703, "s", "unused", 13);
        client.docker_container = None;
        server.docker_container = None;
        client.group_transport.as_mut().unwrap().peer_container = false;
        server.group_transport.as_mut().unwrap().peer_container = false;
        setup(&client, &handle, &cache).await.unwrap();
        setup(&server, &handle, &cache).await.unwrap();
        assert!(ready(703).await.unwrap());
        let destination = Ipv4Addr::from(u32::from(server_ip(703)) + 1);

        assert!(
            tokio::process::Command::new("ping")
                .args(["-c", "1", "-W", "1", &destination.to_string()])
                .status()
                .await
                .unwrap()
                .success()
        );
        let tcp = tcp_listener(None, 24703).await;
        assert!(tcp_echo(None, destination, 24703).await);
        finish_tcp_listener(tcp).await;

        assert!(retire("ns_703_c", &cache).await.unwrap());
        assert!(!tcp_echo(None, destination, 24703).await);
        destroy_all(&handle).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires root in an isolated network namespace"]
    async fn kernel_programs_attachments_and_scoped_recovery() {
        super::super::vxlan_environment::initialize_test()
            .await
            .unwrap();
        assert!(
            tokio::process::Command::new("iptables")
                .args(["-I", "OUTPUT", "2", "-j", "ACCEPT"])
                .status()
                .await
                .unwrap()
                .success()
        );
        super::super::vxlan_environment::initialize_test()
            .await
            .unwrap();
        let rules = tokio::process::Command::new("iptables")
            .args(["-S", "OUTPUT"])
            .output()
            .await
            .unwrap();
        let rules = String::from_utf8(rules.stdout).unwrap();
        assert!(rules.lines().any(|line| {
            line.contains("nullnet-edge-ciphertext") && line.contains("--dport 4791 ")
        }));
        let handle = RtNetLinkHandle::new().unwrap();
        handle
            .handle
            .link()
            .add(rtnetlink::LinkDummy::new("keep_me").build())
            .execute()
            .await
            .unwrap();
        let external = get_link_by_name(&handle.handle, "keep_me")
            .await
            .unwrap()
            .header
            .index;
        let occupied = GROUP + 2;
        PolicyBlocks::bind(external, occupied, None).await.unwrap();
        let engine = engine(&handle.handle).await.unwrap();
        assert_ne!(engine.blocks.outgoing, occupied);
        assert_ne!(engine.blocks.incoming, occupied);
        let transport = engine.carrier(&handle.handle, 1, 192).await.unwrap();
        let other_transport = engine.carrier(&handle.handle, 2, 193).await.unwrap();
        assert_ne!(transport, 0);
        assert_ne!(transport, other_transport);
        let cache = BridgeIpCache::new();
        let link_local_route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::new(169, 254, 0, 0), 16)
            .output_interface(1)
            .table_id(10001)
            .build();
        handle
            .handle
            .route()
            .add(link_local_route.clone())
            .execute()
            .await
            .unwrap();
        assert!(
            attachment(&handle.handle, &cache, None, &engine, None)
                .await
                .err()
                .expect("link-local space is occupied")
                .contains("no unused link-local /30")
        );
        assert!(get_link_by_name(&handle.handle, APP_NAME).await.is_err());
        handle
            .handle
            .route()
            .del(link_local_route)
            .execute()
            .await
            .unwrap();
        let conflict = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::from(types::GATEWAY_IP), 32)
            .output_interface(1)
            .table_id(10001)
            .build();
        handle
            .handle
            .route()
            .add(conflict.clone())
            .execute()
            .await
            .unwrap();
        let first = attachment(&handle.handle, &cache, None, &engine, None)
            .await
            .unwrap();
        assert_eq!(first.app_ip, APP_IP + 4);
        assert_eq!(first.gateway, Some(types::GATEWAY_IP + 4));
        handle.handle.route().del(conflict).execute().await.unwrap();
        let second = attachment(&handle.handle, &cache, None, &engine, None)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        heartbeat(&[1; 16], &cache).await.unwrap();
        assert!(engine.maps.lock().unwrap().deadline.get(&0, 0).unwrap() > clock());
        disable().await.unwrap();
        assert_eq!(engine.maps.lock().unwrap().deadline.get(&0, 0).unwrap(), 0);
        let key = OutKey {
            interface: first.outer,
            peer: 0x0a00_0601,
        };
        let rule = Rule {
            local: 0x0a00_0604,
            ..Default::default()
        };
        let page = types::shard(rule.local);
        let users = engine.pages.lock(page).await;
        *engine.pages.change(page, users, true).await.unwrap() = 1;
        engine.edges.lock().unwrap().insert(
            "ns_192_c".into(),
            GroupEdge {
                dedicated_wire: None,
                key,
                rule,
                attachment: first,
                local: false,
                carrier_id: 1,
                vni: 192,
            },
        );
        engine
            .maps
            .lock()
            .unwrap()
            .incoming
            .insert(&rule.local, &rule, 1)
            .unwrap();
        assert!(retire("ns_192_c", &cache).await.unwrap());
        assert!(!retire("ns_192_c", &cache).await.unwrap());
        assert!(get_link_by_name(&handle.handle, "nnp_g1").await.is_err());
        assert!(get_link_by_name(&handle.handle, "nnp_g2").await.is_ok());
        retire_idle_host().await.unwrap();
        assert!(get_link_by_name(&handle.handle, APP_NAME).await.is_ok());
        drop(second);
        retire_idle_host().await.unwrap();
        assert!(get_link_by_name(&handle.handle, APP_NAME).await.is_err());
        destroy_all(&handle).await.unwrap();
        assert!(get_link_by_name(&handle.handle, "keep_me").await.is_ok());
        assert!(get_link_by_name(&handle.handle, "nnp_g1").await.is_err());
        assert!(get_link_by_name(&handle.handle, APP_NAME).await.is_err());
    }
}
