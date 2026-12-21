//! Egress routing in the host and pinned task network namespaces.
use super::egress::internal_networks;
use super::netlink::get_link_by_name;
use futures::TryStreamExt;
use ipnetwork::Ipv4Network;
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteType,
};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use rtnetlink::{Handle, IpVersion, RouteMessageBuilder, RuleAddRequest};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr};

const TABLE_OFFSET: u32 = 10_000;
const PRIORITY: u32 = 1_000;
const MAIN: u32 = RouteHeader::RT_TABLE_MAIN as u32;
const PROTOCOL: RouteProtocol = RouteProtocol::Other(242);
pub(crate) const TASK_TABLE: u32 = 51441;

// Host rule dumps span multiple messages. An overlapping delete can silently
// shift a rule past the dump cursor, even when each edge has its own socket.
static HOST_ROUTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn rule(handle: &Handle, priority: u32, table: u32) -> RuleAddRequest<Ipv4Addr> {
    let mut add = handle
        .rule()
        .add()
        .v4()
        .action(RuleAction::ToTable)
        .priority(priority)
        .table_id(table);
    let message = add.message_mut();
    if table > u8::MAX as u32 {
        message.header.table = RouteHeader::RT_TABLE_UNSPEC;
    }
    message.attributes.push(RuleAttribute::Protocol(PROTOCOL));
    add
}

async fn rules(handle: &Handle) -> io::Result<Vec<RuleMessage>> {
    handle
        .rule()
        .get(IpVersion::V4)
        .execute()
        .try_collect()
        .await
        .map_err(io::Error::other)
}

async fn default_route(
    handle: &Handle,
    device: &str,
    gateway: Ipv4Addr,
    table: u32,
    onlink: bool,
) -> io::Result<()> {
    let link = get_link_by_name(handle, device)
        .await
        .map_err(|e| io::Error::other(e.to_str().to_owned()))?;
    let route = RouteMessageBuilder::<Ipv4Addr>::new()
        .output_interface(link.header.index)
        .gateway(gateway)
        .table_id(table);
    let route = if onlink {
        route.onlink().protocol(PROTOCOL)
    } else {
        route.protocol(RouteProtocol::Boot)
    };
    handle
        .route()
        .add(route.build())
        .replace()
        .execute()
        .await
        .map_err(io::Error::other)
}

async fn flush_routes(
    handle: &Handle,
    matches: impl Fn(u32, &RouteMessage) -> bool,
) -> io::Result<()> {
    let request = RouteMessageBuilder::<Ipv4Addr>::new().table_id(0).build();
    let mut stream = handle.route().get(request).execute();
    let mut pending = Vec::new();
    while let Some(route) = stream.try_next().await.map_err(io::Error::other)? {
        let table = route
            .attributes
            .iter()
            .find_map(|attr| match attr {
                RouteAttribute::Table(table) => Some(*table),
                _ => None,
            })
            .unwrap_or(u32::from(route.header.table));
        if matches(table, &route) {
            pending.push(route);
        }
    }
    let mut result = Ok(());
    for route in pending {
        let deleted = handle.route().del(route).execute().await;
        result = result.and(deleted.map_err(io::Error::other));
    }
    result
}

pub(crate) async fn task_route(handle: &Handle, device: &str, gateway: Ipv4Addr) -> io::Result<()> {
    default_route(handle, device, gateway, TASK_TABLE, true).await
}

pub(crate) async fn clear_task(handle: &Handle, unicast_only: bool) -> io::Result<()> {
    flush_routes(handle, |table, route| {
        table == TASK_TABLE
            && route.header.protocol == PROTOCOL
            && (!unicast_only || route.header.kind == RouteType::Unicast)
    })
    .await
}

pub(crate) async fn task_rule(handle: &Handle, mark: u32, add: bool) -> io::Result<()> {
    marked_rule(handle, mark, TASK_TABLE, add).await
}

pub(crate) async fn clear_process_routes(handle: &Handle) -> io::Result<()> {
    for rule in rules(handle).await? {
        for attr in &rule.attributes {
            if let RuleAttribute::FwMark(mark) = attr
                && mark & 0xff000000 == 0x2c000000
                && rule.attributes.contains(&RuleAttribute::Table(*mark))
                && rule.attributes.contains(&RuleAttribute::Protocol(PROTOCOL))
                && rule.attributes.contains(&RuleAttribute::Priority(PRIORITY))
            {
                marked_rule(handle, *mark, *mark, false).await?;
            }
        }
    }
    flush_routes(handle, |table, route| {
        table & 0xff000000 == 0x2c000000 && route.header.protocol == PROTOCOL
    })
    .await
}

pub(crate) async fn process_route(
    handle: &Handle,
    mark: u32,
    target: Option<(&str, Ipv4Addr)>,
) -> io::Result<()> {
    if let Some((device, gateway)) = target {
        let install = async {
            marked_rule(handle, mark, mark, true).await?;
            default_route(handle, device, gateway, mark, true).await
        }
        .await;
        if install.is_ok() {
            return Ok(());
        }
        remove_process_route(handle, mark).await?;
        return install;
    }
    remove_process_route(handle, mark).await
}

async fn remove_process_route(handle: &Handle, mark: u32) -> io::Result<()> {
    let rule = marked_rule(handle, mark, mark, false).await;
    let routes = flush_routes(handle, |table, route| {
        table == mark && route.header.protocol == PROTOCOL
    })
    .await;
    rule.and(routes)
}

async fn marked_rule(handle: &Handle, mark: u32, table: u32, add: bool) -> io::Result<()> {
    if add {
        let unreachable = RouteMessageBuilder::<Ipv4Addr>::new()
            .kind(RouteType::Unreachable)
            .priority(32767)
            .table_id(table)
            .protocol(PROTOCOL)
            .build();
        handle
            .route()
            .add(unreachable)
            .replace()
            .execute()
            .await
            .map_err(io::Error::other)?;
    }
    let mut request = rule(handle, PRIORITY, table).fw_mark(mark);
    let expected = request.message_mut();
    let installed = rules(handle).await?.into_iter().find(|r| {
        r.header.action == RuleAction::ToTable
            && r.header.src_len == 0
            && r.header.dst_len == 0
            && r.header.tos == 0
            && r.header.flags.is_empty()
            && expected.attributes.iter().all(|a| r.attributes.contains(a))
            && r.attributes.iter().all(|a| {
                expected.attributes.contains(a)
                    || matches!(
                        a,
                        RuleAttribute::FwMask(u32::MAX)
                            | RuleAttribute::SuppressPrefixLen(u32::MAX)
                    )
            })
    });
    match (add, installed) {
        (true, None) => request.execute().await,
        (false, Some(r)) => handle.rule().del(r).execute().await,
        _ => Ok(()),
    }
    .map_err(io::Error::other)
}

pub(super) async fn install(
    handle: &Handle,
    id: u32,
    source: Ipv4Addr,
    device: &str,
    gateway: Ipv4Addr,
) -> io::Result<()> {
    let _guard = HOST_ROUTING.lock().await;
    let mut existing = BTreeSet::new();
    cleanup(Some((id, source)), Some(&mut existing)).await?;
    for (i, dst) in internal_networks().enumerate() {
        let priority = PRIORITY + i as u32;
        if existing.contains(&priority) {
            continue;
        }
        rule(handle, priority, MAIN)
            .source_prefix(source, 32)
            .destination_prefix(dst.ip(), dst.prefix())
            .execute()
            .await
            .map_err(io::Error::other)?;
    }
    let table = TABLE_OFFSET + id;
    rule(handle, PRIORITY + 15, table)
        .source_prefix(source, 32)
        .execute()
        .await
        .map_err(io::Error::other)?;
    default_route(handle, device, gateway, table, false).await
}

#[derive(Clone, Copy)]
struct Steer {
    source: Ipv4Addr,
    priority: u32,
    table: u32,
    destination: Option<Ipv4Network>,
    legacy: bool,
}

impl Steer {
    fn parse(rule: &RuleMessage) -> Option<Self> {
        let h = &rule.header;
        if h.src_len != 32 || h.action != RuleAction::ToTable || h.tos != 0 || !h.flags.is_empty() {
            return None;
        }
        let mut source = None;
        let mut priority = None;
        let mut table = u32::from(h.table);
        let mut destination = None;
        let mut legacy = true;
        for attr in &rule.attributes {
            match attr {
                RuleAttribute::Source(IpAddr::V4(ip)) => source = Some(*ip),
                RuleAttribute::Destination(IpAddr::V4(ip)) => {
                    destination = Some(Ipv4Network::new(*ip, h.dst_len).ok()?);
                }
                RuleAttribute::Priority(p) => priority = Some(*p),
                RuleAttribute::Table(t) => table = *t,
                RuleAttribute::Protocol(PROTOCOL) => legacy = false,
                RuleAttribute::Protocol(RouteProtocol::Boot | RouteProtocol::Unspec)
                | RuleAttribute::SuppressPrefixLen(u32::MAX) => {}
                _ => return None,
            }
        }
        if (h.dst_len == 0) != destination.is_none() {
            return None;
        }
        Some(Self {
            source: source?,
            priority: priority?,
            table,
            destination,
            legacy,
        })
    }

    fn id(self) -> Option<u32> {
        let id = self.table.checked_sub(TABLE_OFFSET)?;
        if !(101..=2_097_151).contains(&id) || self.destination.is_some() {
            return None;
        }
        let owned = if self.legacy {
            self.priority == PRIORITY + id * 16 + 15 && self.priority < 32_766
        } else {
            self.priority == PRIORITY + 15
        };
        owned.then_some(id)
    }

    fn owned(self, ids: &BTreeSet<(u32, Ipv4Addr)>, edge: Option<(u32, Ipv4Addr)>) -> bool {
        if edge.is_some_and(|(_, source)| source != self.source) {
            return false;
        }
        if let Some(id) = self.id() {
            return edge.is_none_or(|(expected, _)| id == expected);
        }
        let Some(index) = internal_networks().position(|net| self.destination == Some(net)) else {
            return false;
        };
        if self.table != MAIN {
            return false;
        }
        let priority = PRIORITY + index as u32;
        if !self.legacy {
            return self.priority == priority;
        }
        ids.iter().any(|&(id, source)| {
            self.priority == priority + id * 16
                && source == self.source
                && edge.is_none_or(|(expected, _)| id == expected)
        })
    }
}

fn steer_default(table: u32, route: &RouteMessage) -> bool {
    let Some(id) = table.checked_sub(TABLE_OFFSET) else {
        return false;
    };
    if !(101..=2_097_151).contains(&id)
        || route.header.kind != RouteType::Unicast
        || route.header.destination_prefix_length != 0
        || route.header.protocol != RouteProtocol::Boot
    {
        return false;
    }
    let gateway = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + id * 8 + 2);
    route
        .attributes
        .contains(&RouteAttribute::Gateway(RouteAddress::Inet(gateway)))
}

pub(super) async fn remove(edge: Option<(u32, Ipv4Addr)>) -> io::Result<usize> {
    let _guard = HOST_ROUTING.lock().await;
    cleanup(edge, None).await
}

async fn cleanup(
    edge: Option<(u32, Ipv4Addr)>,
    mut reuse: Option<&mut BTreeSet<u32>>,
) -> io::Result<usize> {
    // Concurrent dumps on a shared routing socket can fail with EBUSY.
    let (connection, handle, _) = rtnetlink::new_connection()?;
    tokio::spawn(connection);
    let mut owned = Vec::new();
    let mut legacy = BTreeSet::new();
    let mut shared = false;
    let mut tables = BTreeSet::new();
    if let Some((id, _)) = edge {
        tables.insert(TABLE_OFFSET + id);
    }
    for rule in rules(&handle).await? {
        if let Some(steer) = Steer::parse(&rule) {
            if let Some(id) = steer.id() {
                if edge.is_none() {
                    tables.insert(steer.table);
                }
                if steer.legacy {
                    legacy.insert((id, steer.source));
                } else if edge.is_some_and(|(other, ip)| ip == steer.source && other != id) {
                    shared = true;
                }
            }
            owned.push((steer, rule));
        }
    }
    // Keep cleaning independent rules and tables after the first failure.
    let mut result = Ok(());
    for (steer, rule) in owned {
        if steer.owned(&legacy, edge) {
            // Current bypasses belong to the source IP. Only the catch-all
            // identifies an edge. Keep bypasses until its last user leaves.
            if !steer.legacy && steer.destination.is_some() {
                if let Some(existing) = &mut reuse {
                    existing.insert(steer.priority);
                    continue;
                }
                if shared {
                    continue;
                }
            }
            let deleted = handle.rule().del(rule).execute().await;
            result = result.and(deleted.map_err(io::Error::other));
        }
    }
    if !tables.is_empty() {
        let flushed = flush_routes(&handle, |table, route| {
            tables.contains(&table) && steer_default(table, route)
        })
        .await;
        result = result.and(flushed);
    }
    result.map(|()| tables.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolated(test: impl Future<Output = ()>) {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        for args in [
            &["link", "add", "test0", "type", "dummy"][..],
            &["addr", "add", "10.0.0.1/8", "dev", "test0"],
            &["link", "set", "test0", "up"],
        ] {
            assert!(
                std::process::Command::new("ip")
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_all()
            .build()
            .unwrap()
            .block_on(test);
    }

    async fn add(handle: &Handle, id: u32, source: Ipv4Addr) {
        let gateway = Ipv4Addr::from(0x0a00_0002 + id * 8);
        install(handle, id, source, "test0", gateway).await.unwrap();
    }

    #[test]
    #[ignore = "requires root and network namespaces"]
    fn process_routes_retire_on_failure_removal_and_restart() {
        isolated(async {
            let (connection, handle, _) = rtnetlink::new_connection().unwrap();
            tokio::spawn(connection);
            let before = rules(&handle).await.unwrap();
            let routes = || {
                std::process::Command::new("ip")
                    .args(["-4", "route", "show", "table", "all", "proto", "242"])
                    .output()
                    .unwrap()
                    .stdout
            };
            let mark = 0x2c000001;
            let target = Some(("test0", Ipv4Addr::new(10, 0, 0, 2)));
            process_route(&handle, mark, target).await.unwrap();
            assert_ne!(rules(&handle).await.unwrap(), before);
            assert!(!routes().is_empty());
            process_route(&handle, mark, None).await.unwrap();
            assert_eq!(rules(&handle).await.unwrap(), before);
            assert!(routes().is_empty());
            process_route(&handle, mark, target).await.unwrap();
            clear_process_routes(&handle).await.unwrap();
            assert_eq!(rules(&handle).await.unwrap(), before);
            assert!(routes().is_empty());
            let local = Some(("test0", Ipv4Addr::new(10, 0, 0, 1)));
            assert!(process_route(&handle, mark, local).await.is_err());
            assert_eq!(rules(&handle).await.unwrap(), before);
            assert!(routes().is_empty());
        });
    }

    #[test]
    #[ignore = "requires root and network namespaces"]
    fn concurrent_removals_drain_multipart_rule_list() {
        isolated(async {
            let (connection, handle, _) = rtnetlink::new_connection().unwrap();
            tokio::spawn(connection);
            let before = rules(&handle).await.unwrap();
            for _ in 0..5 {
                let edges = (101..117).map(|id| (id, Ipv4Addr::from(0xac11_0000 + id)));
                for (id, source) in edges.clone() {
                    add(&handle, id, source).await;
                }
                let mut tasks = tokio::task::JoinSet::new();
                for edge in edges {
                    tasks.spawn(remove(Some(edge)));
                }
                while let Some(result) = tasks.join_next().await {
                    result.unwrap().unwrap();
                }
                assert_eq!(rules(&handle).await.unwrap(), before);
            }
        });
    }

    #[test]
    #[ignore = "requires root and network namespaces"]
    fn late_teardown_preserves_replacement_bypasses() {
        isolated(async {
            let (connection, handle, _) = rtnetlink::new_connection().unwrap();
            tokio::spawn(connection);
            let before = rules(&handle).await.unwrap();
            let source = Ipv4Addr::new(172, 17, 0, 3);
            add(&handle, 102, source).await;
            let expected = rules(&handle).await.unwrap();
            assert_eq!(
                expected.len(),
                before.len() + internal_networks().count() + 1
            );
            remove(Some((102, source))).await.unwrap();
            add(&handle, 101, source).await;
            add(&handle, 102, source).await;
            remove(Some((101, source))).await.unwrap();
            assert_eq!(rules(&handle).await.unwrap(), expected);
            remove(Some((102, source))).await.unwrap();
            assert_eq!(rules(&handle).await.unwrap(), before);
        });
    }

    fn example(source: Ipv4Addr, id: u32) -> RuleMessage {
        let mut rule = RuleMessage::default();
        rule.header.src_len = 32;
        rule.header.action = RuleAction::ToTable;
        rule.attributes = vec![
            RuleAttribute::Source(source.into()),
            RuleAttribute::Priority(PRIORITY + 15),
            RuleAttribute::Table(TABLE_OFFSET + id),
            RuleAttribute::Protocol(PROTOCOL),
            RuleAttribute::SuppressPrefixLen(u32::MAX),
        ];
        rule
    }

    #[test]
    fn current_rules_match_the_full_edge_and_source() {
        let source = Ipv4Addr::new(172, 17, 0, 3);
        let id = 2_097_151;
        let mut rule = example(source, id);
        let steer = Steer::parse(&rule).unwrap();
        let legacy = BTreeSet::new();
        assert_eq!(steer.id(), Some(id));
        assert!(steer.owned(&legacy, Some((id, source))));
        assert!(!steer.owned(&legacy, Some((4097, source))));
        assert!(!steer.owned(&legacy, Some((id, Ipv4Addr::LOCALHOST))));
        rule.attributes[3] = RuleAttribute::Protocol(RouteProtocol::Static);
        assert!(Steer::parse(&rule).is_none());
        rule.header.src_len = 24;
        rule.attributes[3] = RuleAttribute::Protocol(PROTOCOL);
        assert!(Steer::parse(&rule).is_none());
    }

    #[test]
    fn legacy_bypass_needs_its_matching_catch_all() {
        let source = Ipv4Addr::new(172, 17, 0, 3);
        let mut rule = example(source, 101);
        rule.attributes[1] = RuleAttribute::Priority(2631);
        rule.attributes[3] = RuleAttribute::Protocol(RouteProtocol::Boot);
        assert_eq!(Steer::parse(&rule).unwrap().id(), Some(101));
        rule.header.dst_len = 8;
        rule.attributes[1] = RuleAttribute::Priority(2617);
        rule.attributes[2] = RuleAttribute::Table(MAIN);
        rule.attributes.push(RuleAttribute::Destination(
            Ipv4Addr::new(10, 0, 0, 0).into(),
        ));
        let bypass = Steer::parse(&rule).unwrap();
        assert!(!bypass.owned(&BTreeSet::new(), None));
        assert!(bypass.owned(&BTreeSet::from([(101, source)]), None));
        rule.attributes[1] = RuleAttribute::Priority(1001);
        rule.attributes[3] = RuleAttribute::Protocol(PROTOCOL);
        let partial = Steer::parse(&rule).unwrap();
        assert!(partial.owned(&BTreeSet::new(), Some((101, source))));
    }

    #[test]
    fn cleanup_preserves_unrelated_routes_in_the_same_table() {
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .protocol(RouteProtocol::Boot)
            .gateway(Ipv4Addr::new(10, 0, 3, 42))
            .build();
        assert!(steer_default(10101, &route));
        assert!(!steer_default(10102, &route));
        let mut foreign = route;
        foreign.header.destination_prefix_length = 24;
        assert!(!steer_default(10101, &foreign));
    }
}
