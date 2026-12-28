//! Acknowledged addressing, conntrack cleanup and endpoint readiness.
use super::endpoint_namespace::EndpointNamespace;
use super::native_netlink::{CREATE, NESTED, NativeSocket, REQUEST, attr, attrs};
use crate::nfqueue::parse::Flow;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};

pub(super) type EndpointSockets = Arc<Mutex<(EndpointIo, Option<EndpointIo>)>>;

#[derive(Clone)]
pub(super) struct Cleanup {
    pub retirements: Vec<Arc<Retirement>>,
    pub root_names: Vec<String>,
    pub io: EndpointSockets,
    pub namespace: Option<Arc<EndpointNamespace>>,
    pub root_ips: [Ipv4Addr; 2],
    pub container_ip: Ipv4Addr,
}

pub(super) struct Retirement {
    pub io: EndpointSockets,
    pub classifier: Arc<super::endpoint_tc::Ownership>,
    pub retired: Mutex<bool>,
    pub forwarding: u32,
    pub gateway: u32,
    pub inner: Option<u32>,
    pub subnet: ipnetwork::Ipv4Network,
    pub gateway_address: ipnetwork::Ipv4Network,
    pub client_side: bool,
}

pub(super) async fn retire_batch(retirements: Vec<Arc<Retirement>>) -> io::Result<()> {
    super::native_netlink::blocking(move || {
        let mut result = Ok(());
        for r in retirements {
            let mut retired = r.retired.lock().unwrap();
            if *retired {
                continue;
            }
            let mut endpoint_result = r.classifier.revoke();
            let (root, target) = &mut *r.io.lock().unwrap();
            let base = u32::from(r.subnet.ip()) & !7;
            for offset in if r.client_side { [1, 2] } else { [3, 4] } {
                record(
                    &mut endpoint_result,
                    remove_peer_route(
                        &mut root.route,
                        Ipv4Addr::from(base + offset),
                        r.forwarding,
                        r.gateway_address.ip(),
                    ),
                );
            }
            record(
                &mut endpoint_result,
                remove_address(
                    &mut root.route,
                    r.gateway,
                    r.gateway_address.ip(),
                    r.gateway_address.prefix(),
                ),
            );
            if r.forwarding != r.gateway {
                record(
                    &mut endpoint_result,
                    remove_address(&mut root.route, r.forwarding, r.gateway_address.ip(), 32),
                );
            }
            if let (Some(index), Some(target)) = (r.inner, target) {
                record(
                    &mut endpoint_result,
                    remove_address(&mut target.route, index, r.subnet.ip(), r.subnet.prefix()),
                );
            }
            *retired = endpoint_result.is_ok();
            record(&mut result, endpoint_result);
        }
        result
    })
    .await
}

fn record(result: &mut io::Result<()>, next: io::Result<()>) {
    if let Err(error) = next {
        *result = Err(error);
    }
}

fn absent(result: io::Result<Vec<u8>>) -> io::Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENODEV | libc::ENOENT | libc::EADDRNOTAVAIL | libc::ESRCH)
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

pub(super) async fn clear_flows_batch(cleanups: Vec<Cleanup>) -> io::Result<()> {
    super::native_netlink::blocking(move || {
        let mut result = Ok(());
        let root_ips: Vec<_> = cleanups.iter().flat_map(|c| c.root_ips).collect();
        record(
            &mut result,
            cleanups[0].io.lock().unwrap().0.clear_flows(&root_ips),
        );
        let mut namespaces: HashMap<usize, (EndpointSockets, Vec<Ipv4Addr>)> = HashMap::new();
        for cleanup in cleanups {
            if let Some(namespace) = &cleanup.namespace {
                namespaces
                    .entry(Arc::as_ptr(namespace) as usize)
                    .or_insert_with(|| (cleanup.io.clone(), Vec::new()))
                    .1
                    .push(cleanup.container_ip);
            }
        }
        for (io, ips) in namespaces.into_values() {
            record(
                &mut result,
                io.lock().unwrap().1.as_mut().unwrap().clear_flows(&ips),
            );
        }
        result
    })
    .await
}

pub(super) struct EndpointIo {
    pub route: NativeSocket,
    conntrack: NativeSocket,
}

impl EndpointIo {
    pub fn open(namespace: Option<&File>) -> io::Result<Self> {
        let original = File::open("/proc/thread-self/ns/net")?;
        if let Some(namespace) = namespace
            && unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            Ok(Self {
                route: NativeSocket::new(libc::NETLINK_ROUTE as _)?,
                conntrack: conntrack_socket()?,
            })
        })();
        if namespace.is_some()
            && unsafe { libc::setns(original.as_raw_fd(), libc::CLONE_NEWNET) } != 0
        {
            std::process::abort();
        }
        result
    }

    pub fn clear_flows(&mut self, ips: &[Ipv4Addr]) -> io::Result<()> {
        // Filtered DELETE scans the entire host table under a global mutex.
        // Dump once, then delete exact reply tuples with their conntrack IDs.
        let ips: HashSet<[u8; 4]> = ips.iter().map(Ipv4Addr::octets).collect();
        clear_matching(&mut self.conntrack, |entry| flow_deletion(entry, &ips))
    }
}

const IPV4: [u8; 4] = [libc::AF_INET as u8, 0, 0, 0];
const CT_GET: u16 = 257;
const CT_DELETE: u16 = 258;

fn conntrack_socket() -> io::Result<NativeSocket> {
    NativeSocket::new(libc::NETLINK_NETFILTER as _)
}

pub(super) fn flush_conntrack() -> io::Result<()> {
    conntrack_socket()?.request(CT_DELETE, REQUEST, &[0; 4])?;
    Ok(())
}

pub(crate) async fn dump_flows() -> io::Result<Vec<Flow>> {
    super::native_netlink::blocking(|| {
        let mut flows = Vec::new();
        conntrack_socket()?.visit(CT_GET, REQUEST | 0x300, &IPV4, |entry| {
            if let Some(flow) = crate::conntrack::parse_orig_tuple(conntrack_body(entry)?) {
                flows.push(flow);
            }
            Ok(())
        })?;
        Ok(flows)
    })
    .await
}

pub(crate) async fn marked_flows(ns: Arc<EndpointNamespace>) -> io::Result<Vec<(u32, Flow)>> {
    super::native_netlink::blocking(move || {
        let mut flows = Vec::new();
        let mut sockets = EndpointIo::open(Some(&ns.file))?;
        sockets
            .conntrack
            .visit(CT_GET, REQUEST | 0x300, &IPV4, |entry| {
                if let Some(flow) = crate::conntrack::marked_flow(conntrack_body(entry)?) {
                    flows.push(flow);
                }
                Ok(())
            })?;
        Ok(flows)
    })
    .await
}

fn conntrack_body(entry: &[u8]) -> io::Result<&[u8]> {
    entry
        .get(4..)
        .ok_or_else(|| io::Error::other("Truncated conntrack entry"))
}

fn clear_matching(
    socket: &mut NativeSocket,
    select: impl Fn(&[u8]) -> io::Result<Option<Vec<u8>>>,
) -> io::Result<()> {
    for body in matching_entries(socket, select)? {
        delete_entry(socket, &body)?;
    }
    Ok(())
}

fn matching_entries<T>(
    socket: &mut NativeSocket,
    select: impl Fn(&[u8]) -> io::Result<Option<T>>,
) -> io::Result<Vec<T>> {
    let mut deletions = Vec::new();
    socket.visit(CT_GET, REQUEST | 0x300, &IPV4, |entry| {
        if let Some(body) = select(entry)? {
            deletions.push(body);
        }
        Ok(())
    })?;
    Ok(deletions)
}

fn delete_entry(socket: &mut NativeSocket, body: &[u8]) -> io::Result<()> {
    match socket.request(CT_DELETE, REQUEST, body) {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) async fn clear_source(source: Ipv4Addr) -> io::Result<()> {
    clear_flows_in(None, move |body| {
        crate::conntrack::original_source(body) == Some(source)
    })
    .await
}

pub(crate) async fn clear_process_egress(
    ns: Arc<EndpointNamespace>,
    mark: Option<u32>,
) -> io::Result<()> {
    clear_flows_in(Some(ns), move |body| {
        crate::conntrack::marked_flow(body).is_some_and(|(actual, _)| {
            actual & 0xff000000 == 0x2c000000 && mark.is_none_or(|m| m == actual)
        })
    })
    .await
}

async fn clear_flows_in(
    ns: Option<Arc<EndpointNamespace>>,
    select: impl Fn(&[u8]) -> bool + Send + 'static,
) -> io::Result<()> {
    super::native_netlink::blocking(move || {
        let mut socket = match ns {
            Some(ns) => EndpointIo::open(Some(&ns.file))?.conntrack,
            None => conntrack_socket()?,
        };
        clear_matching(&mut socket, |entry| {
            let body = conntrack_body(entry)?;
            if !select(body) {
                return Ok(None);
            }
            deletion(entry, &attrs(body)?).map(Some)
        })
    })
    .await
}

type Trigger = (Ipv4Addr, u16);
type Flush = (Trigger, oneshot::Sender<Result<(), String>>);

pub(super) async fn clear_trigger(source: Ipv4Addr, port: u16) -> Result<(), String> {
    const LIMIT: usize = 256;
    static QUEUE: Mutex<Option<mpsc::Sender<Flush>>> = Mutex::new(None);
    let queue = super::worker_sender(&QUEUE, || {
        let (tx, mut rx) = mpsc::channel::<Flush>(LIMIT);
        tokio::spawn(async move {
            let mut batch = Vec::new();
            let mut socket = None;
            // Only share a dump across NAT updates acknowledged before that dump starts.
            while rx.recv_many(&mut batch, LIMIT).await != 0 {
                let keys = batch.iter().map(|(key, _)| *key).collect();
                let previous = socket.take();
                let result = super::native_netlink::blocking(move || {
                    let mut conntrack = match previous {
                        Some(s) => s,
                        None => conntrack_socket()?,
                    };
                    let entries =
                        matching_entries(&mut conntrack, |entry| trigger_deletion(entry, &keys))?;
                    let failures =
                        delete_triggers(entries, |body| delete_entry(&mut conntrack, body))?;
                    Ok((conntrack, failures))
                })
                .await
                .map(|(s, failures)| {
                    socket = Some(s);
                    failures
                })
                .map_err(|e| e.to_string());
                for (key, reply) in batch.drain(..) {
                    let status = match &result {
                        Ok(failures) => failures.get(&key).map_or(Ok(()), |e| Err(e.clone())),
                        Err(e) => Err(e.clone()),
                    };
                    let _ = reply.send(status);
                }
            }
        });
        tx
    });
    let (reply, result) = oneshot::channel();
    queue
        .send(((source, port), reply))
        .await
        .map_err(|e| e.to_string())?;
    result.await.map_err(|e| e.to_string())?
}

fn trigger_deletion(
    entry: &[u8],
    keys: &HashSet<Trigger>,
) -> io::Result<Option<(Trigger, Vec<u8>)>> {
    let body = conntrack_body(entry)?;
    let Some(flow) = crate::conntrack::parse_orig_tuple(body) else {
        return Ok(None);
    };
    let key = (flow.src_ip, flow.dst_port);
    if keys.contains(&key) || keys.contains(&(Ipv4Addr::UNSPECIFIED, flow.dst_port)) {
        return Ok(Some((key, deletion(entry, &attrs(body)?)?)));
    }
    Ok(None)
}

fn delete_triggers(
    entries: Vec<(Trigger, Vec<u8>)>,
    mut delete: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<HashMap<Trigger, String>> {
    let mut failures = HashMap::new();
    for ((source, port), body) in entries {
        if let Err(e) = delete(&body) {
            // A socket timeout applies to the whole batch. Never wait once per flow.
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                return Err(e);
            }
            failures.insert((source, port), e.to_string());
            failures.insert((Ipv4Addr::UNSPECIFIED, port), e.to_string());
        }
    }
    Ok(failures)
}

fn flow_deletion(entry: &[u8], ips: &HashSet<[u8; 4]>) -> io::Result<Option<Vec<u8>>> {
    let body = conntrack_body(entry)?;
    if entry[0] != 2 {
        return Ok(None);
    }
    let fields = attrs(body)?;
    let mut matches = false;
    for (_, tuple) in fields.iter().filter(|(kind, _)| matches!(kind, 1 | 2)) {
        for (_, addresses) in attrs(tuple)?.into_iter().filter(|(kind, _)| *kind == 1) {
            for (kind, address) in attrs(addresses)? {
                if matches!(kind, 1 | 2) && ips.contains(address) {
                    matches = true;
                }
            }
        }
    }
    if !matches {
        return Ok(None);
    }
    deletion(entry, &fields).map(Some)
}

fn deletion(entry: &[u8], fields: &[(u16, &[u8])]) -> io::Result<Vec<u8>> {
    let field = |kind| {
        fields
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, value)| *value)
            .ok_or_else(|| io::Error::other("Conntrack entry lacks identity"))
    };
    let mut deletion = entry[..4].to_vec();
    deletion.extend(attr(2 | NESTED, field(2)?));
    deletion.extend(attr(12, field(12)?));
    if let Some((_, zone)) = fields.iter().find(|(kind, _)| *kind == 18) {
        deletion.extend(attr(18, zone));
    }
    Ok(deletion)
}

pub(super) fn info(index: u32, up: bool) -> Vec<u8> {
    [
        vec![0; 4],
        index.to_ne_bytes().to_vec(),
        u32::from(up).to_ne_bytes().to_vec(),
        1u32.to_ne_bytes().to_vec(),
    ]
    .concat()
}

pub(super) fn set_up(route: &mut NativeSocket, index: u32) -> io::Result<()> {
    let body = info(index, true);
    route.request(19, REQUEST, &body)?;
    Ok(())
}

pub(super) fn add_address(
    route: &mut NativeSocket,
    index: u32,
    ip: Ipv4Addr,
    prefix: u8,
) -> io::Result<()> {
    route.request(20, CREATE, &address_message(index, ip, prefix))?;
    Ok(())
}

fn address_message(index: u32, ip: Ipv4Addr, prefix: u8) -> Vec<u8> {
    [
        vec![2, prefix, 0, 0],
        index.to_ne_bytes().to_vec(),
        attr(1, &ip.octets()),
        attr(2, &ip.octets()),
    ]
    .concat()
}

fn remove_address(
    route: &mut NativeSocket,
    index: u32,
    ip: Ipv4Addr,
    prefix: u8,
) -> io::Result<()> {
    absent(route.request(21, REQUEST, &address_message(index, ip, prefix)))
}

pub(super) fn synchronize(route: &mut NativeSocket, name: &str, index: u32) -> io::Result<()> {
    let data = route.request(
        18,
        REQUEST,
        &[vec![0; 16], attr(3, format!("{name}\0").as_bytes())].concat(),
    )?;
    if data.get(4..8) != Some(index.to_ne_bytes().as_slice()) {
        return Err(io::Error::other("Fresh interface identity changed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires root, conntrack and an isolated root network namespace"]
    async fn concurrent_triggers_preserve_unmatched_source_port_pairs() {
        let a = "192.0.2.41";
        let b = "192.0.2.42";
        for source in [a, b] {
            for port in ["40501", "40502"] {
                assert!(
                    tokio::process::Command::new("conntrack")
                        .args([
                            "-I",
                            "-p",
                            "udp",
                            "-s",
                            source,
                            "-d",
                            "192.0.2.43",
                            "--sport",
                            "40500",
                            "--dport",
                            port,
                            "--timeout",
                            "300",
                        ])
                        .status()
                        .await
                        .unwrap()
                        .success()
                );
            }
        }
        let (first, second) = tokio::join!(
            clear_trigger(a.parse().unwrap(), 40501),
            clear_trigger(b.parse().unwrap(), 40502),
        );
        first.unwrap();
        second.unwrap();
        let flows = dump_flows().await.unwrap();
        for (ip, port, expected) in [
            (a, 40501, false),
            (a, 40502, true),
            (b, 40501, true),
            (b, 40502, false),
        ] {
            assert_eq!(
                flows
                    .iter()
                    .any(|f| f.src_ip == ip.parse::<Ipv4Addr>().unwrap() && f.dst_port == port),
                expected
            );
        }
        for port in [40501, 40502] {
            clear_trigger(Ipv4Addr::UNSPECIFIED, port).await.unwrap();
        }
        assert!(
            !dump_flows()
                .await
                .unwrap()
                .iter()
                .any(|f| matches!(f.dst_port, 40501 | 40502))
        );
    }

    #[tokio::test]
    #[ignore = "requires root, conntrack and an isolated root network namespace"]
    async fn batched_cleanup_removes_owned_tcp_udp_flows_and_preserves_foreign_flows() {
        use tokio::process::Command;
        let name = "ns_ct_batch";
        let namespace = super::super::endpoint_namespace::create(name)
            .await
            .unwrap();
        for prefix in [Vec::new(), vec!["netns", "exec", name]] {
            for (protocol, source, destination, reply_destination, zone) in [
                ("tcp", "10.252.0.1", "192.0.2.1", "10.252.0.1", "0"),
                ("udp", "192.0.2.2", "10.252.1.1", "192.0.2.2", "0"),
                ("tcp", "172.31.0.2", "192.0.2.3", "10.252.1.1", "79"),
                ("udp", "172.31.0.3", "192.0.2.4", "172.31.0.3", "0"),
            ] {
                let mut command = if prefix.is_empty() {
                    Command::new("conntrack")
                } else {
                    let mut command = Command::new("ip");
                    command.args(&prefix).arg("conntrack");
                    command
                };
                command.args([
                    "-I",
                    "-p",
                    protocol,
                    "--orig-src",
                    source,
                    "--orig-dst",
                    destination,
                    "--sport",
                    "45554",
                    "--dport",
                    "45555",
                    "--reply-src",
                    destination,
                    "--reply-dst",
                    reply_destination,
                    "--reply-port-src",
                    "45555",
                    "--reply-port-dst",
                    "45554",
                    "--timeout",
                    "300",
                    "--zone",
                    zone,
                ]);
                if protocol == "tcp" {
                    command.args(["--state", "ESTABLISHED"]);
                }
                assert!(command.status().await.unwrap().success());
            }
        }
        let mut cleanups = Vec::new();
        for subnet in [0, 1] {
            let ns = namespace.clone();
            let io = super::super::native_netlink::blocking(move || {
                Ok((
                    EndpointIo::open(None)?,
                    Some(EndpointIo::open(Some(&ns.file))?),
                ))
            })
            .await
            .unwrap();
            cleanups.push(Cleanup {
                retirements: Vec::new(),
                root_names: Vec::new(),
                io: Arc::new(Mutex::new(io)),
                namespace: Some(namespace.clone()),
                root_ips: [
                    Ipv4Addr::new(10, 252, subnet, 1),
                    Ipv4Addr::new(10, 252, subnet, 2),
                ],
                container_ip: Ipv4Addr::new(10, 252, subnet, 1),
            });
        }
        clear_flows_batch(cleanups.clone()).await.unwrap();
        clear_flows_batch(cleanups).await.unwrap();
        for prefix in [Vec::new(), vec!["netns", "exec", name]] {
            let mut command = if prefix.is_empty() {
                Command::new("conntrack")
            } else {
                let mut command = Command::new("ip");
                command.args(&prefix).arg("conntrack");
                command
            };
            let output = command.arg("-L").output().await.unwrap();
            assert!(output.status.success());
            let entries = String::from_utf8(output.stdout).unwrap();
            assert_eq!(entries.lines().count(), 1, "{entries}");
            assert!(entries.contains("src=172.31.0.3"));
            assert!(!entries.contains("10.252."));
        }
        super::super::endpoint_namespace::remove(name)
            .await
            .unwrap();
    }

    #[test]
    fn one_failed_delete_does_not_skip_other_triggers() {
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let b = Ipv4Addr::new(192, 0, 2, 2);
        let mut attempted = Vec::new();
        let failures = delete_triggers(
            vec![((a, 80), vec![1]), ((b, 80), vec![2]), ((a, 81), vec![3])],
            |body| {
                attempted.push(body[0]);
                if body[0] == 1 {
                    return Err(io::Error::from_raw_os_error(libc::EINVAL));
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(attempted, [1, 2, 3]);
        assert_eq!(failures.len(), 2);
        assert!(failures.contains_key(&(a, 80)));
        assert!(failures.contains_key(&(Ipv4Addr::UNSPECIFIED, 80)));
    }

    #[test]
    fn socket_timeout_stops_the_batch() {
        let key = (Ipv4Addr::LOCALHOST, 80);
        let mut calls = 0;
        let err = delete_triggers(vec![(key, vec![]), (key, vec![])], |_| {
            calls += 1;
            Err(io::ErrorKind::WouldBlock.into())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(calls, 1);
    }

    #[test]
    fn trigger_cleanup_matches_original_source_protocol_and_destination_port() {
        let owner = Ipv4Addr::new(172, 17, 0, 4);
        let other = Ipv4Addr::new(172, 17, 0, 5);
        let tuple = |source: Ipv4Addr, protocol, port: u16| {
            let ip = [attr(1, &source.octets()), attr(2, &other.octets())].concat();
            let proto = [
                attr(1, &[protocol]),
                attr(2, &1234u16.to_be_bytes()),
                attr(3, &port.to_be_bytes()),
            ]
            .concat();
            [attr(1 | NESTED, &ip), attr(2 | NESTED, &proto)].concat()
        };
        for protocol in [6, 17, 1] {
            let entry = [
                IPV4.to_vec(),
                attr(1 | NESTED, &tuple(owner, protocol, 8932)),
                attr(2 | NESTED, &tuple(other, protocol, 80)),
                attr(12, &123u32.to_be_bytes()),
            ]
            .concat();
            let matches = |ip, port| {
                let keys = HashSet::from([(ip, port), (owner, 80), (other, 8932)]);
                trigger_deletion(&entry, &keys).unwrap().is_some()
            };
            assert_eq!(matches(owner, 8932), protocol != 1);
            assert_eq!(matches(Ipv4Addr::UNSPECIFIED, 8932), protocol != 1);
            assert!(!matches(other, 8932));
            assert!(!matches(owner, 80));
            assert_eq!(crate::conntrack::original_source(&entry[4..]), Some(owner));
        }
    }

    #[test]
    fn flow_cleanup_matches_both_tuples_and_preserves_zone_and_identity() {
        let ips: Vec<Ipv4Addr> = (1..=4).map(|last| Ipv4Addr::new(192, 0, 2, last)).collect();
        let tuple = |a: Ipv4Addr, b: Ipv4Addr| {
            [
                attr(
                    1 | NESTED,
                    &[attr(1, &a.octets()), attr(2, &b.octets())].concat(),
                ),
                attr(2 | NESTED, &attr(1, &[6])),
            ]
            .concat()
        };
        let reply = tuple(ips[2], ips[3]);
        let entry = [
            vec![2, 0, 0, 0],
            attr(1 | NESTED, &tuple(ips[0], ips[1])),
            attr(2 | NESTED, &reply),
            attr(12, &123u32.to_be_bytes()),
            attr(18, &79u16.to_be_bytes()),
        ]
        .concat();
        let expected = [
            vec![2, 0, 0, 0],
            attr(2 | NESTED, &reply),
            attr(12, &123u32.to_be_bytes()),
            attr(18, &79u16.to_be_bytes()),
        ]
        .concat();
        for ip in &ips {
            assert_eq!(
                flow_deletion(&entry, &HashSet::from([ip.octets()])).unwrap(),
                Some(expected.clone())
            );
        }
        assert!(
            flow_deletion(&entry, &HashSet::from([Ipv4Addr::LOCALHOST.octets()]))
                .unwrap()
                .is_none()
        );
    }
}

pub(super) fn peer_route(
    route: &mut NativeSocket,
    destination: Ipv4Addr,
    index: u32,
    source: Ipv4Addr,
) -> io::Result<()> {
    route.request(24, CREATE, &peer_route_message(destination, index, source))?;
    Ok(())
}

fn remove_peer_route(
    route: &mut NativeSocket,
    destination: Ipv4Addr,
    index: u32,
    source: Ipv4Addr,
) -> io::Result<()> {
    absent(route.request(25, REQUEST, &peer_route_message(destination, index, source)))
}

fn peer_route_message(destination: Ipv4Addr, index: u32, source: Ipv4Addr) -> Vec<u8> {
    [
        vec![2, 32, 0, 0, 254, 4, 253, 1, 0, 0, 0, 0],
        attr(1, &destination.octets()),
        attr(4, &index.to_ne_bytes()),
        attr(7, &source.octets()),
    ]
    .concat()
}
