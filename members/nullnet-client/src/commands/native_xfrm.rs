//! IPsec associations for dedicated endpoints and multiplexed host pairs.
use super::inner_xfrm::CryptoNamespace;
use super::native_netlink::{CREATE, NativeSocket, REQUEST, attr, attrs, blocking};
use super::policy::types::XFRM_IF_ID;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock, Mutex};
use tokio::sync::Mutex as AsyncMutex;

const MARK_PREFIX: u32 = 0x4e80_0000;
const SPI_PREFIX: u32 = 0x4e00_0000;
const POLICY_INDEX_PREFIX: u32 = 0x4e00_0000;
const REPLAY_WINDOW: u32 = 4096;
type Peer = (Ipv4Addr, Ipv4Addr, u16);
type Owners = Arc<AsyncMutex<HashSet<u32>>>;
static PEERS: LazyLock<Mutex<HashMap<Peer, Owners>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static EDGES: LazyLock<Mutex<HashMap<u32, Edge>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

type InnerEdges = HashMap<u32, (Edge, Arc<CryptoNamespace>)>;
static INNER: LazyLock<Mutex<InnerEdges>> = LazyLock::new(Mutex::default);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct XfrmStateSnapshot {
    pub(crate) spi: u32,
    pub(crate) source: Ipv4Addr,
    pub(crate) destination: Ipv4Addr,
    pub(crate) bytes: u64,
    pub(crate) packets: u64,
    pub(crate) sequence: Option<u64>,
    pub(crate) replay_window_errors: u32,
    pub(crate) replay_errors: u32,
    pub(crate) integrity_failed: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct XfrmSnapshot {
    pub(crate) transport_id: u32,
    pub(crate) scope: &'static str,
    pub(crate) owner_count: usize,
    pub(crate) outbound_policy: bool,
    pub(crate) inbound_policy: bool,
    pub(crate) outbound: Result<XfrmStateSnapshot, String>,
    pub(crate) inbound: Result<XfrmStateSnapshot, String>,
}

#[derive(Clone, Copy)]
struct Edge {
    id: u32,
    generation: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    port: u16,
}
impl Edge {
    fn mark(self) -> u32 {
        MARK_PREFIX | self.id
    }
    fn inner(self) -> bool {
        self.port == 0
    }

    fn endpoint(self, ip: Ipv4Addr) -> Ipv4Addr {
        if self.inner() {
            super::policy::types::esp_endpoint(ip.into()).into()
        } else {
            ip
        }
    }
    fn direction(self) -> u32 {
        u32::from(self.local > self.remote)
    }
    fn multiplexed(self) -> bool {
        self.generation != 0
    }
    fn spi(self, direction: u32) -> u32 {
        SPI_PREFIX | (self.id << 1) | direction
    }
    fn policy_index(self) -> u32 {
        if self.generation == 0 {
            0
        } else {
            POLICY_INDEX_PREFIX | (self.id << 3) | 1
        }
    }
    fn policy_priority(self) -> u32 {
        if self.generation == 0 {
            0
        } else {
            u32::MAX - self.generation
        }
    }
    fn owners(self) -> Owners {
        PEERS
            .lock()
            .unwrap()
            .entry((self.local, self.remote, self.port))
            .or_default()
            .clone()
    }
}

fn address(ip: Ipv4Addr) -> Vec<u8> {
    [ip.octets().as_slice(), &[0; 12]].concat()
}

fn transport_owned_by(
    owners: &HashSet<u32>,
    edges: &HashMap<u32, Edge>,
    id: u32,
    except: Option<u32>,
) -> bool {
    owners
        .iter()
        .any(|owner| Some(*owner) != except && edges.get(owner).is_some_and(|edge| edge.id == id))
}

fn selector(source: Ipv4Addr, destination: Ipv4Addr, port: u16, inexact: bool) -> Vec<u8> {
    let mut body = vec![0; 56];
    if !inexact {
        body[..16].copy_from_slice(&address(destination));
        body[16..32].copy_from_slice(&address(source));
    }
    if port != 0 {
        body[32..34].copy_from_slice(&port.to_be_bytes());
        body[34..36].copy_from_slice(&u16::MAX.to_be_bytes());
    }
    body[40..42].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    body[42..45].copy_from_slice(&[
        u8::from(!inexact) * 32,
        u8::from(!inexact) * 32,
        if port == 0 { 0 } else { 17 },
    ]);
    body
}
fn lifetime() -> Vec<u8> {
    [vec![255; 32], vec![0; 32]].concat()
}
fn identity(destination: Ipv4Addr, spi: u32) -> Vec<u8> {
    [
        address(destination),
        spi.to_be_bytes().to_vec(),
        vec![50, 0, 0, 0],
    ]
    .concat()
}
fn mark_attribute(mark: u32) -> Vec<u8> {
    attr(21, &[mark.to_ne_bytes(), u32::MAX.to_ne_bytes()].concat())
}

fn state_message(edge: Edge, direction: u32, key: &[u8; 32], delete: bool) -> (u16, u16, Vec<u8>) {
    let inbound = direction != edge.direction();
    let (source, destination) = if inbound {
        (edge.remote, edge.local)
    } else {
        (edge.local, edge.remote)
    };
    let (source, destination) = (edge.endpoint(source), edge.endpoint(destination));
    let spi = edge.spi(direction);
    if delete {
        let mut body = address(destination);
        body.extend(spi.to_be_bytes());
        body.extend((libc::AF_INET as u16).to_ne_bytes());
        body.extend([50, 0]);
        if edge.inner() {
            body.extend(attr(31, &XFRM_IF_ID.to_ne_bytes()));
        } else if !inbound {
            body.extend(mark_attribute(edge.mark()));
        }
        return (17, REQUEST, body);
    }
    let mut body = vec![0; 224];
    body[56..80].copy_from_slice(&identity(destination, spi));
    body[80..96].copy_from_slice(&address(source));
    body[96..160].copy_from_slice(&lifetime());
    body[208..212].copy_from_slice(&edge.mark().to_ne_bytes());
    body[212..214].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    body[214] = u8::from(edge.inner());
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let derived = Sha256::digest(format!("{hex}{direction}").as_bytes());
    let derived_hex: String = derived.iter().map(|b| format!("{b:02x}")).collect();
    let salt = Sha256::digest(derived_hex.as_bytes());
    let mut algorithm = b"rfc4106(gcm(aes))".to_vec();
    algorithm.resize(64, 0);
    algorithm.extend(288u32.to_ne_bytes());
    algorithm.extend(128u32.to_ne_bytes());
    algorithm.extend_from_slice(&derived);
    algorithm.extend_from_slice(&salt[..4]);
    body.extend(attr(18, &algorithm));
    let words = REPLAY_WINDOW.div_ceil(32);
    let mut replay = vec![0; 24 + words as usize * 4];
    replay[..4].copy_from_slice(&words.to_ne_bytes());
    replay[20..24].copy_from_slice(&REPLAY_WINDOW.to_ne_bytes());
    body.extend(attr(23, &replay));
    if edge.inner() {
        body.extend(attr(31, &XFRM_IF_ID.to_ne_bytes()));
    } else if inbound {
        body.extend(attr(29, &edge.mark().to_ne_bytes()));
        body.extend(attr(30, &u32::MAX.to_ne_bytes()));
    }
    if !edge.inner() && !inbound {
        body.extend(mark_attribute(edge.mark()));
    }
    (16, CREATE, body)
}

fn policy_mark(edge: Edge, inbound: bool) -> Vec<u8> {
    if inbound {
        attr(
            21,
            &[MARK_PREFIX.to_ne_bytes(), 0xffc0_0000u32.to_ne_bytes()].concat(),
        )
    } else {
        mark_attribute(edge.mark())
    }
}

fn policy_message(edge: Edge, inbound: bool, delete: bool) -> (u16, u16, Vec<u8>) {
    policy_direction(edge, u8::from(!inbound), delete)
}

fn policy_direction(edge: Edge, direction: u8, delete: bool) -> (u16, u16, Vec<u8>) {
    let inbound = direction != 1;
    let (source, destination) = if inbound {
        (edge.remote, edge.local)
    } else {
        (edge.local, edge.remote)
    };
    let attributes = if edge.inner() {
        attr(31, &XFRM_IF_ID.to_ne_bytes())
    } else {
        policy_mark(edge, inbound)
    };
    let mut body = selector(source, destination, edge.port, false);
    if delete {
        body.extend(
            if inbound || edge.inner() {
                0
            } else {
                edge.policy_index()
            }
            .to_ne_bytes(),
        );
        body.extend([direction, 0, 0, 0]);
        body.extend(attributes);
        return (20, REQUEST, body);
    }
    body.extend(lifetime());
    body.resize(168, 0);
    if !inbound && !edge.inner() {
        body[152..156].copy_from_slice(&edge.policy_priority().to_ne_bytes());
        body[156..160].copy_from_slice(&edge.policy_index().to_ne_bytes());
    }
    body[160] = direction;
    let mut template = identity(
        edge.endpoint(destination),
        if edge.inner() && inbound {
            edge.spi(1 - edge.direction())
        } else if inbound {
            0
        } else {
            edge.spi(edge.direction())
        },
    );
    template.extend((libc::AF_INET as u16).to_ne_bytes());
    template.extend([0, 0]);
    template.extend(address(edge.endpoint(source)));
    template.extend(
        (if inbound && !edge.inner() {
            0
        } else {
            edge.mark()
        })
        .to_ne_bytes(),
    );
    template.extend([0; 4]);
    template.extend([255; 12]);
    template[48] = u8::from(edge.inner());
    body.extend(attr(5, &template));
    body.extend(attributes);
    (19, CREATE, body)
}

fn policy(socket: &mut NativeSocket, edge: Edge, inbound: bool, delete: bool) -> io::Result<()> {
    let (kind, flags, body) = policy_message(edge, inbound, delete);
    let result = socket.request(kind, flags, &body);
    if delete {
        missing_ok(result)
    } else {
        result.map(drop)
    }
}

fn batch(
    socket: &mut NativeSocket,
    messages: &[(u16, u16, Vec<u8>)],
    delete: bool,
) -> io::Result<()> {
    let requests: Vec<_> = messages
        .iter()
        .map(|(kind, flags, body)| (*kind, *flags, body.as_slice()))
        .collect();
    for result in socket.requests(&requests)? {
        match result {
            Ok(()) => {}
            Err(error)
                if delete && matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(super) fn mark(id: u32) -> u32 {
    MARK_PREFIX | id
}

pub(crate) async fn diagnostic_snapshot(owner: u32) -> Result<XfrmSnapshot, String> {
    let inner = INNER.lock().unwrap().get(&owner).cloned();
    if let Some((edge, ns)) = inner {
        return blocking(move || {
            ns.request(|socket| {
                parse_diagnostic_snapshot(
                    &socket.dump(18, &[0; 24])?,
                    &socket.dump(21, &[0; 64])?,
                    edge,
                    1,
                )
            })
        })
        .await
        .map_err(|e| e.to_string());
    }
    let (edge, owner_count) = {
        let edges = EDGES.lock().unwrap();
        let edge = edges
            .get(&owner)
            .copied()
            .ok_or_else(|| format!("XFRM owner {owner} missing"))?;
        let owner_count = edges
            .values()
            .filter(|candidate| {
                candidate.id == edge.id
                    && candidate.local == edge.local
                    && candidate.remote == edge.remote
                    && candidate.port == edge.port
            })
            .count();
        (edge, owner_count)
    };
    blocking(move || {
        let mut socket = NativeSocket::new(libc::NETLINK_XFRM as _)?;
        let states = socket.dump(18, &[0; 24])?;
        let policies = socket.dump(21, &[0; 64])?;
        parse_diagnostic_snapshot(&states, &policies, edge, owner_count)
    })
    .await
    .map_err(|error| error.to_string())
}

fn parse_diagnostic_snapshot(
    states: &[Vec<u8>],
    policies: &[Vec<u8>],
    edge: Edge,
    owner_count: usize,
) -> io::Result<XfrmSnapshot> {
    let outbound_spi = edge.spi(edge.direction());
    let inbound_spi = edge.spi(1 - edge.direction());
    let mut outbound = None;
    let mut inbound = None;
    for message in states {
        if message.len() < 224 {
            return Err(io::Error::other("truncated XFRM state dump"));
        }
        let destination = parse_ipv4(&message[56..72])?;
        let spi = u32::from_be_bytes(message[72..76].try_into().unwrap());
        let protocol = message[76];
        let source = parse_ipv4(&message[80..96])?;
        let reqid = u32::from_ne_bytes(message[208..212].try_into().unwrap());
        if protocol != 50 || reqid != edge.mark() {
            continue;
        }
        if spi == outbound_spi
            && source == edge.endpoint(edge.local)
            && destination == edge.endpoint(edge.remote)
        {
            outbound = Some(parse_state_snapshot(message, true)?);
        } else if spi == inbound_spi
            && source == edge.endpoint(edge.remote)
            && destination == edge.endpoint(edge.local)
        {
            inbound = Some(parse_state_snapshot(message, false)?);
        }
    }
    Ok(XfrmSnapshot {
        transport_id: edge.id,
        scope: if edge.multiplexed() {
            "group_transport"
        } else if owner_count == 1 {
            "edge"
        } else {
            "shared_transport"
        },
        owner_count,
        outbound_policy: policy_present(policies, edge, false)?,
        inbound_policy: policy_present(policies, edge, true)?,
        outbound: outbound.ok_or_else(|| format!("outbound SA {outbound_spi:#010x} missing")),
        inbound: inbound.ok_or_else(|| format!("inbound SA {inbound_spi:#010x} missing")),
    })
}

fn policy_present(messages: &[Vec<u8>], edge: Edge, inbound: bool) -> io::Result<bool> {
    let (source, destination) = if inbound {
        (edge.remote, edge.local)
    } else {
        (edge.local, edge.remote)
    };
    let expected_selector = selector(source, destination, edge.port, false);
    let expected_mark = if inbound {
        [MARK_PREFIX.to_ne_bytes(), 0xffc0_0000u32.to_ne_bytes()].concat()
    } else {
        [edge.mark().to_ne_bytes(), u32::MAX.to_ne_bytes()].concat()
    };
    for message in messages {
        if message.len() < 168 {
            return Err(io::Error::other("truncated XFRM policy dump"));
        }
        if message[..56] == expected_selector
            && message[160] == u8::from(!inbound)
            && attrs(&message[168..])?.iter().any(|(kind, value)| {
                if edge.inner() {
                    *kind == 31 && *value == XFRM_IF_ID.to_ne_bytes()
                } else {
                    *kind == 21 && *value == expected_mark
                }
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn parse_state_snapshot(message: &[u8], outbound: bool) -> io::Result<XfrmStateSnapshot> {
    let sequence = attrs(&message[224..])?
        .into_iter()
        .find(|(kind, _)| *kind == 23)
        .map(|(_, replay)| {
            if replay.len() < 24 {
                return Err(io::Error::other("truncated XFRM replay state"));
            }
            let low_offset = if outbound { 4 } else { 8 };
            let high_offset = if outbound { 12 } else { 16 };
            let low = u32::from_ne_bytes(replay[low_offset..low_offset + 4].try_into().unwrap());
            let high = u32::from_ne_bytes(replay[high_offset..high_offset + 4].try_into().unwrap());
            Ok((u64::from(high) << 32) | u64::from(low))
        })
        .transpose()?;
    Ok(XfrmStateSnapshot {
        spi: u32::from_be_bytes(message[72..76].try_into().unwrap()),
        source: parse_ipv4(&message[80..96])?,
        destination: parse_ipv4(&message[56..72])?,
        bytes: u64::from_ne_bytes(message[160..168].try_into().unwrap()),
        packets: u64::from_ne_bytes(message[168..176].try_into().unwrap()),
        sequence,
        replay_window_errors: u32::from_ne_bytes(message[192..196].try_into().unwrap()),
        replay_errors: u32::from_ne_bytes(message[196..200].try_into().unwrap()),
        integrity_failed: u32::from_ne_bytes(message[200..204].try_into().unwrap()),
    })
}

fn parse_ipv4(value: &[u8]) -> io::Result<Ipv4Addr> {
    value
        .get(..4)
        .and_then(|value| <[u8; 4]>::try_from(value).ok())
        .map(Ipv4Addr::from)
        .ok_or_else(|| io::Error::other("truncated XFRM IPv4 address"))
}

async fn install_unique(owner: u32, edge: Edge, key: [u8; 32]) -> io::Result<()> {
    let peer = edge.owners();
    let mut owners = peer.lock().await;
    let first_peer = owners.is_empty();
    if first_peer {
        blocking(move || {
            policy(
                &mut NativeSocket::new(libc::NETLINK_XFRM as _)?,
                edge,
                true,
                false,
            )
        })
        .await?;
    }
    EDGES.lock().unwrap().insert(owner, edge);
    owners.insert(owner);
    drop(owners);

    let result = blocking(move || {
        let mut socket = NativeSocket::new(libc::NETLINK_XFRM as _)?;
        batch(
            &mut socket,
            &[
                state_message(edge, edge.direction(), &key, false),
                state_message(edge, 1 - edge.direction(), &key, false),
                policy_message(edge, false, false),
            ],
            false,
        )
    })
    .await;
    if result.is_err() {
        let mut owners = peer.lock().await;
        owners.remove(&owner);
        EDGES.lock().unwrap().remove(&owner);
        if owners.is_empty() {
            let _ = blocking(move || {
                policy(
                    &mut NativeSocket::new(libc::NETLINK_XFRM as _)?,
                    edge,
                    true,
                    true,
                )
            })
            .await;
        }
    }
    result
}

pub(super) async fn install_port(
    owner: u32,
    id: u32,
    generation: u32,
    hosts: (Ipv4Addr, Ipv4Addr),
    key: [u8; 32],
    port: u16,
) -> io::Result<()> {
    let edge = Edge {
        id,
        generation,
        local: hosts.0,
        remote: hosts.1,
        port,
    };
    if edge.multiplexed() {
        return install_unique(owner, edge, key).await;
    }
    let owners = edge.owners();
    let mut owners = owners.lock().await;
    let first_peer = owners.is_empty();
    let first_transport = {
        let edges = EDGES.lock().unwrap();
        !transport_owned_by(&owners, &edges, id, None)
    };
    if first_peer {
        blocking(move || {
            policy(
                &mut NativeSocket::new(libc::NETLINK_XFRM as _)?,
                edge,
                true,
                false,
            )
        })
        .await?;
    }
    let result = if first_transport {
        blocking(move || {
            let mut socket = NativeSocket::new(libc::NETLINK_XFRM as _)?;
            batch(
                &mut socket,
                &[
                    state_message(edge, edge.direction(), &key, false),
                    state_message(edge, 1 - edge.direction(), &key, false),
                    policy_message(edge, false, false),
                ],
                false,
            )
        })
        .await
    } else {
        Ok(())
    };
    if let Err(error) = result {
        if first_peer {
            let _ = blocking(move || {
                policy(
                    &mut NativeSocket::new(libc::NETLINK_XFRM as _)?,
                    edge,
                    true,
                    true,
                )
            })
            .await;
        }
        return Err(error);
    }
    EDGES.lock().unwrap().insert(owner, edge);
    owners.insert(owner);
    Ok(())
}

async fn remove_unique(owner: u32, edge: Edge) -> io::Result<()> {
    let mut first_error = blocking(move || {
        let mut socket = NativeSocket::new(libc::NETLINK_XFRM as _)?;
        Ok(batch(
            &mut socket,
            &[
                policy_message(edge, false, true),
                state_message(edge, edge.direction(), &[0; 32], true),
                state_message(edge, 1 - edge.direction(), &[0; 32], true),
            ],
            true,
        )
        .err())
    })
    .await?;
    let peer = edge.owners();
    let mut owners = peer.lock().await;
    if owners.contains(&owner)
        && owners.len() == 1
        && let Err(error) = blocking(move || {
            policy(
                &mut NativeSocket::new(libc::NETLINK_XFRM as _)?,
                edge,
                true,
                true,
            )
        })
        .await
    {
        first_error.get_or_insert(error);
    }
    if let Some(error) = first_error {
        Err(error)
    } else {
        owners.remove(&owner);
        EDGES.lock().unwrap().remove(&owner);
        Ok(())
    }
}

fn inner_messages(edge: Edge, key: &[u8; 32], remove: bool) -> [(u16, u16, Vec<u8>); 5] {
    [
        state_message(edge, edge.direction(), key, remove),
        state_message(edge, 1 - edge.direction(), key, remove),
        policy_direction(edge, 1, remove),
        policy_direction(edge, 0, remove),
        policy_direction(edge, 2, remove),
    ]
}

pub(super) async fn install_inner(
    id: u32,
    generation: u32,
    ns: Arc<CryptoNamespace>,
    endpoints: (Ipv4Addr, Ipv4Addr),
    key: [u8; 32],
) -> io::Result<()> {
    let edge = Edge {
        id,
        generation,
        local: endpoints.0,
        remote: endpoints.1,
        port: 0,
    };
    // The per-VNI lifecycle serializes this owner. Record it before the batch so the
    // normal rollback can also retire a partially acknowledged installation.
    INNER.lock().unwrap().insert(id, (edge, ns.clone()));
    blocking(move || ns.request(|socket| batch(socket, &inner_messages(edge, &key, false), false)))
        .await
}

pub(super) async fn remove(owner: u32) -> io::Result<()> {
    let inner = INNER.lock().unwrap().get(&owner).cloned();
    if let Some((edge, ns)) = inner {
        blocking(move || {
            ns.request(|socket| batch(socket, &inner_messages(edge, &[0; 32], true), true))
        })
        .await?;
        INNER.lock().unwrap().remove(&owner);
        return Ok(());
    }
    let edge = EDGES.lock().unwrap().get(&owner).copied();
    let Some(edge) = edge else {
        return Ok(());
    };
    if edge.multiplexed() {
        return remove_unique(owner, edge).await;
    }
    let owners = edge.owners();
    let mut owners = owners.lock().await;
    let last_transport = {
        let edges = EDGES.lock().unwrap();
        !transport_owned_by(&owners, &edges, edge.id, Some(owner))
    };
    let mut first_error = if last_transport {
        blocking(move || {
            let mut socket = NativeSocket::new(libc::NETLINK_XFRM as _)?;
            Ok(batch(
                &mut socket,
                &[
                    policy_message(edge, false, true),
                    state_message(edge, edge.direction(), &[0; 32], true),
                    state_message(edge, 1 - edge.direction(), &[0; 32], true),
                ],
                true,
            )
            .err())
        })
        .await?
    } else {
        None
    };
    if owners.contains(&owner)
        && owners.len() == 1
        && let Err(error) = blocking(move || {
            policy(
                &mut NativeSocket::new(libc::NETLINK_XFRM as _)?,
                edge,
                true,
                true,
            )
        })
        .await
    {
        first_error.get_or_insert(error);
    }
    if let Some(error) = first_error {
        Err(error)
    } else {
        owners.remove(&owner);
        EDGES.lock().unwrap().remove(&owner);
        Ok(())
    }
}

fn missing_ok(result: io::Result<Vec<u8>>) -> io::Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_dump(edge: Edge, direction: u32, packets: u64, sequence: u32) -> Vec<u8> {
        let inbound = direction != edge.direction();
        let (source, destination) = if inbound {
            (edge.remote, edge.local)
        } else {
            (edge.local, edge.remote)
        };
        let mut message = vec![0; 224];
        message[56..80].copy_from_slice(&identity(destination, edge.spi(direction)));
        message[80..96].copy_from_slice(&address(source));
        message[160..168].copy_from_slice(&(packets * 100).to_ne_bytes());
        message[168..176].copy_from_slice(&packets.to_ne_bytes());
        message[192..196].copy_from_slice(&1u32.to_ne_bytes());
        message[196..200].copy_from_slice(&2u32.to_ne_bytes());
        message[200..204].copy_from_slice(&3u32.to_ne_bytes());
        message[208..212].copy_from_slice(&edge.mark().to_ne_bytes());
        message[212..214].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        let mut replay = vec![0; 24];
        let offset = if inbound { 8 } else { 4 };
        replay[offset..offset + 4].copy_from_slice(&sequence.to_ne_bytes());
        message.extend(attr(23, &replay));
        message
    }

    fn kinds(body: &[u8], offset: usize) -> Vec<u16> {
        attrs(&body[offset..])
            .unwrap()
            .into_iter()
            .map(|(kind, _)| kind)
            .collect()
    }

    #[test]
    fn both_hosts_derive_the_same_directional_identity() {
        let a = Edge {
            id: 101,
            generation: 7,
            port: 4790,
            local: Ipv4Addr::new(192, 0, 2, 1),
            remote: Ipv4Addr::new(192, 0, 2, 2),
        };
        let b = Edge {
            local: a.remote,
            remote: a.local,
            ..a
        };
        assert_eq!(a.spi(a.direction()), b.spi(1 - b.direction()));
        assert_ne!(a.spi(0), a.spi(1));
        assert_eq!(a.mark(), b.mark());
        assert_eq!(a.policy_index() & 7, 1);
        assert_eq!(a.policy_index() & 0xfe00_0000, POLICY_INDEX_PREFIX);
        assert_eq!(a.policy_priority(), u32::MAX - 7);
        assert_eq!(selector(a.local, a.remote, a.port, false).len(), 56);
        assert_eq!(
            &selector(a.local, a.remote, a.port, false)[32..36],
            &[0x12, 0xb6, 0xff, 0xff]
        );
        assert_eq!(&selector(a.local, a.remote, a.port, true)[42..44], &[0, 0]);
        assert_eq!(Edge { generation: 0, ..a }.policy_index(), 0);
        assert_eq!(Edge { generation: 0, ..a }.policy_priority(), 0);
    }

    #[test]
    fn unique_policy_messages_use_direct_transport_mode() {
        let edge = Edge {
            id: 0x20_002a,
            generation: 9,
            port: 4791,
            local: Ipv4Addr::new(192, 0, 2, 1),
            remote: Ipv4Addr::new(192, 0, 2, 2),
        };
        let (_, _, outbound_state) = state_message(edge, edge.direction(), &[7; 32], false);
        let (_, _, inbound_state) = state_message(edge, 1 - edge.direction(), &[7; 32], false);
        let (_, _, outbound_policy) = policy_message(edge, false, false);

        assert_eq!(outbound_state[214], 0);
        assert_eq!(inbound_state[214], 0);
        assert_eq!(kinds(&outbound_state, 224), vec![18, 23, 21]);
        assert_eq!(kinds(&inbound_state, 224), vec![18, 23, 29, 30]);
        assert_eq!(&outbound_policy[42..44], &[32, 32]);
        assert_eq!(kinds(&outbound_policy, 168), vec![5, 21]);
        assert_ne!(edge.policy_index(), 0);
    }

    #[test]
    fn dedicated_messages_remain_exact_transport_mode_without_shards() {
        let edge = Edge {
            id: 42,
            generation: 0,
            port: 4790,
            local: Ipv4Addr::new(192, 0, 2, 1),
            remote: Ipv4Addr::new(192, 0, 2, 2),
        };
        let (_, _, outbound_state) = state_message(edge, edge.direction(), &[7; 32], false);
        let (_, _, outbound_policy) = policy_message(edge, false, false);

        assert_eq!(outbound_state[214], 0);
        assert_eq!(kinds(&outbound_state, 224), vec![18, 23, 21]);
        assert_eq!(&outbound_policy[42..44], &[32, 32]);
        assert_eq!(kinds(&outbound_policy, 168), vec![5, 21]);
    }

    #[test]
    fn shared_transport_lives_until_its_last_owner() {
        let first = Edge {
            id: 0x10_0000,
            generation: 0,
            port: 47890,
            local: Ipv4Addr::new(192, 0, 2, 1),
            remote: Ipv4Addr::new(192, 0, 2, 2),
        };
        let second = Edge { ..first };
        let mut edges = HashMap::new();
        edges.insert(101, first);
        edges.insert(102, second);
        let owners = HashSet::from([101, 102]);

        assert!(transport_owned_by(&owners, &edges, first.id, None));
        assert!(transport_owned_by(&owners, &edges, first.id, Some(101)));
        assert!(transport_owned_by(&owners, &edges, first.id, Some(102)));
        let last = HashSet::from([102]);
        assert!(!transport_owned_by(&last, &edges, first.id, Some(102)));
    }

    #[test]
    fn parses_directional_diagnostic_counters() {
        let edge = Edge {
            id: 42,
            generation: 0,
            port: 4790,
            local: Ipv4Addr::new(192, 0, 2, 1),
            remote: Ipv4Addr::new(192, 0, 2, 2),
        };
        let outbound = state_dump(edge, edge.direction(), 7, 8);
        let inbound = state_dump(edge, 1 - edge.direction(), 5, 6);
        let (_, _, outbound_policy) = policy_message(edge, false, false);
        let (_, _, inbound_policy) = policy_message(edge, true, false);
        let snapshot = parse_diagnostic_snapshot(
            &[outbound, inbound],
            &[outbound_policy, inbound_policy],
            edge,
            2,
        )
        .unwrap();
        assert_eq!(snapshot.transport_id, 42);
        assert_eq!(snapshot.scope, "shared_transport");
        assert_eq!(snapshot.owner_count, 2);
        assert!(snapshot.outbound_policy);
        assert!(snapshot.inbound_policy);
        assert_eq!(snapshot.outbound.unwrap().packets, 7);
        assert_eq!(snapshot.inbound.unwrap().sequence, Some(6));
    }
}

pub(super) async fn purge() -> io::Result<()> {
    blocking(|| {
        let mut socket = NativeSocket::new(libc::NETLINK_XFRM as _)?;
        let policies = socket.dump(21, &[0; 64])?;
        for message in policies {
            if message.len() < 168 {
                return Err(io::Error::other("truncated XFRM policy dump"));
            }
            let attributes = attrs(&message[168..])?;
            let marked = attributes
                .iter()
                .any(|(kind, value)| *kind == 21 && owned_mark(value));
            let templated = attributes.iter().any(|(kind, value)| {
                *kind == 5
                    && value.as_chunks::<64>().0.iter().any(|template| {
                        template[20] == 50
                            && u32::from_be_bytes(template[16..20].try_into().unwrap())
                                & 0xff80_0000
                                == SPI_PREFIX
                            && u32::from_ne_bytes(template[44..48].try_into().unwrap())
                                & 0xffc0_0000
                                == MARK_PREFIX
                    })
            });
            if !marked && !templated {
                continue;
            }
            let mut body = message[..56].to_vec();
            body.extend_from_slice(&message[156..161]);
            body.extend([0; 3]);
            for (kind, value) in attributes {
                if matches!(kind, 21 | 31) {
                    body.extend(attr(kind, value));
                }
            }
            missing_ok(socket.request(20, REQUEST, &body))?;
        }
        for message in socket.dump(18, &[0; 24])? {
            if message.len() < 224 {
                return Err(io::Error::other("truncated XFRM state dump"));
            }
            let reqid = u32::from_ne_bytes(message[208..212].try_into().unwrap());
            let spi = u32::from_be_bytes(message[72..76].try_into().unwrap());
            if reqid & 0xffc0_0000 != MARK_PREFIX || spi & 0xff80_0000 != SPI_PREFIX {
                continue;
            }
            let mut body = message[56..76].to_vec();
            body.extend_from_slice(&message[212..214]);
            body.extend([50, 0]);
            for (kind, value) in attrs(&message[224..])? {
                if matches!(kind, 21 | 31) {
                    body.extend(attr(kind, value));
                }
            }
            missing_ok(socket.request(17, REQUEST, &body))?;
        }
        Ok(())
    })
    .await
}

fn owned_mark(value: &[u8]) -> bool {
    value.len() == 8
        && u32::from_ne_bytes(value[..4].try_into().unwrap()) & 0xffc0_0000 == MARK_PREFIX
        && matches!(
            u32::from_ne_bytes(value[4..].try_into().unwrap()),
            u32::MAX | 0xffc0_0000
        )
}
