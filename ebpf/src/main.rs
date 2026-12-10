#![no_std]
#![no_main]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

mod device_events;
mod endpoint_tc;
mod policy;

use aya_ebpf::{
    bindings::{TC_ACT_OK, TC_ACT_SHOT},
    macros::{classifier, map},
    maps::{Array, HashMap, LruHashMap},
    programs::TcContext,
};
use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

// Host-NIC default-deny firewall, now **stateful**. Attached as two programs:
// `nullnet_fw_ingress` on TC ingress and `nullnet_fw_egress` on TC egress of the
// host's primary interface. Direction is known (which program ran), so we can
// implement a proper "allow outbound + established returns, restrict inbound"
// posture instead of the old symmetric all-open PROXY_MODE hack.
//
// Structural allowlist (nullnet's own plumbing, both directions — not user policy):
//   - ARP                          (next-hop resolution)
//   - TCP to/from SERVER_IP:PORT   (nullnet control plane / gRPC)
//   - UDP 47890/9999 to/from a peer (nullnet data plane: VXLAN / forward)
//   - ESP (proto 50) to/from a peer: cross-host VXLAN tunnels are wrapped in
//     kernel IPsec/ESP (see nullnet-client's commands/vxlan.rs); ESP is
//     portless like ICMP, so it's scoped to known peers instead of a port check
// Stateful additions:
//   - any packet whose flow is already in the CT map is allowed (established
//     return); every allowed non-ARP packet (re)inserts its canonical 5-tuple,
//     so the reverse direction is permitted and hot flows stay warm in the LRU.
// Configured policy — every host-service allow is explicit:
//   - ALLOW_PORTS: a per-direction, per-proto destination-port allowlist filled
//     from {INGRESS,EGRESS}_ALLOW_{TCP,UDP}_PORTS. e.g. DNS = EGRESS udp 53,
//     a web listener = INGRESS tcp 443, Swarm gossip = INGRESS tcp+udp 7946.
//   - ICMP is portless and always allowed (echo + PMTUD/errors, both directions).
// Role:
//   - EGRESS_GATEWAY node: all *outbound* IPv4 is allowed (it is the sanctioned
//     internet boundary that forwards brokered egress); inbound still obeys the
//     configured allowlist + CT returns.
//   - strict node: both directions obey the configured allowlist + CT returns.

const VXLAN_PORT: u16 = 47890;
const FORWARD_PORT: u16 = 9999;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ESP: u8 = 50;
const PORTS_PER_WORD: u32 = u64::BITS;
const WORDS_PER_CLASS: u32 = (u16::MAX as u32 + 1) / PORTS_PER_WORD;
const ALLOW_PORT_WORDS: u32 = 4 * WORDS_PER_CLASS;

// Allowlist of peer underlay IPs (host-order `u32::from(Ipv4Addr)` keys).
#[map]
static PEERS: HashMap<u32, u8> = HashMap::with_max_entries(4096, 0);

// Complete per-direction, per-proto port bitmap. Each u64 covers 64 ports;
// four classes cover ingress/egress TCP/UDP without a capacity limit.
#[map]
static ALLOW_PORTS: Array<u64> = Array::with_max_entries(ALLOW_PORT_WORDS, 0);

// Connection tracking: canonical 5-tuple -> presence. LRU so it self-bounds;
// hot flows are refreshed on every packet (re-insert) and won't be evicted under
// load. (Value is a marker; a timestamp for idle-TTL GC is a future follow-up.)
#[map]
static CT: LruHashMap<CtKey, u8> = LruHashMap::with_max_entries(262_144, 0);

// Direction-independent flow key: the two (ip, port) endpoints are stored in a
// fixed order so a packet and its reply map to the same entry. Explicit padding,
// always zeroed, so the key bytes are identical across both directions.
#[repr(C)]
#[derive(Clone, Copy)]
struct CtKey {
    ip_a: u32,
    ip_b: u32,
    port_a: u16,
    port_b: u16,
    proto: u8,
    _pad: [u8; 3],
}

// Set from userspace at load time (see members/nullnet-client/src/ebpf).
#[unsafe(no_mangle)]
static SERVER_IP: u32 = 0;
#[unsafe(no_mangle)]
static CONTROL_PORT: u16 = 0;
// Non-zero on the egress-gateway host: enables the stateful boundary posture.
#[unsafe(no_mangle)]
static EGRESS_GATEWAY: u8 = 0;

#[classifier]
pub fn nullnet_fw_ingress(ctx: TcContext) -> i32 {
    try_firewall(&ctx, false).unwrap_or(TC_ACT_SHOT)
}

#[classifier]
pub fn nullnet_fw_egress(ctx: TcContext) -> i32 {
    try_firewall(&ctx, true).unwrap_or(TC_ACT_SHOT)
}

#[inline(always)]
fn ptr_at<T>(ctx: &TcContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[inline(always)]
fn ipv4_header_len(ctx: &TcContext, header: *const Ipv4Hdr) -> Result<usize, ()> {
    let header = unsafe { &*header };
    let ihl = usize::from(header.ihl());
    let total_len = usize::from(header.tot_len());
    if header.version() != 4
        || !(Ipv4Hdr::LEN..=60).contains(&ihl)
        || total_len < ihl
        || ctx.data() + EthHdr::LEN + ihl > ctx.data_end()
    {
        return Err(());
    }
    Ok(ihl)
}

#[inline(always)]
fn is_fragment(header: *const Ipv4Hdr) -> bool {
    let header = unsafe { &*header };
    header.frag_offset() != 0 || header.frag_flags() & 1 != 0
}

#[inline(always)]
fn has_transport_header(header: *const Ipv4Hdr, header_len: usize, len: usize) -> bool {
    usize::from(unsafe { (*header).tot_len() }) >= header_len + len
}

#[inline]
fn is_gateway() -> bool {
    unsafe { core::ptr::read_volatile(&EGRESS_GATEWAY) != 0 }
}

#[inline(always)]
fn try_firewall(ctx: &TcContext, is_egress: bool) -> Result<i32, ()> {
    let eth_header: *const EthHdr = ptr_at(ctx, 0)?;
    let ether_type = unsafe { (*eth_header).ether_type() }.map_err(|_| ())?;

    match ether_type {
        // ARP must pass: without next-hop resolution nothing flows.
        EtherType::Arp => Ok(TC_ACT_OK),
        EtherType::Ipv4 => {
            let ipv4_header: *const Ipv4Hdr = ptr_at(ctx, EthHdr::LEN)?;
            let transport_offset = EthHdr::LEN + ipv4_header_len(ctx, ipv4_header)?;
            let src = u32::from_be_bytes(unsafe { (*ipv4_header).src_addr });
            let dst = u32::from_be_bytes(unsafe { (*ipv4_header).dst_addr });

            let (proto, src_port, dst_port) =
                match unsafe { (*ipv4_header).proto() }.map_err(|_| ())? {
                    IpProto::Tcp => {
                        // TC sees fragments before reassembly; only the first has ports.
                        if is_fragment(ipv4_header)
                            || !has_transport_header(
                                ipv4_header,
                                transport_offset - EthHdr::LEN,
                                TcpHdr::LEN,
                            )
                        {
                            return Ok(TC_ACT_SHOT);
                        }
                        let tcp: *const TcpHdr = ptr_at(ctx, transport_offset)?;
                        (
                            PROTO_TCP,
                            u16::from_be_bytes(unsafe { (*tcp).source }),
                            u16::from_be_bytes(unsafe { (*tcp).dest }),
                        )
                    }
                    IpProto::Udp => {
                        // Reject the first fragment too so policy is deterministic.
                        if is_fragment(ipv4_header)
                            || !has_transport_header(
                                ipv4_header,
                                transport_offset - EthHdr::LEN,
                                UdpHdr::LEN,
                            )
                        {
                            return Ok(TC_ACT_SHOT);
                        }
                        let udp: *const UdpHdr = ptr_at(ctx, transport_offset)?;
                        (
                            PROTO_UDP,
                            u16::from_be_bytes(unsafe { (*udp).src }),
                            u16::from_be_bytes(unsafe { (*udp).dst }),
                        )
                    }
                    // ICMP is portless and always allowed (echo + PMTUD/errors, both
                    // directions). Not CT-tracked. Simpler than gating it for now.
                    IpProto::Icmp => return Ok(TC_ACT_OK),
                    // ESP (cross-host VXLAN IPsec) is portless too, but unlike ICMP
                    // it carries real tunnel data, so it stays peer-scoped rather
                    // than unconditionally allowed — see the PROTO_ESP check below.
                    IpProto::Esp => (PROTO_ESP, 0u16, 0u16),
                    _ => return Ok(TC_ACT_SHOT),
                };

            let key = ct_key(src, dst, src_port, dst_port, proto);
            if proto == PROTO_UDP && dst_port == policy::types::GROUP_PORT {
                let peer = if is_egress { dst } else { src };
                let vx = transport_offset + 8;
                let ip = vx + 8 + 14;
                // Bare UDP on this port must carry ESP. Legacy traffic arrives on the wire as IPsec.
                let flags = ctx.load::<u8>(vx).map_err(|_| ())?;
                let vni = u32::from_be(ctx.load::<u32>(vx + 4).map_err(|_| ())?) >> 8;
                let spi = u32::from_be(ctx.load::<u32>(ip + 20).map_err(|_| ())?);
                let a = u32::from_be(ctx.load::<u32>(ip + 12).map_err(|_| ())?);
                let b = u32::from_be(ctx.load::<u32>(ip + 16).map_err(|_| ())?);
                if !is_peer(peer)
                    || flags & 8 == 0
                    || vni == 0
                    || u16::from_be(ctx.load::<u16>(ip - 2).map_err(|_| ())?) != 0x0800
                    || ctx.load::<u8>(ip).map_err(|_| ())? != 0x45
                    || ctx.load::<u8>(ip + 9).map_err(|_| ())? != PROTO_ESP
                    || (u16::from_be(ctx.load::<u16>(ip + 6).map_err(|_| ())?) & 0x3fff) != 0
                    || a & 0xffc0_0000 != policy::types::ESP_BASE
                    || b & 0xffc0_0000 != policy::types::ESP_BASE
                    || spi & 0xffc0_0000 != 0x4e40_0000
                {
                    return Ok(TC_ACT_SHOT);
                }
                return Ok(TC_ACT_OK);
            }
            if ct_hit(&key) || base_allow(is_egress, proto, src, dst, src_port, dst_port) {
                ct_insert(&key);
                Ok(TC_ACT_OK)
            } else {
                Ok(TC_ACT_SHOT)
            }
        }
        _ => Ok(TC_ACT_SHOT),
    }
}

// Base (stateless) allow decision, scoped by direction and node role.
#[inline(always)]
fn base_allow(
    is_egress: bool,
    proto: u8,
    src: u32,
    dst: u32,
    src_port: u16,
    dst_port: u16,
) -> bool {
    if proto == PROTO_TCP && control_plane(src, dst, src_port, dst_port) {
        return true;
    }
    if proto == PROTO_UDP && data_plane(src, dst, src_port, dst_port) {
        return true;
    }
    if proto == PROTO_ESP && (is_peer(src) || is_peer(dst)) {
        return true;
    }
    // Gateway outbound: it is the internet boundary — allow all, track it.
    if is_gateway() && is_egress {
        return true;
    }
    // Everything else obeys the explicit destination-port allowlist. CT returns
    // were handled by the caller, so this only admits flow-initiating packets.
    is_port_allowed(is_egress, proto, dst_port)
}

// Control plane: TCP where the server endpoint is on the control port, either dir.
#[inline]
fn control_plane(src: u32, dst: u32, src_port: u16, dst_port: u16) -> bool {
    let server = unsafe { core::ptr::read_volatile(&SERVER_IP) };
    let ctrl_port = unsafe { core::ptr::read_volatile(&CONTROL_PORT) };
    (dst == server && dst_port == ctrl_port) || (src == server && src_port == ctrl_port)
}

// Shared data-plane ports are admitted only for known peers.
#[inline]
fn data_plane(src: u32, dst: u32, src_port: u16, dst_port: u16) -> bool {
    let on_fixed_port = dst_port == VXLAN_PORT
        || src_port == VXLAN_PORT
        || dst_port == FORWARD_PORT
        || src_port == FORWARD_PORT;
    on_fixed_port && (is_peer(src) || is_peer(dst))
}

#[inline]
fn is_peer(ip: u32) -> bool {
    unsafe { PEERS.get(&ip) }.is_some()
}

// The bitmap layout must match userspace `allow_word`.
#[inline]
fn is_port_allowed(is_egress: bool, proto: u8, port: u16) -> bool {
    let Some((index, mask)) = allow_word(is_egress, proto, port) else {
        return false;
    };
    match ALLOW_PORTS.get(index) {
        Some(word) => *word & mask != 0,
        None => false,
    }
}

#[inline]
fn allow_word(is_egress: bool, proto: u8, port: u16) -> Option<(u32, u64)> {
    let protocol_class = match proto {
        PROTO_TCP => 0,
        PROTO_UDP => 1,
        _ => return None,
    };
    let class = u32::from(is_egress) * 2 + protocol_class;
    let port = u32::from(port);
    let index = class * WORDS_PER_CLASS + port / PORTS_PER_WORD;
    Some((index, 1u64 << (port % PORTS_PER_WORD)))
}

// Order the two endpoints so both directions of a flow yield the same key.
#[inline]
fn ct_key(src: u32, dst: u32, src_port: u16, dst_port: u16, proto: u8) -> CtKey {
    let (ip_a, port_a, ip_b, port_b) = if (src, src_port) <= (dst, dst_port) {
        (src, src_port, dst, dst_port)
    } else {
        (dst, dst_port, src, src_port)
    };
    CtKey {
        ip_a,
        ip_b,
        port_a,
        port_b,
        proto,
        _pad: [0; 3],
    }
}

#[inline]
fn ct_hit(key: &CtKey) -> bool {
    unsafe { CT.get(key) }.is_some()
}

#[inline]
fn ct_insert(key: &CtKey) {
    let _ = CT.insert(key, &1u8, 0);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
