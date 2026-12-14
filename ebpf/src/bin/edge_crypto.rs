//! Authenticated Ethernet frames for Nullnet edge attachments.
#![no_std]
#![no_main]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

#[path = "../policy.rs"]
mod policy;

use aya_ebpf::{
    EbpfContext,
    bindings::{__sk_buff, TC_ACT_OK, TC_ACT_SHOT, bpf_spin_lock},
    btf_maps::HashMap,
    helpers::{bpf_loop, bpf_skb_load_bytes, bpf_skb_store_bytes, bpf_spin_lock, bpf_spin_unlock},
    macros::{btf_map, classifier, map},
    maps::PerCpuArray,
    programs::TcContext,
};
use chacha20::{
    ChaChaCore,
    cipher::{KeyIvInit, StreamCipherCore, consts::U10},
};
use core::{
    mem::{align_of, size_of},
    ptr::addr_of_mut,
};
use poly1305::{
    Poly1305,
    universal_hash::{KeyInit, UniversalHash},
};
use subtle::ConstantTimeEq;

const EDGE_ETHERTYPE: u16 = 0x88b5;
const ETHERNET: usize = 14;
const HEADER: usize = 16;
const BODY: usize = ETHERNET + HEADER;
const TAG: usize = 16;
const MAX_PAYLOAD: usize = ETHERNET + 1500;
const WINDOW: u64 = 4096;

// Install once per edge generation with independent directional traffic keys.
// Recreating a counter or replay window requires fresh key material.
#[repr(C)]
struct Tx {
    key: [u8; 32],
    lock: bpf_spin_lock,
    highest: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Bucket {
    generation: u64,
    bits: u64,
}
#[repr(C)]
struct Rx {
    key: [u8; 32],
    lock: bpf_spin_lock,
    highest: u64,
    buckets: [Bucket; 128],
}
#[btf_map]
static TX: HashMap<u64, Tx, 65536, 1> = HashMap::new();
#[btf_map]
static RX: HashMap<u64, Rx, 65536, 1> = HashMap::new();

#[btf_map]
static POLICY_TX: policy::Shards<u64, Tx> = policy::Shards::new();
#[btf_map]
static POLICY_RX: policy::Shards<u64, Rx> = policy::Shards::new();

// A workload cannot select a different edge by writing an ID in its packet.
#[btf_map]
static TX_BINDINGS: HashMap<u32, u64, 65536, 1> = HashMap::new();
#[repr(C)]
struct Inbound {
    generation: u64,
    carrier: u32,
    pad: u32,
}
#[btf_map]
static RX_BINDINGS: HashMap<Inbound, u32, 65536, 1> = HashMap::new();

#[repr(C)]
struct Scratch {
    body: [u8; 1536],
    stream: [u8; 64],
    core: [u64; size_of::<ChaChaCore<U10>>().div_ceil(8)],
    mac: [u64; size_of::<Poly1305>().div_ceil(8)],
}

const _: () = assert!(align_of::<ChaChaCore<U10>>() <= align_of::<u64>());
const _: () = assert!(align_of::<Poly1305>() <= align_of::<u64>());

#[map]
static SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn read(ctx: &TcContext, offset: usize, dst: *mut u8, len: usize) -> bool {
    unsafe { bpf_skb_load_bytes(ctx.as_ptr().cast(), offset as u32, dst.cast(), len as u32) == 0 }
}

#[inline(never)]
fn keystream(work: &mut Scratch) {
    unsafe { &mut *work.core.as_mut_ptr().cast::<ChaChaCore<U10>>() }
        .write_keystream_block((&mut work.stream).into());
}

#[inline(never)]
fn init_stream(work: &mut Scratch, key: &[u8; 32], header: &[u8; 16]) {
    // The full 64-bit sequence is unique under a directional generation key.
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&header[8..]);
    unsafe {
        work.core
            .as_mut_ptr()
            .cast::<ChaChaCore<U10>>()
            .write(ChaChaCore::new(key.into(), (&nonce).into()));
    }
}

#[inline(never)]
fn init_mac(work: &mut Scratch, header: &[u8; 16]) {
    let ptr = work.mac.as_mut_ptr().cast::<Poly1305>();
    unsafe {
        ptr.write(Poly1305::new(poly1305::Key::from_slice(&work.stream[..32])));
    }
    let mac = unsafe { &mut *ptr };
    mac.update_padded(header);
}

#[inline(never)]
fn hash_block(mac: &mut Poly1305, block: &[u8; 16]) {
    mac.update_padded(block);
}

#[inline(never)]
fn tag(work: &mut Scratch, len: usize) -> Option<[u8; 16]> {
    if len == 0 || len > MAX_PAYLOAD {
        return None;
    }
    work.body.get_mut(len..len + 16)?.fill(0);
    if !blocks(work, len.div_ceil(16), mac_chunk) {
        return None;
    }
    let mac = unsafe { &mut *work.mac.as_mut_ptr().cast::<Poly1305>() };
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(HEADER as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(len as u64).to_le_bytes());
    hash_block(mac, &lengths);
    Some(
        unsafe { work.mac.as_ptr().cast::<Poly1305>().read() }
            .finalize()
            .into(),
    )
}

type BlockCallback = unsafe extern "C" fn(u64, *mut *mut Scratch) -> i64;

#[inline(always)]
fn blocks(work: &mut Scratch, count: usize, callback: BlockCallback) -> bool {
    let mut ptr = work as *mut Scratch;
    unsafe { bpf_loop(count as u32, callback as *mut _, (&raw mut ptr).cast(), 0) == count as i64 }
}

unsafe extern "C" fn mac_chunk(index: u64, ptr: *mut *mut Scratch) -> i64 {
    if index >= MAX_PAYLOAD.div_ceil(16) as u64 {
        return 1;
    }
    let work = unsafe { &mut **ptr };
    let start = index as usize * 16;
    let block = unsafe { &*work.body.as_ptr().add(start).cast::<[u8; 16]>() };
    hash_block(
        unsafe { &mut *work.mac.as_mut_ptr().cast::<Poly1305>() },
        block,
    );
    0
}

unsafe extern "C" fn crypt_chunk(index: u64, ptr: *mut *mut Scratch) -> i64 {
    if index >= 24 {
        return 1;
    }
    let work = unsafe { &mut **ptr };
    keystream(work);
    let start = index as usize * 64;
    let chunk = unsafe { &mut *work.body.as_mut_ptr().add(start).cast::<[u8; 64]>() };
    for (byte, mask) in chunk.iter_mut().zip(&work.stream) {
        *byte ^= mask;
    }
    0
}

#[inline(always)]
fn crypt(work: &mut Scratch, len: usize) -> Option<()> {
    blocks(work, len.div_ceil(64), crypt_chunk).then_some(())
}

#[inline(always)]
unsafe fn admit(rx: *mut Rx, seq: u64) -> bool {
    unsafe {
        let group = seq >> 6;
        let index = (group & 127) as usize;
        let lock = addr_of_mut!((*rx).lock);
        bpf_spin_lock(lock);
        let top = (*rx).highest;
        let mut accepted = false;
        if seq != 0 && top.saturating_sub(seq) < WINDOW {
            // A power-of-two ring also retains the partial word at the window boundary.
            let slot = &mut (*rx).buckets[index];
            let bit = 1u64 << (seq & 63);
            if slot.generation <= group && (slot.generation < group || slot.bits & bit == 0) {
                if slot.generation != group {
                    slot.generation = group;
                    slot.bits = 0;
                }
                slot.bits |= bit;
                (*rx).highest = top.max(seq);
                accepted = true;
            }
        }
        bpf_spin_unlock(lock);
        accepted
    }
}

#[inline(always)]
fn process(ctx: &TcContext, seal: bool) -> Option<i32> {
    let skb = ctx.as_ptr().cast::<__sk_buff>();
    let index = unsafe { (*skb).ifindex };
    let id = if seal {
        unsafe { *TX_BINDINGS.get(&index)? }
    } else {
        wire_id(ctx)?
    };
    let delivery = if seal {
        0
    } else {
        unsafe {
            *RX_BINDINGS.get(&Inbound {
                generation: id,
                carrier: index,
                pad: 0,
            })?
        }
    };
    transform::<false>(ctx, seal, id)?;
    Some(if seal {
        TC_ACT_OK
    } else {
        // Reinject the authenticated L2 header on its assigned delivery device.
        unsafe {
            aya_ebpf::helpers::bpf_redirect(delivery, aya_ebpf::bindings::BPF_F_INGRESS as u64)
                as i32
        }
    })
}

#[inline(always)]
fn wire_id(ctx: &TcContext) -> Option<u64> {
    (u16::from_be(ctx.load::<u16>(12).ok()?) == EDGE_ETHERTYPE).then_some(())?;
    Some(u64::from_be(ctx.load::<u64>(ETHERNET).ok()?))
}

#[inline(always)]
fn transform<const POLICY: bool>(ctx: &TcContext, seal: bool, id: u64) -> Option<()> {
    let (mut header, offset, len) = if seal {
        let proto = u16::from_be(ctx.load::<u16>(12).ok()?);
        if !matches!(proto, 0x0800 | 0x0806)
            || unsafe { (*ctx.as_ptr().cast::<__sk_buff>()).gso_size } != 0
        {
            return None;
        }
        let mut header = [0; HEADER];
        header[..8].copy_from_slice(&id.to_be_bytes());
        (header, 0, ctx.len() as usize)
    } else {
        (
            ctx.load(ETHERNET).ok()?,
            BODY,
            (ctx.len() as usize).checked_sub(BODY + TAG)?,
        )
    };
    if len < ETHERNET {
        return None;
    }
    let len = core::hint::black_box(len);
    if len == 0 || len > MAX_PAYLOAD {
        return None;
    }
    let work = unsafe { &mut *SCRATCH.get_ptr_mut(0)? };
    if !read(ctx, offset, work.body.as_mut_ptr(), len) {
        return None;
    }
    if seal {
        let entry = if POLICY {
            unsafe { POLICY_TX.get_value_ptr_mut(&policy::shard(id as u32), &id) }
        } else {
            TX.get_ptr_mut(&id)
        }?;
        let seq = unsafe {
            let lock = addr_of_mut!((*entry).lock);
            bpf_spin_lock(lock);
            let next = (*entry).highest.checked_add(1);
            if let Some(seq) = next {
                (*entry).highest = seq;
            }
            bpf_spin_unlock(lock);
            next?
        };
        header[8..].copy_from_slice(&seq.to_be_bytes());
        init_stream(work, unsafe { &(*entry).key }, &header);
        keystream(work);
        init_mac(work, &header);
        crypt(work, len)?;
        let expected = tag(work, len)?;
        ctx.change_tail((BODY + len + TAG) as u32, 0).ok()?;
        ctx.store(12, &EDGE_ETHERTYPE.to_be(), 0).ok()?;
        ctx.store(ETHERNET, &header, 0).ok()?;
        ctx.store(BODY + len, &expected, 0).ok()?;
    } else {
        let entry = if POLICY {
            unsafe { POLICY_RX.get_value_ptr_mut(&policy::shard(id as u32), &id) }
        } else {
            RX.get_ptr_mut(&id)
        }?;
        let received: [u8; TAG] = ctx.load(BODY + len).ok()?;
        init_stream(work, unsafe { &(*entry).key }, &header);
        keystream(work);
        init_mac(work, &header);
        let expected = u128::from_ne_bytes(tag(work, len)?);
        let difference = expected ^ u128::from_ne_bytes(received);
        let mismatch = difference as u64 | (difference >> 64) as u64;
        if !bool::from(mismatch.ct_eq(&0)) {
            return None;
        }
        let seq = u64::from_be_bytes(header[8..].try_into().ok()?);
        if !unsafe { admit(entry, seq) } {
            return None;
        }
        crypt(work, len)?;
        ctx.change_tail(len as u32, 0).ok()?;
    }
    let result = unsafe {
        bpf_skb_store_bytes(
            ctx.as_ptr().cast(),
            if seal { BODY as u32 } else { 0 },
            work.body.as_ptr().cast(),
            len as u32,
            0,
        )
    };
    if result != 0 {
        return None;
    }
    Some(())
}

#[classifier]
pub fn edge_seal(ctx: TcContext) -> i32 {
    process(&ctx, true).unwrap_or(TC_ACT_SHOT)
}
#[classifier]
pub fn edge_open(ctx: TcContext) -> i32 {
    process(&ctx, false).unwrap_or(TC_ACT_SHOT)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
