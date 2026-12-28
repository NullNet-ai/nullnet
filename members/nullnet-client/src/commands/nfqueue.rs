use std::collections::HashSet;
use std::process::Command;

/// ipset name holding the set of trigger ports the NFQUEUE rules match on.
/// The rules in `mangle PREROUTING` use `-m set --match-set <SET> dst`, so
/// adding/removing a port here is enough to start/stop queueing new flows
/// on it — no iptables rule churn.
const SET_NAME: &str = "nullnet_watched_ports";
const QUEUE_NUM: &str = "0";
const PROTOS: [&str; 2] = ["tcp", "udp"];

/// Keep the queue socket open while dedicated edges can transmit.
pub(super) fn segment_overlay() -> std::io::Result<nfq::Queue> {
    use aya::{Ebpf, programs::SocketFilter};
    use std::io;
    const PIN: &str = "/sys/fs/bpf/nullnet-gso-v1";
    const QUEUE: u16 = 244;

    // NFQUEUE segments before checking capacity. A zero-length queue with
    // FAIL_OPEN resumes each segment in-kernel, before TC encryption.
    let mut queue = crate::nfqueue::open_queue()?;
    queue.bind(QUEUE)?;
    queue.set_recv_gso(QUEUE, false)?;
    queue.set_copy_range(QUEUE, 1)?;
    queue.set_queue_max_len(QUEUE, 0)?;
    queue.set_fail_open(QUEUE, true)?;

    crate::device_events::ensure_bpffs()?;
    if !std::path::Path::new(PIN).try_exists()? {
        let mut bpf = Ebpf::load(aya::include_bytes_aligned!(env!("NULLNET_BIN_PATH")))
            .map_err(io::Error::other)?;
        let filter: &mut SocketFilter = bpf
            .program_mut("nullnet_gso")
            .ok_or_else(|| io::Error::other("Missing GSO filter"))?
            .try_into()
            .map_err(io::Error::other)?;
        filter.load().map_err(io::Error::other)?;
        filter.pin(PIN).map_err(io::Error::other)?;
    }
    super::ensure_iptables_rule(
        "mangle",
        "-A",
        &[
            "POSTROUTING",
            "-m",
            "devgroup",
            "--dst-group",
            super::DEDICATED,
            "-m",
            "bpf",
            "--object-pinned",
            PIN,
            "-j",
            "NFQUEUE",
            "--queue-num",
            &QUEUE.to_string(),
            "--queue-bypass",
        ],
    )?;
    Ok(queue)
}

// Called only inside the netfilter preflight's private network namespace.
pub(super) fn check_segmentation() -> std::io::Result<()> {
    use std::{io, net::UdpSocket, os::fd::AsRawFd, time::Duration};

    if !Command::new("ip")
        .args(["link", "set", "lo", "up", "group", "0x4e000002"])
        .status()?
        .success()
    {
        return Err(io::Error::other("Cannot configure GSO preflight loopback"));
    }
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    for (option, value) in [(libc::UDP_GRO, 1i32), (libc::UDP_SEGMENT, 500)] {
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_UDP,
                option,
                std::ptr::from_ref(&value).cast(),
                size_of_val(&value) as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    // UDP_GRO keeps a loopback aggregate intact unless netfilter split it.
    let send = || socket.send_to(&[1; 1000], socket.local_addr()?);
    let mut buf = [0; 1000];
    send()?;
    if socket.recv(&mut buf)? != 1000 {
        return Err(io::Error::other(
            "GSO preflight did not produce an aggregate",
        ));
    }
    let _queue = segment_overlay()?;
    send()?;
    for _ in 0..2 {
        if socket.recv(&mut buf)? != 500 {
            return Err(io::Error::other("Kernel did not segment before encryption"));
        }
    }
    Ok(())
}

/// Install the static NFQUEUE plumbing in `mangle PREROUTING`:
///   1. `--ctstate ESTABLISHED,RELATED -j ACCEPT` at the top of the chain so
///      only the first packet of each new flow ever crosses userspace.
///   2. `-p tcp/udp -m set --match-set nullnet_watched_ports dst -j NFQUEUE
///      --queue-num 0 --queue-bypass` for queueing new flows on trigger ports.
///
/// Idempotent: pre-deletes each rule before adding (errors ignored) so
/// repeated init calls don't stack duplicates. The ipset is created if
/// missing and flushed each time so stale ports don't survive a restart.
pub(crate) fn init() {
    // ipset: create if missing, flush so we start with no ports. Both must
    // succeed — without them the iptables rules below match an empty/missing
    // set and queue nothing.
    privileged_must(
        "ipset create",
        &[
            "ipset",
            "create",
            "-exist",
            SET_NAME,
            "bitmap:port",
            "range",
            "0-65535",
        ],
    );
    privileged_must("ipset flush", &["ipset", "flush", SET_NAME]);

    // ESTABLISHED,RELATED bypass at top of mangle PREROUTING. Pre-delete is
    // intentional idempotency — silently ignore its result.
    let _ = privileged_quiet(&[
        "iptables",
        "-t",
        "mangle",
        "-D",
        "PREROUTING",
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ]);
    privileged_must(
        "iptables -I PREROUTING ESTABLISHED bypass",
        &[
            "iptables",
            "-t",
            "mangle",
            "-I",
            "PREROUTING",
            "1",
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ],
    );

    // NFQUEUE rules for tcp + udp. Pre-deletes stay quiet; appends must
    // succeed or new flows on watched ports won't be queued.
    for proto in PROTOS {
        let _ = privileged_quiet(&[
            "iptables",
            "-t",
            "mangle",
            "-D",
            "PREROUTING",
            "-p",
            proto,
            "-m",
            "set",
            "--match-set",
            SET_NAME,
            "dst",
            "-j",
            "NFQUEUE",
            "--queue-num",
            QUEUE_NUM,
            "--queue-bypass",
        ]);
        privileged_must(
            &format!("iptables -A PREROUTING NFQUEUE {proto}"),
            &[
                "iptables",
                "-t",
                "mangle",
                "-A",
                "PREROUTING",
                "-p",
                proto,
                "-m",
                "set",
                "--match-set",
                SET_NAME,
                "dst",
                "-j",
                "NFQUEUE",
                "--queue-num",
                QUEUE_NUM,
                "--queue-bypass",
            ],
        );
    }
}

/// Run a privileged command that must succeed for the NFQUEUE plumbing to be
/// usable, logging any failure. Used for ipset create/flush and iptables
/// add operations; pre-delete idempotency calls bypass this and stay quiet.
fn privileged_must(label: &str, args: &[&str]) {
    match privileged(args) {
        Ok(s) if s.success() => {}
        Ok(s) => eprintln!("[nfqueue] init: {label} exited {s}"),
        Err(e) => eprintln!("[nfqueue] init: {label}: {e}"),
    }
}

/// Apply the diff between two port sets to the ipset. Mirrors the old eBPF
/// observer's `apply_watch_ports_diff` — driven by the services-list refresh
/// loop in `main`.
pub(crate) fn apply_ports_diff(old: &HashSet<u16>, new: &HashSet<u16>) {
    for &port in old {
        if !new.contains(&port) {
            let port_s = port.to_string();
            match privileged(&["ipset", "del", SET_NAME, &port_s]) {
                Ok(s) if s.success() => {}
                Ok(s) => eprintln!("[nfqueue] ipset del {port} exited {s}"),
                Err(e) => eprintln!("[nfqueue] ipset del {port}: {e}"),
            }
        }
    }
    for &port in new {
        if !old.contains(&port) {
            let port_s = port.to_string();
            match privileged(&["ipset", "add", "-exist", SET_NAME, &port_s]) {
                Ok(s) if s.success() => {}
                Ok(s) => eprintln!("[nfqueue] ipset add {port} exited {s}"),
                Err(e) => eprintln!("[nfqueue] ipset add {port}: {e}"),
            }
        }
    }
}

fn privileged(args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    let mut command = Command::new(args[0]);
    #[cfg(not(debug_assertions))]
    command.stdout(std::process::Stdio::null());
    command.args(&args[1..]).status()
}

fn privileged_quiet(args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    Command::new(args[0])
        .args(&args[1..])
        .output()
        .map(|output| output.status)
}
