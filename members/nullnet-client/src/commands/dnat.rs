use super::{privileged, privileged_quiet};
use std::net::Ipv4Addr;

const CHAIN: &str = "NULLNET_DNAT";
const HOOK_CHAIN: &str = "PREROUTING";
const PROTOS: [&str; 2] = ["tcp", "udp"];

/// Resets the private DNAT chain and conntrack so a fresh process start
/// inherits no stale state from a previous run. Idempotent.
pub(crate) fn init() {
    // create our chain (no-op if it already exists)
    let _ = privileged_quiet(&["iptables", "-w", "-t", "nat", "-N", CHAIN]);
    // flush any rules left over from a previous run
    let _ = privileged(&["iptables", "-w", "-t", "nat", "-F", CHAIN]);
    // hook the chain from PREROUTING (idempotent via -C check). The OUTPUT
    // hook is gone with the NFQUEUE migration — initiators are always
    // containers entering the host stack via PREROUTING.
    let already = privileged_quiet(&["iptables", "-w", "-t", "nat", "-C", HOOK_CHAIN, "-j", CHAIN])
        .map(|s| s.success())
        .unwrap_or(false);
    if !already {
        let _ = privileged(&["iptables", "-w", "-t", "nat", "-A", HOOK_CHAIN, "-j", CHAIN]);
    }
    // drop any conntrack flows that may have been NAT'd through stale rules
    if let Err(e) = super::endpoint_io::flush_conntrack() {
        eprintln!("[dnat] clear stale conntrack entries: {e}");
    }
}

/// Install a DNAT for `port → overlay_ip:port`. When `container_ip` is a
/// real address, the rule is scoped to that source via `-s` so co-located
/// replicas hit independent chains. `Ipv4Addr::UNSPECIFIED` (0.0.0.0) means
/// "no source filter" — used by legacy callers that don't know the source.
pub(crate) async fn install(port: u16, overlay_ip: Ipv4Addr, container_ip: Ipv4Addr) -> bool {
    apply("-A", port, overlay_ip, container_ip).await
}

pub(crate) async fn remove(port: u16, overlay_ip: Ipv4Addr, container_ip: Ipv4Addr) -> bool {
    apply("-D", port, overlay_ip, container_ip).await
}

async fn apply(
    action: &'static str,
    port: u16,
    overlay_ip: Ipv4Addr,
    container_ip: Ipv4Addr,
) -> bool {
    super::native_netlink::blocking(move || {
        let mut ok = true;
        for proto in PROTOS {
            ok &= run_iptables(action, proto, port, overlay_ip, container_ip);
        }
        if let Err(e) = super::endpoint_io::clear_trigger(container_ip, port) {
            eprintln!("[dnat] clear conntrack for {container_ip} port {port}: {e}");
        }
        Ok(ok)
    })
    .await
    .unwrap_or_else(|e| {
        eprintln!("[dnat] update {container_ip} port {port}: {e}");
        false
    })
}

/// Returns `true` on success (rule applied / deleted).
fn run_iptables(
    action: &str,
    proto: &str,
    port: u16,
    overlay_ip: Ipv4Addr,
    container_ip: Ipv4Addr,
) -> bool {
    let port_s = port.to_string();
    let target = format!("{overlay_ip}:{port}");
    let container_ip_s = container_ip.to_string();
    let mut args: Vec<&str> = vec!["iptables", "-w", "-t", "nat", action, CHAIN, "-p", proto];
    if !container_ip.is_unspecified() {
        args.extend_from_slice(&["-s", &container_ip_s]);
    }
    args.extend_from_slice(&[
        "--dport",
        &port_s,
        "-j",
        "DNAT",
        "--to-destination",
        &target,
    ]);
    let status = if action == "-D" {
        privileged_quiet(&args)
    } else {
        privileged(&args)
    };
    if action == "-D" && !status.as_ref().is_ok_and(std::process::ExitStatus::success) {
        args[4] = "-C";
        if privileged_quiet(&args).is_ok_and(|s| s.code() == Some(1)) {
            return true;
        }
    }
    let src = if container_ip.is_unspecified() {
        "any".to_string()
    } else {
        container_ip_s.clone()
    };
    match status {
        Ok(s) if s.success() => true,
        Ok(s) => {
            eprintln!(
                "[dnat] iptables {action} {CHAIN} {proto}/{port} -s {src} -> {target} exited {s}"
            );
            false
        }
        Err(e) => {
            eprintln!("[dnat] iptables {action} {CHAIN} {proto}/{port} -s {src} -> {target}: {e}");
            false
        }
    }
}
