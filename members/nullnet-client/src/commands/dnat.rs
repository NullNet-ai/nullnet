use super::{endpoint_io, nat, native_netlink, privileged};
use std::io;
use std::net::Ipv4Addr;
use std::process::Command;

pub(super) fn init() -> io::Result<()> {
    // Remove the previous client's private chain on upgrade.
    let rules = Command::new("iptables")
        .args(["-w", "-t", "nat", "-S"])
        .output()?;
    if !rules.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&rules.stderr).into_owned(),
        ));
    }
    let rules = String::from_utf8_lossy(&rules.stdout);
    if rules.lines().any(|line| line == "-N NULLNET_DNAT") {
        let run = |args: &[&str]| -> io::Result<()> {
            let status = privileged(args)?;
            if !status.success() {
                return Err(io::Error::other(format!("remove legacy DNAT: {status}")));
            }
            Ok(())
        };
        if rules
            .lines()
            .any(|line| line == "-A PREROUTING -j NULLNET_DNAT")
        {
            run(&[
                "iptables",
                "-w",
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-j",
                "NULLNET_DNAT",
            ])?;
        }
        run(&["iptables", "-w", "-t", "nat", "-F", "NULLNET_DNAT"])?;
        run(&["iptables", "-w", "-t", "nat", "-X", "NULLNET_DNAT"])?;
    }
    if let Err(e) = endpoint_io::flush_conntrack() {
        eprintln!("[dnat] clear stale conntrack entries: {e}");
    }
    Ok(())
}

pub(crate) async fn install(port: u16, overlay_ip: Ipv4Addr, container_ip: Ipv4Addr) -> bool {
    apply(true, port, overlay_ip, container_ip).await
}

pub(crate) async fn remove(port: u16, overlay_ip: Ipv4Addr, container_ip: Ipv4Addr) -> bool {
    apply(false, port, overlay_ip, container_ip).await
}

async fn apply(add: bool, port: u16, overlay_ip: Ipv4Addr, container_ip: Ipv4Addr) -> bool {
    if let Err(e) = nat::dnat(container_ip, port, overlay_ip, add).await {
        eprintln!("[dnat] update {container_ip} port {port}: {e}");
        return false;
    }
    if let Err(e) =
        native_netlink::blocking(move || endpoint_io::clear_trigger(container_ip, port)).await
    {
        eprintln!("[dnat] clear conntrack for {container_ip} port {port}: {e}");
    }
    true
}
