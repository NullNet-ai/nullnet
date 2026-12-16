use super::{endpoint_io, nat, privileged};
use crate::conntrack::LivenessSets;
use crate::egress_policy::FLUSH_SUPPRESSION;
use crate::triggers::TriggersState;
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

pub(crate) async fn install(
    triggers: &TriggersState,
    sets: &LivenessSets,
    container: &str,
    port: u16,
    vxlan_id: u32,
    overlay_ip: Ipv4Addr,
) -> bool {
    let source = triggers.peek_container_ip(container, port);
    if !apply(true, sets, container, port, overlay_ip, source).await {
        return false;
    }
    // A rejected atomic update leaves the previous owner responsible for teardown.
    triggers.mark_prepared(container, port, vxlan_id, overlay_ip, source);
    true
}

pub(crate) async fn remove(
    sets: &LivenessSets,
    container: &str,
    port: u16,
    overlay_ip: Ipv4Addr,
    source: Ipv4Addr,
) -> bool {
    apply(false, sets, container, port, overlay_ip, source).await
}

async fn apply(
    add: bool,
    sets: &LivenessSets,
    container: &str,
    port: u16,
    overlay_ip: Ipv4Addr,
    source: Ipv4Addr,
) -> bool {
    match nat::dnat(source, port, overlay_ip, add).await {
        Ok(nat::Outcome::Stale) => return true,
        Ok(nat::Outcome::Applied) => {}
        Err(e) => {
            eprintln!("[dnat] update {source} port {port}: {e}");
            return false;
        }
    }
    // Our flush produces DESTROY events even for live connections.
    sets.suppress_trigger(container, port, FLUSH_SUPPRESSION);
    if let Err(e) = endpoint_io::clear_trigger(source, port).await {
        eprintln!("[dnat] clear conntrack for {source} port {port}: {e}");
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::triggers::{TriggerClaim, TriggerState};

    #[tokio::test]
    #[ignore = "requires root, libnftables, conntrack and an isolated network namespace"]
    async fn rejected_replacement_and_stale_teardown_preserve_the_owner() {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        nat::init().await.unwrap();
        let triggers = TriggersState::default();
        let sets = LivenessSets::new();
        let source = Ipv4Addr::new(172, 17, 0, 4);
        let first = Ipv4Addr::new(10, 0, 3, 41);
        let next = Ipv4Addr::new(10, 0, 3, 49);
        let port = 8181;
        let container = "task";
        triggers.claim(container, port, source);
        assert!(install(&triggers, &sets, container, port, 101, first).await);
        assert!(triggers.mark_ready(101));
        assert!(!install(&triggers, &sets, container, port, 102, next).await);
        assert!(matches!(
            triggers.state(container, port),
            TriggerState::Active
        ));
        assert!(triggers.remove_by_vxlan(102).is_none());

        // A new task reusing the source IP can release its failed claim and retry.
        let TriggerClaim::Start(owner) = triggers.claim("replacement", port, source) else {
            panic!("expected a fresh claim");
        };
        assert!(!install(&triggers, &sets, "replacement", port, 103, next).await);
        triggers.forget_pending("replacement", port, &owner);
        assert!(matches!(
            triggers.state("replacement", port),
            TriggerState::Fresh
        ));
        assert_eq!(
            triggers.remove_by_vxlan(101),
            Some((container.into(), port, first, source))
        );
        assert!(remove(&sets, container, port, first, source).await);

        assert!(matches!(
            triggers.claim(container, port, source),
            TriggerClaim::Start(_)
        ));
        assert!(install(&triggers, &sets, container, port, 102, next).await);
        assert!(triggers.mark_ready(102));
        let status = tokio::process::Command::new("conntrack")
            .args([
                "-I",
                "-p",
                "udp",
                "-s",
                &source.to_string(),
                "-d",
                "192.0.2.21",
            ])
            .args(["--sport", "45111", "--dport", &port.to_string()])
            .args([
                "--reply-src",
                &next.to_string(),
                "--reply-dst",
                &source.to_string(),
            ])
            .args([
                "--reply-port-src",
                &port.to_string(),
                "--reply-port-dst",
                "45111",
            ])
            .args(["--timeout", "300"])
            .status()
            .await
            .unwrap();
        assert!(status.success());
        let present = || async {
            endpoint_io::dump_flows()
                .await
                .unwrap()
                .iter()
                .any(|f| f.src_ip == source && f.dst_port == port)
        };
        assert!(present().await);
        assert!(remove(&sets, container, port, first, source).await);
        assert!(present().await);
        assert!(remove(&sets, container, port, next, source).await);
        assert!(!present().await);
    }
}
