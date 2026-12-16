//! Egress gateway plumbing (Linux, root-namespace iptables/ip-rule).
//!
//! Cilium egress-gateway model: the gateway **forwards** the service's packets to
//! the internet (SNAT + route), it does not terminate them in a userspace proxy.
//! Two roles, both driven by `VxlanSetup` markers from the server:
//! - **Initiator** (`egress_steer`): source-based policy routing sends a service
//!   container's *external*-bound traffic into the overlay toward the gateway
//!   (destination preserved), SNAT'd to the overlay source so replies return.
//!   Internal (nullnet/private) destinations bypass to the main table so
//!   service-to-service and control-plane traffic are unaffected.
//! - **Gateway** (`egress_intercept`): kernel `ip_forward` + a `MASQUERADE` rule
//!   scoped to the overlay subnet route the decapsulated packets out the real NIC
//!   with only their source rewritten. netfilter conntrack de-SNATs the replies
//!   back over the tunnel. No TPROXY, no `IP_TRANSPARENT` socket, no forward proxy.
//!
//! Source-based routing (not fwmark) is deliberate: it covers NEW *and*
//! ESTABLISHED packets without depending on the shared `mangle PREROUTING`
//! ESTABLISHED-accept rule ordering that the NFQUEUE plumbing installs.

use super::{RtNetLinkHandle, egress_routes, privileged, privileged_quiet};
use ipnetwork::Ipv4Network;
use std::net::Ipv4Addr;
use std::process::Command;

/// Dedicated NFQUEUE for egress-trigger detection (backend triggers use 0).
pub(crate) const QUEUE_NUM: &str = "1";

/// ipset of destinations treated as *internal* (never brokered as egress):
/// nullnet overlay + all private/special ranges + the control server range.
const INTERNAL_SET: &str = "nullnet_internal_dsts";

/// Destination ranges that are NOT external internet. Kept in the ipset and
/// also emitted as per-edge `ip rule ... lookup main` bypasses on the initiator.
pub(crate) const INTERNAL_RANGES: [&str; 9] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// Is `ip` one of [`INTERNAL_RANGES`], i.e. not the external internet?
///
/// Shares the one list with the ipset the NFQUEUE rule matches on, so the
/// userspace reconcile backstop and the kernel cannot disagree about what
/// counts as egress.
pub(crate) fn is_internal_dst(ip: Ipv4Addr) -> bool {
    internal_networks().any(|net| net.contains(ip))
}

pub(super) fn internal_networks() -> impl Iterator<Item = Ipv4Network> {
    static NETWORKS: std::sync::LazyLock<[Ipv4Network; INTERNAL_RANGES.len()]> =
        std::sync::LazyLock::new(|| {
            INTERNAL_RANGES.map(|range| range.parse().expect("invalid internal IPv4 range"))
        });
    NETWORKS.iter().copied()
}

/// Run a rule that must apply; log on failure. Returns success.
fn privileged_ok(label: &str, args: &[&str]) -> bool {
    match privileged(args) {
        Ok(s) if s.success() => true,
        Ok(s) => {
            eprintln!("[egress] {label} exited {s}");
            false
        }
        Err(e) => {
            eprintln!("[egress] {label}: {e}");
            false
        }
    }
}

/// Idempotent per-node setup. Installs the egress-trigger NFQUEUE rule (queue 1)
/// and enables IPv4 forwarding for the gateway role. Both roles' static plumbing
/// is installed on every node; per-edge rules are added on demand. Harmless
/// where unused.
pub(crate) fn init() {
    // internal-destination ipset: create + repopulate.
    privileged_ok(
        "ipset create internal",
        &[
            "ipset",
            "create",
            "-exist",
            INTERNAL_SET,
            "hash:net",
            "family",
            "inet",
        ],
    );
    privileged_ok("ipset flush internal", &["ipset", "flush", INTERNAL_SET]);
    for range in INTERNAL_RANGES {
        privileged_ok(
            "ipset add internal",
            &["ipset", "add", "-exist", INTERNAL_SET, range],
        );
    }

    // NFQUEUE trigger rule: NEW flows to non-internal destinations → queue 1.
    // The listener filters by container (registered services only). --queue-bypass
    // fails open if no listener is attached. Pre-delete for idempotency.
    for proto in ["tcp", "udp"] {
        let rule = [
            "-t",
            "mangle",
            "-p",
            proto,
            "-m",
            "set",
            "!",
            "--match-set",
            INTERNAL_SET,
            "dst",
            "-m",
            "conntrack",
            "--ctstate",
            "NEW",
            "-j",
            "NFQUEUE",
            "--queue-num",
            QUEUE_NUM,
            "--queue-bypass",
        ];
        let mut del = vec!["iptables", "-w", "-D", "PREROUTING"];
        del.extend_from_slice(&rule);
        let _ = privileged_quiet(&del);
        let mut add = vec!["iptables", "-w", "-A", "PREROUTING"];
        add.extend_from_slice(&rule);
        privileged_ok(
            &format!("iptables -A PREROUTING egress NFQUEUE {proto}"),
            &add,
        );
    }

    // Gateway-side forwarding: enable IPv4 forwarding so decapsulated packets
    // can be routed from the overlay bridge out the real NIC. Harmless on
    // non-gateway nodes. Per-edge MASQUERADE is added on demand (see
    // `install_gateway_forward`).
    if let Err(e) = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n") {
        eprintln!("[egress] enable IPv4 forwarding: {e}");
    }
}

/// Initiator side: steer `container_ip`'s external traffic into the overlay
/// toward `proxy_gw` over `br_dev`, SNAT'd to `snat_src`. Idempotent-ish:
/// removes any prior edge with this net id first.
pub(crate) async fn install_steer(
    netlink: &RtNetLinkHandle,
    net_id: u32,
    br_dev: &str,
    proxy_gw: Ipv4Addr,
    snat_src: Ipv4Addr,
    container_ip: Ipv4Addr,
) -> bool {
    if !remove_steer(net_id, br_dev, snat_src, container_ip).await {
        return false;
    }

    if let Err(e) =
        egress_routes::install(&netlink.handle, net_id, container_ip, br_dev, proxy_gw).await
    {
        eprintln!("[egress] steer net {net_id}: {e}");
        remove_steer(net_id, br_dev, snat_src, container_ip).await;
        return false;
    }
    let cip = container_ip.to_string();
    // SNAT the container's traffic leaving the overlay bridge to the overlay
    // source, so the proxy routes replies back through the tunnel.
    let ok = privileged_ok(
        "iptables SNAT egress",
        &[
            "iptables",
            "-w",
            "-t",
            "nat",
            "-A",
            "POSTROUTING",
            "-s",
            &cip,
            "-o",
            br_dev,
            "-j",
            "SNAT",
            "--to-source",
            &snat_src.to_string(),
        ],
    );
    if !ok {
        // Roll back partial installation now; recorded state also lets the
        // eventual teardown retry any cleanup that fails here.
        eprintln!("[egress] steer net {net_id} partial install; rolling back");
        remove_steer(net_id, br_dev, snat_src, container_ip).await;
    }
    ok
}

/// Reverse steering, accepting already-absent rules but reporting cleanup failures.
pub(crate) async fn remove_steer(
    net_id: u32,
    br_dev: &str,
    snat_src: Ipv4Addr,
    container_ip: Ipv4Addr,
) -> bool {
    let cip = container_ip.to_string();
    let mut ok = match egress_routes::remove(Some((net_id, container_ip))).await {
        Ok(_) => true,
        Err(e) => {
            eprintln!("[egress] remove steer net {net_id}: {e}");
            false
        }
    };
    ok &= remove_iptables_rule(&[
        "iptables",
        "-w",
        "-t",
        "nat",
        "-D",
        "POSTROUTING",
        "-s",
        &cip,
        "-o",
        br_dev,
        "-j",
        "SNAT",
        "--to-source",
        &snat_src.to_string(),
    ]);
    ok
}

/// Drop policy-routing state left behind by a previous run.
///
/// `remove_steer` runs per edge on `VxlanTeardown`, but a client that was
/// killed never got one, and the `EgressState` that maps a net id to its
/// bridge/container dies with the process — so the usual reconstruction isn't
/// available. `install_steer` self-heals a net id that happens to be reused,
/// but one that isn't keeps its 16 rules and route table indefinitely.
///
/// Discovery is by shape, so unrelated policy routing is untouched: rule bands
/// come from the tables named in `ip rule`, and SNAT rules from the overlay
/// bridges they leave by.
pub(crate) async fn purge_stale_steers() {
    remove_local_forwards(None);
    let tables = egress_routes::remove(None)
        .await
        .unwrap_or_else(|e| {
            eprintln!("[egress] purge stale steering: {e}");
            0
        });

    let mut snats = 0usize;
    for spec in stale_overlay_snat_rules() {
        let mut args: Vec<&str> = vec!["iptables", "-w", "-t", "nat"];
        args.extend(spec.iter().map(String::as_str));
        if privileged(&args).map(|s| s.success()).unwrap_or(false) {
            snats += 1;
        }
    }

    if tables != 0 || snats != 0 {
        eprintln!("[egress] purge: dropped {tables} stale steer table(s), {snats} SNAT rule(s)");
    }
}

/// `-D`-ready specs for SNAT rules that send a source into one of our overlay
/// bridges. `iptables -S` prints them as `-A POSTROUTING ...`, so flipping the
/// verb yields the matching delete.
fn stale_overlay_snat_rules() -> Vec<Vec<String>> {
    parse_overlay_snat_rules(
        &privileged_output(&["iptables", "-t", "nat", "-S", "POSTROUTING"]).unwrap_or_default(),
    )
}

fn parse_overlay_snat_rules(out: &str) -> Vec<Vec<String>> {
    out.lines()
        .filter(|line| line.starts_with("-A POSTROUTING "))
        .filter(|line| line.contains("-j SNAT"))
        .filter(|line| {
            line.split_whitespace()
                .skip_while(|t| *t != "-o")
                .nth(1)
                .is_some_and(|dev| dev.starts_with("br_"))
        })
        .map(|line| {
            std::iter::once("-D".to_string())
                .chain(line.split_whitespace().skip(1).map(String::from))
                .collect()
        })
        .collect()
}

fn privileged_output(args: &[&str]) -> Option<String> {
    let out = Command::new(args[0]).args(&args[1..]).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Gateway side: forward decapsulated external-bound packets arriving on
/// `br_dev` (overlay subnet `br_net`) through the route selected by the host,
/// SNAT'd to that route's address (MASQUERADE). netfilter conntrack de-SNATs
/// the replies back over the tunnel. Replaces the old TPROXY path.
pub(crate) fn install_gateway_forward(br_dev: &str, br_net: &str) -> bool {
    if !remove_gateway_forward(br_dev, br_net) {
        return false;
    }
    // Install the bridge rules first so recovery can identify the subnet-only NAT rule.
    let mut rules = forward_rules(Some(br_dev), br_net);
    rules.rotate_left(1);
    apply_forward_rules(&rules, "-A")
}

fn gateway_bridge<'a>(parts: &[&'a str]) -> Option<&'a str> {
    let bridge = match parts {
        ["-A", "FORWARD", "-i", br, "-j", "ACCEPT"]
        | ["-A", "FORWARD", "-i", br, "-o", _, "-j", "ACCEPT"] => br,
        [
            "-A",
            "FORWARD",
            "-o",
            br,
            "-m",
            "conntrack",
            "--ctstate",
            state,
            "-j",
            "ACCEPT",
        ]
        | [
            "-A",
            "FORWARD",
            "-i",
            _,
            "-o",
            br,
            "-m",
            "conntrack",
            "--ctstate",
            state,
            "-j",
            "ACCEPT",
        ] if matches!(*state, "RELATED,ESTABLISHED" | "ESTABLISHED,RELATED") => br,
        _ => return None,
    };
    let suffix = bridge.strip_prefix("br_")?;
    (suffix.ends_with("_s") && super::owned_endpoint_suffix(suffix)).then_some(*bridge)
}

fn gateway_subnet<'a>(parts: &[&'a str]) -> Option<&'a str> {
    match parts {
        ["-A", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"]
        | [
            "-A",
            "POSTROUTING",
            "-s",
            subnet,
            "-o",
            _,
            "-j",
            "MASQUERADE",
        ] => Some(subnet),
        _ => None,
    }
}

pub(crate) fn purge_gateway_forwards() -> Result<(), &'static str> {
    let output = privileged_output(&["iptables", "-t", "filter", "-S", "FORWARD"])
        .ok_or("could not inspect routed gateway forwarding rules")?;
    let bridges: std::collections::HashSet<_> = output
        .lines()
        .filter_map(|line| gateway_bridge(&line.split_whitespace().collect::<Vec<_>>()))
        .collect();
    if bridges.is_empty() {
        return Ok(());
    }
    let subnets: std::collections::HashSet<_> = bridges
        .iter()
        .map(|bridge| {
            // gateway_bridge verified the canonical br_<id>_s name and the 21-bit ID.
            let id = bridge[3..bridge.len() - 2].parse::<u32>().unwrap();
            format!("{}/29", Ipv4Addr::from(0x0a00_0000 + id * 8))
        })
        .collect();
    remove_gateway_rules(|br| bridges.contains(br), |net| subnets.contains(net))
        .then_some(())
        .ok_or("could not remove routed gateway forwarding rules")
}

pub(crate) fn remove_gateway_forward(br_dev: &str, br_net: &str) -> bool {
    let Ok(network) = br_net.parse::<ipnetwork::Ipv4Network>() else {
        return false;
    };
    let subnet = format!("{}/{}", network.network(), network.prefix());
    remove_gateway_rules(|br| br == br_dev, |net| net == subnet)
}

fn remove_gateway_rules(bridge: impl Fn(&str) -> bool, subnet: impl Fn(&str) -> bool) -> bool {
    remove_forward_rules(|output| {
        output
            .lines()
            .filter_map(|line| {
                let parts: Vec<_> = line.split_whitespace().collect();
                (gateway_bridge(&parts).is_some_and(&bridge)
                    || gateway_subnet(&parts).is_some_and(&subnet))
                .then(|| parts.into_iter().skip(1).map(String::from).collect())
            })
            .collect()
    })
}

type ForwardRules = Vec<(&'static str, Vec<String>)>;

fn forward_rules(device: Option<&str>, source: &str) -> ForwardRules {
    let (out_flag, out_value, back_flag, back_value) = match device {
        Some(dev) => ("-i", dev, "-o", dev),
        None => ("-s", source, "-d", source),
    };
    let mut nat = vec!["POSTROUTING", "-s", source];
    let mut out = vec!["FORWARD", out_flag, out_value];
    let mut back = vec!["FORWARD"];
    back.extend([back_flag, back_value]);
    if device.is_none() {
        nat.extend(["-m", "set", "!", "--match-set", INTERNAL_SET, "dst"]);
        out.extend(["-m", "set", "!", "--match-set", INTERNAL_SET, "dst"]);
        back.extend(["-m", "set", "!", "--match-set", INTERNAL_SET, "src"]);
    }
    nat.extend(["-j", "MASQUERADE"]);
    out.extend(["-j", "ACCEPT"]);
    back.extend([
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ]);
    [("nat", nat), ("filter", out), ("filter", back)]
        .into_iter()
        .map(|(table, args)| (table, args.into_iter().map(String::from).collect()))
        .collect()
}

fn apply_forward_rules(rules: &ForwardRules, operation: &str) -> bool {
    let mut ok = true;
    for (table, rule) in rules {
        let mut args = vec!["iptables", "-w", "-t", table, operation];
        args.extend(rule.iter().map(String::as_str));
        ok = if operation == "-D" {
            remove_iptables_rule(&args)
        } else {
            privileged_ok("gateway forwarding rule", &args)
        };
        if !ok {
            break;
        }
    }
    ok
}

// A failed delete is benign only if a successful check confirms absence.
fn remove_iptables_rule(args: &[&str]) -> bool {
    if privileged(args).is_ok_and(|status| status.success()) {
        return true;
    }
    let mut check = args.to_vec();
    check[4] = "-C";
    privileged(&check).is_ok_and(|status| status.code() == Some(1))
}

const LOCAL_FORWARD_COMMENT: &str = "nullnet-local-egress-";

/// Discover exact installed rules so cleanup also survives a NIC change/restart.
pub(crate) fn remove_local_forwards(net_id: Option<u32>) -> bool {
    remove_forward_rules(|output| parse_local_forward_rules(output, net_id))
}

fn remove_forward_rules(select: impl Fn(&str) -> Vec<Vec<String>>) -> bool {
    let mut ok = true;
    for (table, chain) in [("nat", "POSTROUTING"), ("filter", "FORWARD")] {
        let Some(output) = privileged_output(&["iptables", "-t", table, "-S", chain]) else {
            eprintln!("[egress] could not inspect {table}/{chain} for gateway cleanup");
            return false;
        };
        for rule in select(&output) {
            let mut args = vec!["iptables", "-w", "-t", table, "-D"];
            args.extend(rule.iter().map(String::as_str));
            ok &= privileged_ok("gateway cleanup", &args);
        }
        if !ok {
            break;
        }
    }
    ok
}

fn parse_local_forward_rules(output: &str, net_id: Option<u32>) -> Vec<Vec<String>> {
    output
        .lines()
        .filter_map(|line| {
            let parts: Vec<_> = line
                .split_whitespace()
                .map(|p| p.trim_matches('"'))
                .collect();
            if parts.first() != Some(&"-A") {
                return None;
            }
            let comment = parts.windows(2).find(|p| p[0] == "--comment")?[1];
            let id: u32 = comment.strip_prefix(LOCAL_FORWARD_COMMENT)?.parse().ok()?;
            if net_id.is_some_and(|wanted| wanted != id) {
                return None;
            }
            Some(parts.into_iter().skip(1).map(String::from).collect())
        })
        .collect()
}

#[cfg(test)]
mod purge_tests {
    use super::{forward_rules, parse_local_forward_rules, parse_overlay_snat_rules};

    #[test]
    fn gateway_recovery_matches_only_routed_gateway_rules() {
        for (line, expected) in [
            ("-A FORWARD -i br_701_s -j ACCEPT", Some("br_701_s")),
            (
                "-A FORWARD -i eth0 -o br_129_s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                Some("br_129_s"),
            ),
            ("-A FORWARD -i br_701_c -j ACCEPT", None),
            ("-A FORWARD -i br_0701_s -j ACCEPT", None),
            ("-A FORWARD -i docker0 -j ACCEPT", None),
            ("-A FORWARD -i br_701_s -p tcp -j ACCEPT", None),
        ] {
            assert_eq!(
                super::gateway_bridge(&line.split_whitespace().collect::<Vec<_>>()),
                expected
            );
        }
        for (line, expected) in [
            (
                "-A POSTROUTING -s 10.0.4.8/29 -j MASQUERADE",
                Some("10.0.4.8/29"),
            ),
            (
                "-A POSTROUTING -s 10.0.4.8/29 -o eth0 -j MASQUERADE",
                Some("10.0.4.8/29"),
            ),
            ("-A POSTROUTING -s 10.0.4.8/29 -p tcp -j MASQUERADE", None),
        ] {
            assert_eq!(
                super::gateway_subnet(&line.split_whitespace().collect::<Vec<_>>()),
                expected
            );
        }
    }

    #[test]
    fn cross_host_forwarding_follows_the_host_route() {
        let rules = forward_rules(Some("br_101_s"), "10.0.3.40/29");
        let actual: Vec<_> = rules
            .iter()
            .map(|(table, args)| (*table, args.join(" ")))
            .collect();
        assert_eq!(
            actual,
            vec![
                ("nat", "POSTROUTING -s 10.0.3.40/29 -j MASQUERADE".into()),
                ("filter", "FORWARD -i br_101_s -j ACCEPT".into()),
                (
                    "filter",
                    "FORWARD -o br_101_s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
                        .into()
                ),
            ]
        );
    }

    #[test]
    fn local_forwarding_excludes_internal_traffic_and_unsolicited_replies() {
        let rules = forward_rules(None, "172.30.0.2");
        for (_, rule) in &rules[..2] {
            let text = rule.join(" ");
            assert!(text.contains("-s 172.30.0.2"));
            assert!(text.contains("! --match-set nullnet_internal_dsts dst"));
            assert!(!text.contains("-o "));
        }
        let back = rules[2].1.join(" ");
        assert!(back.contains("-d 172.30.0.2"));
        assert!(back.contains("! --match-set nullnet_internal_dsts src"));
        assert!(back.contains("--ctstate ESTABLISHED,RELATED"));
    }

    #[test]
    fn local_cleanup_is_scoped_to_tagged_edge_and_preserves_other_rules() {
        let output = "-P FORWARD DROP\n\
-A FORWARD -s 172.17.0.2/32 -m comment --comment \"nullnet-local-egress-101\" -j ACCEPT\n\
-A FORWARD -s 172.17.0.3/32 -m comment --comment nullnet-local-egress-102 -j ACCEPT\n\
-A FORWARD -m comment --comment operator-rule -j ACCEPT\n\
-A FORWARD -m comment --comment nullnet-local-egress-invalid -j ACCEPT\n";
        let edge = parse_local_forward_rules(output, Some(101));
        assert_eq!(edge.len(), 1);
        assert_eq!(
            edge[0].join(" "),
            "FORWARD -s 172.17.0.2/32 -m comment --comment nullnet-local-egress-101 -j ACCEPT"
        );
        assert_eq!(parse_local_forward_rules(output, None).len(), 2);
        assert!(parse_local_forward_rules(output, Some(103)).is_empty());
    }

    const SNAT_SHOW: &str = "\
-P POSTROUTING ACCEPT
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
-A POSTROUTING -s 172.17.0.3/32 -o br_101_c -j SNAT --to-source 10.0.3.44
-A POSTROUTING -s 10.5.0.0/16 -o eth0 -j SNAT --to-source 203.0.113.9
";

    #[test]
    fn snat_rules_scoped_to_overlay_bridges() {
        let rules = parse_overlay_snat_rules(SNAT_SHOW);
        assert_eq!(rules.len(), 1, "only the br_* SNAT is ours");
        assert_eq!(
            rules[0],
            vec![
                "-D",
                "POSTROUTING",
                "-s",
                "172.17.0.3/32",
                "-o",
                "br_101_c",
                "-j",
                "SNAT",
                "--to-source",
                "10.0.3.44"
            ]
        );
    }

    #[test]
    fn empty_output_yields_nothing() {
        assert!(parse_overlay_snat_rules("").is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::is_internal_dst;
    use std::net::Ipv4Addr;

    /// The reconcile backstop filters the egress open-flow set with this, so it
    /// has to agree with the ipset the NFQUEUE rule matches on. Calling an
    /// internal address external leaves those flows in the set, and the last
    /// real external close then never reads as a 1->0.
    #[test]
    fn private_and_special_ranges_are_internal() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.5",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
        ] {
            assert!(
                is_internal_dst(ip.parse::<Ipv4Addr>().unwrap()),
                "{ip} must not be brokered as egress"
            );
        }
    }

    /// Boundaries matter: 172.16/12 ends at 172.31, so 172.32 is public.
    #[test]
    fn public_addresses_are_external() {
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "203.0.113.1",
            "172.32.0.1",
            "9.255.255.255",
        ] {
            assert!(
                !is_internal_dst(ip.parse::<Ipv4Addr>().unwrap()),
                "{ip} is real egress"
            );
        }
    }
}
