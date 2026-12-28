use nullnet_liberror::{Error, ErrorHandler, Location, location};
use rtnetlink::{Handle, new_connection};

pub(crate) mod dnat;
pub(crate) mod edge_crypto;
pub(crate) mod egress;
pub(crate) mod egress_routes;
mod endpoint_io;
pub(crate) use endpoint_io::{clear_process_egress, clear_source, dump_flows, marked_flows};
pub(crate) mod endpoint_namespace;
mod endpoint_tc;
pub(crate) mod nat;
mod native_netlink;
mod native_vxlan;
mod netlink;
pub(crate) mod nfqueue;
pub(crate) mod policy;
pub(crate) mod route_conflicts;
pub(crate) mod vxlan;
mod vxlan_cleanup;
pub(crate) mod vxlan_environment;
mod vxlan_recovery;

// A worker can stop when the runtime that spawned it shuts down.
fn worker_sender<T>(
    slot: &std::sync::Mutex<Option<tokio::sync::mpsc::Sender<T>>>,
    start: impl FnOnce() -> tokio::sync::mpsc::Sender<T>,
) -> tokio::sync::mpsc::Sender<T> {
    let mut slot = slot.lock().unwrap();
    slot.take_if(|sender| sender.is_closed());
    slot.get_or_insert_with(start).clone()
}

pub(crate) async fn conflicting_cidrs(
    rtnetlink_handle: &RtNetLinkHandle,
) -> Result<Vec<String>, String> {
    route_conflicts::collect(&rtnetlink_handle.handle).await
}

/// Keep the existing uplink, including logical uplinks, and cover standalone Ethernet NICs.
pub(crate) async fn firewall_interfaces(handle: &RtNetLinkHandle) -> Result<Vec<String>, Error> {
    use futures::TryStreamExt;

    let uplink = netlink::default_route_oif(&handle.handle)
        .await
        .ok_or("could not find the IPv4 default-route interface")
        .handle_err(location!())?;
    let mut interfaces = Vec::new();
    let mut found_uplink = false;
    let mut links = handle.handle.link().get().execute();
    while let Some(link) = links.try_next().await.handle_err(location!())? {
        let name = netlink::link_name(&link)
            .ok_or("missing interface name in link dump")
            .handle_err(location!())?;
        if link.header.index == uplink {
            found_uplink = true;
        } else {
            let path = std::path::Path::new("/sys/class/net").join(name);
            if !standalone_ethernet(&path).handle_err(location!())? {
                continue;
            }
        }
        interfaces.push(name.to_owned());
    }
    if !found_uplink {
        return Err("default-route interface disappeared").handle_err(location!());
    }
    interfaces.sort_unstable();
    Ok(interfaces)
}

fn standalone_ethernet(path: &std::path::Path) -> std::io::Result<bool> {
    // Linux reports ARPHRD_ETHER as 1 in sysfs.
    if !path.join("device").try_exists()?
        || std::fs::read_to_string(path.join("type"))?.trim() != "1"
    {
        return Ok(false);
    }
    // Leave VLAN trunks and bridge/bond ports to their upper interface.
    for entry in std::fs::read_dir(path)? {
        if entry?.file_name().as_encoded_bytes().starts_with(b"upper_") {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Clone)]
pub(crate) struct RtNetLinkHandle {
    handle: Handle,
}

impl RtNetLinkHandle {
    #[cfg(test)]
    pub(crate) fn disconnected() -> Self {
        let (connection, handle, _) = new_connection().unwrap();
        drop(connection);
        Self { handle }
    }

    pub(crate) fn new() -> Result<Self, Error> {
        let (rtnetlink_conn, rtnetlink_handle, _) = new_connection().handle_err(location!())?;
        tokio::spawn(rtnetlink_conn);
        Ok(Self {
            handle: rtnetlink_handle,
        })
    }
}

/// Keep the segmentation socket alive and report any MSS clamp failure after startup.
pub(crate) async fn cleanup_network(
    rtnetlink_handle: &RtNetLinkHandle,
) -> Result<(nfq::Queue, Option<String>), Error> {
    nat::init().await.handle_err(location!())?;
    dnat::init().handle_err(location!())?;
    nfqueue::init();
    egress::init();
    install_overlay_forwarding().handle_err(location!())?;
    let mss_error = install_mss_clamp();
    policy::recover(&rtnetlink_handle.handle)
        .await
        .handle_err(location!())?;
    vxlan_recovery::recover(&rtnetlink_handle.handle)
        .await
        .handle_err(location!())?;
    vxlan_cleanup_namespaces().await?;
    netlink::delete_all_veths(&rtnetlink_handle.handle).await;
    endpoint_tc::initialize().await.handle_err(location!())?;
    crate::host_mappings::purge_stale_mappings();
    egress::purge_gateway_forwards().handle_err(location!())?;
    egress::purge_stale_steers().await;
    let queue = nfqueue::segment_overlay().handle_err(location!())?;
    Ok((queue, mss_error))
}

fn ensure_iptables_rule(table: &str, operation: &str, rule: &[&str]) -> std::io::Result<()> {
    let run = |operation| {
        std::process::Command::new("iptables")
            .args(["-w", "-t", table, operation])
            .args(rule)
            .output()
    };
    // xt_bpf can compare the transient program FD in -C. Match the saved rule instead.
    if rule.contains(&"--object-pinned") {
        let listing = std::process::Command::new("iptables")
            .args(["-w", "-t", table, "-S", rule[0]])
            .output()?;
        if !listing.status.success() {
            return Err(std::io::Error::other(
                String::from_utf8_lossy(&listing.stderr).into_owned(),
            ));
        }
        if String::from_utf8_lossy(&listing.stdout)
            .lines()
            .any(|line| {
                line.strip_prefix("-A ")
                    .is_some_and(|args| args.split_whitespace().eq(rule.iter().copied()))
            })
        {
            return Ok(());
        }
    } else if run("-C")?.status.success() {
        return Ok(());
    }
    let installed = run(operation)?;
    if installed.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(
            String::from_utf8_lossy(&installed.stderr).into_owned(),
        ))
    }
}

const DEDICATED: &str = "0x4e000000/0xffc00000";

fn install_overlay_forwarding() -> std::io::Result<()> {
    // Docker can forward a partially checksummed packet into a dedicated edge.
    // Complete it while its transport header is still plaintext.
    ensure_iptables_rule(
        "mangle",
        "-I",
        &[
            "POSTROUTING",
            "-m",
            "devgroup",
            "--dst-group",
            DEDICATED,
            "-j",
            "CHECKSUM",
            "--checksum-fill",
        ],
    )?;
    for group in [DEDICATED, "0x4e700000/0xffffffff"] {
        for direction in ["--src-group", "--dst-group"] {
            ensure_iptables_rule(
                "filter",
                "-I",
                &[
                    "FORWARD", "-m", "devgroup", direction, group, "-j", "ACCEPT",
                ],
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn orphan_namespace_cleanup_is_scoped_to_nullnet_names() {
        for name in ["ns_101_s", "ns_101_c"] {
            assert!(super::is_nullnet_namespace(name));
        }
        for name in ["ns_custom", "ns_101_backup", "ns_01_c", "ns_+1_c", "ns__s"] {
            assert!(!super::is_nullnet_namespace(name), "{name}");
        }
    }
}

/// Clamp TCP MSS on forwarded SYN / SYN-ACK packets so traffic over the VXLAN
/// service edges can't exceed the underlay MTU. The interfaces (see
/// `vxlan::setup`) leave the veth/bridge/vxlan at the default
/// 1500 MTU, but VXLAN adds 50 bytes of encap → a full-size segment becomes
/// 1550, the DF bit blocks fragmentation, and it's silently dropped. The
/// result: small requests work while large payloads (big responses,
/// JWT-bearing calls) black-hole. This generic forwarding-path fix applies to
/// every ingress or backend edge and must run on every node.
/// Idempotent via `-C`; one rule covers both directions (SYN and SYN-ACK both
/// traverse FORWARD with the SYN flag set). Rules written by earlier builds are
/// removed first — `-C` only matches a rule verbatim, so without that an
/// upgrade would leave two clamps installed and the older one would win by
/// position.
fn install_mss_clamp() -> Option<String> {
    prune_superseded_mss_rules();
    // Must match OVERLAY_MTU in commands/vxlan.rs (1080) minus the
    // 40-byte IP+TCP headers. The previous 1400 came from a theoretical
    // 1500-VXLAN budget and exceeds what the edge interfaces actually carry,
    // so `--set-mss` could raise an endpoint's advertised MSS above the path.
    // `--clamp-mss-to-pmtu` is tempting here but is not equivalent: it drops
    // the packet when the route MTU is unusable, and on non-overlay forwarded
    // paths it would raise the MSS to the NIC's 1500-derived value — which
    // this underlay has been measured not to honour.
    const MSS: &str = "1040";
    let rule = [
        "-p",
        "tcp",
        "--tcp-flags",
        "SYN,RST",
        "SYN",
        "-j",
        "TCPMSS",
        "--set-mss",
        MSS,
    ];
    let mut check = vec!["iptables", "-t", "mangle", "-C", "FORWARD"];
    check.extend_from_slice(&rule);
    if privileged(&check).map(|s| s.success()).unwrap_or(false) {
        return None;
    }
    let mut add = vec!["iptables", "-t", "mangle", "-A", "FORWARD"];
    add.extend_from_slice(&rule);
    match privileged(&add) {
        Ok(s) if s.success() => None,
        Ok(s) => {
            eprintln!("[mss] clamp install exited {s}");
            Some(format!("iptables exited {s}"))
        }
        Err(e) => {
            eprintln!("[mss] clamp install failed: {e}");
            Some(e.to_string())
        }
    }
}

/// MSS clamps installed by earlier builds, deleted on startup so an upgrade
/// converges without hand-editing iptables on every node. Each entry is the
/// exact rule spec that build appended, so `-D` removes that rule and nothing
/// else — a hand-added clamp scoped to an interface won't match. Absent rules
/// simply fail, which is the normal case and not worth logging. Deletion is
/// repeated because `-D` removes one rule per call and restarts across
/// versions can leave several stacked up.
///
/// When MSS changes, append the previous spec here rather than replacing it:
/// a node may still be running any older build.
fn prune_superseded_mss_rules() {
    const SUPERSEDED: &[&[&str]] = &[
        // theoretical 1500-VXLAN budget; exceeds the measured overlay MTU
        &[
            "-p",
            "tcp",
            "--tcp-flags",
            "SYN,RST",
            "SYN",
            "-j",
            "TCPMSS",
            "--set-mss",
            "1400",
        ],
        // route-derived variant; drops on unusable route MTU and raises the MSS
        // on non-overlay forwarded paths
        &[
            "-p",
            "tcp",
            "--tcp-flags",
            "SYN,RST",
            "SYN",
            "-j",
            "TCPMSS",
            "--clamp-mss-to-pmtu",
        ],
    ];
    for spec in SUPERSEDED {
        // Bounded: one `-D` per stacked duplicate, then the call fails and stops.
        for _ in 0..8 {
            let mut del = vec!["iptables", "-t", "mangle", "-D", "FORWARD"];
            del.extend_from_slice(spec);
            match privileged_quiet(&del) {
                Ok(s) if s.success() => {
                    eprintln!("[mss] removed superseded clamp: {}", spec.join(" "));
                }
                _ => break,
            }
        }
    }
}

fn privileged(args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    let mut command = std::process::Command::new(args[0]);
    #[cfg(not(debug_assertions))]
    command.stdout(std::process::Stdio::null());
    command.args(&args[1..]).status()
}

/// Privileged command with stdout/stderr captured rather than inherited. For calls whose
/// failure is the expected steady state — deleting a rule that isn't there —
/// so iptables' "Bad rule" complaint doesn't reach the log on every startup.
fn privileged_quiet(args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    std::process::Command::new(args[0])
        .args(&args[1..])
        .output()
        .map(|o| o.status)
}

/// Cleanup existing namespaces, VXLANs and bridges
async fn vxlan_cleanup_namespaces() -> Result<(), Error> {
    if let Ok(entries) = std::fs::read_dir("/run/netns") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && is_nullnet_namespace(name)
            {
                endpoint_namespace::remove(name)
                    .await
                    .handle_err(location!())?;
            }
        }
    }
    Ok(())
}

fn is_nullnet_namespace(name: &str) -> bool {
    name.strip_prefix("ns_").is_some_and(owned_endpoint_suffix)
}

fn owned_endpoint_suffix(suffix: &str) -> bool {
    let Some(id) = suffix
        .strip_suffix("_s")
        .or_else(|| suffix.strip_suffix("_c"))
    else {
        return false;
    };
    id.parse::<u32>()
        .is_ok_and(|value| value <= 0x1f_ffff && value.to_string() == id)
}

fn owned_vxlan_link(name: &str) -> bool {
    if let Some(suffix) = name.strip_prefix("nnv_") {
        return owned_endpoint_suffix(suffix);
    }
    if let Some(id) = name.strip_prefix("macsec-").and_then(|suffix| {
        suffix
            .strip_suffix('s')
            .or_else(|| suffix.strip_suffix('c'))
    }) {
        let id = id.strip_suffix('-').unwrap_or(id);
        return id
            .parse::<u32>()
            .is_ok_and(|value| value <= 0x1f_ffff && value.to_string() == id);
    }
    if let Some(ns) = name.strip_prefix("vxlan-") {
        return is_nullnet_namespace(ns);
    }
    if let Some(ns) = name
        .strip_suffix("-out")
        .or_else(|| name.strip_suffix("-o"))
    {
        return is_nullnet_namespace(ns);
    }
    for prefix in ["veth-", "macsec-"] {
        if let Some(suffix) = name.strip_prefix(prefix)
            && let Some(id) = suffix
                .strip_suffix("-s")
                .or_else(|| suffix.strip_suffix("-c"))
        {
            return id
                .parse::<u32>()
                .is_ok_and(|value| value <= 0x1f_ffff && value.to_string() == id);
        }
    }
    false
}

#[cfg(test)]
mod firewall_tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires root and an isolated network namespace"]
    async fn labeled_ipv4_address_selects_default_link_once() {
        for args in [
            &["link", "add", "uplink", "type", "dummy"][..],
            &["link", "set", "uplink", "up"],
            &["addr", "add", "192.0.2.1/24", "dev", "uplink"],
            &[
                "addr",
                "add",
                "192.0.2.2/24",
                "dev",
                "uplink",
                "label",
                "uplink:1",
            ],
            &["route", "add", "default", "dev", "uplink"],
        ] {
            assert!(
                std::process::Command::new("ip")
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let handle = RtNetLinkHandle::new().unwrap();
        assert_eq!(firewall_interfaces(&handle).await.unwrap(), ["uplink"]);
    }
}
