#![allow(clippy::used_underscore_binding)]

macro_rules! routine_log {
    ($($arg:tt)*) => {{
        #[cfg(debug_assertions)]
        println!($($arg)*);
        #[cfg(not(debug_assertions))]
        if false {
            println!($($arg)*);
        }
    }};
}

use crate::cli::Args;
use crate::commands::{RtNetLinkHandle, cleanup_network, conflicting_cidrs, firewall_interfaces};
use crate::control_channel::control_channel;
use crate::env::{CONTROL_SERVICE_ADDR, CONTROL_SERVICE_CA_CERT, CONTROL_SERVICE_PORT};
use crate::host_mappings::HostMappingsState;
use crate::nfqueue::{TriggerMap, TriggerOwner};
use crate::triggers::TriggersState;
use clap::Parser;
use nullnet_grpc_lib::NullnetGrpcInterface;
#[cfg(debug_assertions)]
use nullnet_grpc_lib::nullnet_grpc::AgentServicesListUpdated;
use nullnet_grpc_lib::nullnet_grpc::{
    AgentEvent, AgentFirewallRulesLoadFailed, AgentMssClampInstallFailed,
    AgentServicesListUpdateFailed, Container, FirewallPolicy, ServiceReport,
    agent_event::Event as AgentEventKind,
};
use nullnet_liberror::{Error, ErrorHandler, Location, location};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use std::{panic, process};
use tokio::sync::Notify;
use tokio::sync::mpsc::UnboundedSender;

mod cli;
mod commands;
mod conntrack;
mod control_channel;
mod device_events;
mod docker;
mod ebpf;
mod edge_diagnostics;
mod egress_policy;
mod egress_state;
mod env;
mod host_mappings;
mod inventory;
mod nfqueue;
mod triggers;

/// Shared VXLAN dstport for a tunnel that doesn't need a dedicated one — must
/// match nullnet-server's `DEFAULT_VXLAN_DSTPORT` (net_id_pool.rs) and the
/// eBPF firewall's `VXLAN_PORT` constant (ebpf/src/main.rs).
pub const DEFAULT_VXLAN_DSTPORT: u16 = 47890;

const EDGE_CRYPTO_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("NULLNET_BIN_PATH"), "-edge-crypto"));

fn load_edge_crypto() -> Result<aya::Ebpf, String> {
    let mut object = aya::Ebpf::load(EDGE_CRYPTO_OBJECT)
        .map_err(|error| format!("creating crypto maps: {error:?}"))?;
    for name in [
        "edge_seal",
        "edge_open",
        "nullnet_policy_out",
        "nullnet_policy_in",
        "policy_encrypt",
        "policy_decrypt",
        "policy_deliver",
    ] {
        let program: &mut aya::programs::SchedClassifier = object
            .program_mut(name)
            .ok_or_else(|| format!("embedded object is missing {name}"))?
            .try_into()
            .map_err(|error| format!("{name}: {error:?}"))?;
        program
            .load()
            .map_err(|error| format!("loading {name}: {error:?}"))?;
    }
    for (index, name) in ["policy_encrypt", "policy_decrypt", "policy_deliver"]
        .into_iter()
        .enumerate()
    {
        let program: &aya::programs::SchedClassifier = object
            .program(name)
            .ok_or(name)?
            .try_into()
            .map_err(|e| format!("{e:?}"))?;
        let fd = program
            .fd()
            .map_err(|e| e.to_string())?
            .try_clone()
            .map_err(|e| e.to_string())?;
        let mut stages = aya::maps::ProgramArray::try_from(
            object.map_mut("STAGES").ok_or("missing policy stages")?,
        )
        .map_err(|e| e.to_string())?;
        stages
            .set(index as u32, &fd, 0)
            .map_err(|e| e.to_string())?;
    }
    Ok(object)
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    // let _gag1: gag::Redirect<std::fs::File>;
    // let _gag2: gag::Redirect<std::fs::File>;
    // if let Some((gag1, gag2)) = redirect_stdout_stderr_to_file() {
    //     _gag1 = gag1;
    //     _gag2 = gag2;
    // } else {
    //     println!("Failed to redirect stdout and stderr to file, logs will be printed to console");
    // }

    // kill the main thread as soon as a secondary thread panics
    let orig_hook = panic::take_hook();
    panic::set_hook(Box::new(move |panic_info| {
        // invoke the default handler and exit the process
        orig_hook(panic_info);
        process::exit(1);
    }));

    // read CLI arguments
    let Args {
        device_event_bypass_only,
        check_kernel,
    } = Args::parse();
    if check_kernel {
        inventory::Inventory::check_kernel().handle_err(location!())?;
        commands::nat::check_kernel().handle_err(location!())?;
        if let Err(error) = commands::policy::check_kernel().await {
            eprintln!("Fatal: kernel does not support mandatory encrypted edges: {error}");
            process::exit(1);
        }
        return Ok(());
    }
    if let Err(error) = commands::edge_crypto::initialize() {
        eprintln!("Fatal: mandatory eBPF edge encryption could not be loaded: {error}");
        process::exit(1);
    }
    let bypass_status = device_events::start().await;
    if device_event_bypass_only {
        println!(
            "Device-event bypass diagnostic: {:?}",
            *bypass_status.borrow()
        );
        std::future::pending::<()>().await;
    }

    // create a handle to execute netlink commands
    let rtnetlink_handle = RtNetLinkHandle::new()?;

    let grpc_server = grpc_init().await?;
    let firewall_policy = grpc_server
        .get_firewall_policy()
        .await
        .handle_err(location!())?;
    let (_segmentation, mss_error) = match cleanup_network(&rtnetlink_handle).await {
        Ok(network) => network,
        Err(error) => {
            let _ = grpc_server
                .report_event(AgentEvent {
                    event: Some(AgentEventKind::VxlanEnvironmentFailed(
                        nullnet_grpc_lib::nullnet_grpc::AgentVxlanEnvironmentFailed {
                            error_message: error.to_str().to_string(),
                        },
                    )),
                })
                .await;
            return Err(error);
        }
    };

    let grpc_server2 = grpc_server.clone();
    let grpc_server3 = grpc_server.clone();
    tokio::spawn(device_events::report(bypass_status, grpc_server.clone()));

    // Deferred from `cleanup_network`, which runs before this connection exists.
    // Without the clamp, oversized segments are silently black-holed once they
    // enter a tunnel, which is near-impossible to trace from the symptom.
    if let Some(error_message) = mss_error {
        let grpc = grpc_server.clone();
        tokio::spawn(async move {
            let _ = grpc
                .report_event(AgentEvent {
                    event: Some(AgentEventKind::MssClampInstallFailed(
                        AgentMssClampInstallFailed { error_message },
                    )),
                })
                .await;
        });
    }

    commands::vxlan_environment::start(grpc_server.clone())
        .await
        .handle_err(location!())?;

    print_info();

    // bring up the host-NIC eBPF default-deny firewall. Must happen before the
    // control channel learns peers so its add()/remove() land in the PEERS map.
    // Held alive for the whole run (drop = detach). Fails closed: any error
    // aborts startup rather than running unprotected.
    let ebpf_firewall = match setup_ebpf_firewall(&rtnetlink_handle, &firewall_policy).await {
        Ok(fw) => {
            routine_log!("eBPF host firewall enabled (strict nullnet-only)");
            fw
        }
        Err(e) => {
            eprintln!("Failed to enable eBPF firewall: {e:?}");
            // Awaited, not fire-and-forget: the exit below would kill a spawned
            // task before it ever reached the server. Bounded, because
            // `report_event` has no request timeout of its own and a hung one
            // would keep us from exiting at all.
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                grpc_server.report_event(AgentEvent {
                    event: Some(AgentEventKind::FirewallRulesLoadFailed(
                        AgentFirewallRulesLoadFailed {
                            path: "ebpf host firewall".to_string(),
                            error_message: format!("{e:?}"),
                        },
                    )),
                }),
            )
            .await;
            process::exit(1);
        }
    };
    let firewall_peers = ebpf_firewall.peers.clone();

    // shared dedup + waiter state, keyed by (initiator_container, port).
    // The NFQUEUE listener marks Pending and awaits the Notify; the control
    // channel marks Active when the matching VxlanSetup lands.
    let triggers_state = Arc::new(TriggersState::default());
    let triggers_state_cc = triggers_state.clone();

    // remember /etc/hosts entries installed at setup so teardown can undo them
    let host_mappings_state = Arc::new(HostMappingsState::default());

    // remember egress plumbing installed at setup so teardown can reverse it
    let egress_state = Arc::new(egress_state::EgressState::default());

    // bridge-IP → container cache + egress policy-verdict cache, shared by the
    // NFQUEUE listeners and the control channel (which flushes them when the
    // server pushes an egress policy change).
    let (edge_diagnostic_tx, edge_diagnostic_rx) = edge_diagnostics::channel();
    let bridge_cache = nfqueue::BridgeIpCache::with_diagnostics(edge_diagnostic_tx);
    edge_diagnostics::spawn(
        grpc_server.clone(),
        rtnetlink_handle.clone(),
        bridge_cache.clone(),
        edge_diagnostic_rx,
    );
    // Which connections each container has open, for egress and for each
    // trigger-built edge. Shared: the NFQUEUE accept paths add flows, conntrack
    // DESTROY retires them, and the control channel must suppress both around
    // the conntrack flushes it triggers.
    let liveness = conntrack::LivenessSets::new();
    let liveness_cc = liveness.clone();
    let policy_verdicts = Arc::new(egress_policy::PolicyVerdicts::default());
    let bridge_cache_cc = bridge_cache.clone();
    let bridge_cache_declaration = bridge_cache.clone();
    let rtnetlink_declaration = rtnetlink_handle.clone();
    let policy_verdicts_cc = policy_verdicts.clone();

    // listen on the gRPC control channel
    tokio::spawn(async move {
        if let Err(e) = control_channel(
            grpc_server2,
            firewall_policy.egress_gateway,
            rtnetlink_handle,
            triggers_state_cc,
            host_mappings_state,
            firewall_peers,
            egress_state,
            bridge_cache_cc,
            policy_verdicts_cc,
            liveness_cc,
        )
        .await
        {
            eprintln!("Control channel failed: {e:?}");
        }
        // control_channel only returns when the server stream drops (server
        // down). Exit so the supervisor restarts us with a clean env.
        eprintln!("Control channel to server closed; exiting for restart");
        process::exit(1);
    });

    // NFQUEUE listener owns trigger detection: kernel queues the first
    // packet of each new watched-port flow, listener fires backend_trigger
    // with the resolved initiator container, waits for VxlanSetup to install
    // DNAT, then verdicts ACCEPT so the original packet hits the new edge.
    let (config_tx, config_rx) = tokio::sync::mpsc::unbounded_channel::<TriggerMap>();

    // Poked by the cache's docker-events watcher after every container
    // start/die so `declare_services` re-runs immediately instead of
    // waiting up to its 10 s polling interval. Without this, a freshly
    // started task can fire its first SYN to a trigger port before that
    // port has been added back to the ipset, so NFQUEUE misses the SYN,
    // the kernel routes it to the public-IP DNS resolution, and the app
    // gets ECHO/EHOSTUNREACH before we ever get a chance to DNAT.
    let docker_changed = Arc::new(Notify::new());

    let task_queues = nfqueue::spawn_listener(
        grpc_server3,
        triggers_state,
        config_rx,
        docker_changed.clone(),
        bridge_cache,
        policy_verdicts,
        liveness,
    );

    let firewall_allow_ports = ebpf_firewall.allow_ports.clone();

    // declare services + push the port→trigger-owners map to the NFQUEUE
    // listener on each refresh.
    tokio::spawn(async move {
        declare_services(
            grpc_server,
            config_tx,
            docker_changed,
            firewall_allow_ports,
            bridge_cache_declaration,
            rtnetlink_declaration,
            task_queues,
        )
        .await
        .expect("Failed to declare services");
    });

    // all work runs in the spawned tasks above; keep the process alive.
    std::future::pending::<()>().await;

    Ok(())
}

/// Prints useful info about the local environment and the created interface.
fn print_info() {
    routine_log!("\n{}", "=".repeat(40));
    routine_log!("Nullnet is up and running!");
    routine_log!("Transport: VXLAN");
    routine_log!("{}\n", "=".repeat(40));
}

/// Resolve, attach, and return the host-NIC eBPF firewall. Fails closed: any
/// problem (unresolvable server, missing NIC, load error) aborts startup rather
/// than running unprotected.
async fn setup_ebpf_firewall(
    rtnetlink_handle: &RtNetLinkHandle,
    firewall_policy: &FirewallPolicy,
) -> Result<ebpf::Firewall, Error> {
    let server_ip = resolve_server_ip()
        .ok_or("could not resolve CONTROL_SERVICE_ADDR to an IPv4 address")
        .handle_err(location!())?;
    if server_ip.is_unspecified() {
        return Err(
            "CONTROL_SERVICE_ADDR is unspecified (0.0.0.0); refusing to enable the \
                    firewall as it would block the control plane",
        )
        .handle_err(location!());
    }

    let interfaces = firewall_interfaces(rtnetlink_handle).await?;

    // Firewall policy is decided globally by the server and delivered in the
    // GetFirewallPolicy response (fetched before this runs). Ports arrive as u16-in-u32;
    // skip any out-of-range value rather than silently truncating it to a port.
    let to_u16 = |ports: &[u32]| {
        ports
            .iter()
            .filter_map(|&p| u16::try_from(p).ok())
            .collect::<Vec<u16>>()
    };
    let cfg = ebpf::FirewallConfig {
        server_ip,
        control_port: *CONTROL_SERVICE_PORT,
        egress_gateway: firewall_policy.egress_gateway,
        ingress_tcp: to_u16(&firewall_policy.ingress_allow_tcp_ports),
        ingress_udp: to_u16(&firewall_policy.ingress_allow_udp_ports),
        egress_tcp: to_u16(&firewall_policy.egress_allow_tcp_ports),
        egress_udp: to_u16(&firewall_policy.egress_allow_udp_ports),
    };
    if cfg.egress_gateway {
        routine_log!(
            "Attaching eBPF firewall to {interfaces:?} in EGRESS-GATEWAY mode (stateful boundary: \
             outbound allowed + tracked; inbound = established + allowlist \
             tcp{:?} udp{:?}; ICMP always allowed)",
            cfg.ingress_tcp,
            cfg.ingress_udp
        );
    } else {
        routine_log!(
            "Attaching eBPF firewall to {interfaces:?} (stateful strict; control plane \
             {server_ip}:{}; allow in tcp{:?} udp{:?}, out tcp{:?} udp{:?}; ICMP always allowed)",
            cfg.control_port,
            cfg.ingress_tcp,
            cfg.ingress_udp,
            cfg.egress_tcp,
            cfg.egress_udp
        );
    }
    ebpf::enable(&interfaces, &cfg)
}

/// Resolve `CONTROL_SERVICE_ADDR:CONTROL_SERVICE_PORT` to its first IPv4.
fn resolve_server_ip() -> Option<std::net::Ipv4Addr> {
    use std::net::{IpAddr, ToSocketAddrs};
    let host = CONTROL_SERVICE_ADDR.as_str();
    let port = *CONTROL_SERVICE_PORT;
    (host, port)
        .to_socket_addrs()
        .ok()?
        .find_map(|sa| match sa.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
}

async fn grpc_init() -> Result<NullnetGrpcInterface, Error> {
    let host = CONTROL_SERVICE_ADDR.to_string();
    let port = *CONTROL_SERVICE_PORT;
    let server =
        NullnetGrpcInterface::new(&host, port, Path::new(CONTROL_SERVICE_CA_CERT.as_str()))
            .await
            .handle_err(location!())?;

    Ok(server)
}

async fn declare_services(
    grpc_server: NullnetGrpcInterface,
    config_tx: UnboundedSender<TriggerMap>,
    docker_changed: Arc<Notify>,
    firewall_allow_ports: Arc<std::sync::Mutex<ebpf::FirewallAllowPorts>>,
    bridge_cache: nfqueue::BridgeIpCache,
    rtnetlink: RtNetLinkHandle,
    queues: (nfqueue::task_egress::TaskQueues, nfqueue::source::Queues),
) -> Result<(), Error> {
    let (mut task_queues, mut source_queues) = queues;
    let mut inventory = inventory::Inventory::load().handle_err(location!())?;
    let mut last_snapshot: Vec<String> = Vec::new();
    let mut missing_namespaces = HashMap::<String, bool>::new();
    let mut last_docker_error = None;
    let mut last_conflict_error = None;
    let mut last_root_error = None;
    let mut last_rpc_error = None;
    let mut last_task_queue_error = None;
    let mut last_source_error = None;
    let mut cached_root_conflicts: Option<(u64, Vec<String>)> = None;
    loop {
        // Report raw local observations; the server joins them against its
        // per-stack config to decide what this node hosts.
        let (mut containers, ids) = match get_running_docker_containers().await {
            Ok(containers) => {
                last_docker_error = None;
                containers
            }
            Err(error) => {
                inventory
                    .replace_sources(Vec::new())
                    .handle_err(location!())?;
                report_services_list_failure(
                    &grpc_server,
                    &mut last_docker_error,
                    error,
                    last_snapshot.len() as u32,
                )
                .await;
                if wait_for_declaration_refresh(&docker_changed).await {
                    cached_root_conflicts = None;
                }
                continue;
            }
        };
        let mut conflict_error = None;
        let mut still_missing = HashMap::new();
        for container in &mut containers {
            match bridge_cache.conflicting_cidrs(&container.real_name).await {
                Ok(Some(conflicts)) => container.conflicting_cidrs = conflicts,
                Ok(None) => {
                    eprintln!(
                        "route-conflict snapshot failed closed: No live namespace for container {}",
                        container.real_name
                    );
                    still_missing.insert(container.real_name.clone(), false);
                    container.conflicting_cidrs = vec!["10.0.0.0/8".to_string()];
                }
                Err(error) => {
                    conflict_error.get_or_insert(error);
                    container.conflicting_cidrs = vec!["10.0.0.0/8".to_string()];
                }
            }
        }
        let mut newly_persistent =
            pending_namespace_alerts(&missing_namespaces, &mut still_missing);
        missing_namespaces = still_missing;
        if !newly_persistent.is_empty() {
            newly_persistent.sort_unstable();
            if send_services_list_failure(
                &grpc_server,
                format!(
                    "No live namespace on consecutive Docker inventories: {}",
                    newly_persistent.join(", ")
                ),
                containers.len() as u32,
            )
            .await
            {
                for name in newly_persistent {
                    missing_namespaces.insert(name, true);
                }
            }
        }
        if let Some(error) = conflict_error {
            report_services_list_failure(
                &grpc_server,
                &mut last_conflict_error,
                format!("route-conflict snapshot failed closed: {error}"),
                containers.len() as u32,
            )
            .await;
        } else {
            last_conflict_error = None;
        }
        let conflict_revision = bridge_cache.conflict_revision();
        let root_conflicts = match &cached_root_conflicts {
            Some((revision, conflicts)) if *revision == conflict_revision => Ok(conflicts.clone()),
            None | Some(_) => conflicting_cidrs(&rtnetlink).await,
        };
        let conflicting_cidrs = match root_conflicts {
            Ok(conflicts) => {
                last_root_error = None;
                cached_root_conflicts = Some((conflict_revision, conflicts.clone()));
                conflicts
            }
            Err(error) => {
                report_services_list_failure(
                    &grpc_server,
                    &mut last_root_error,
                    error,
                    containers.len() as u32,
                )
                .await;
                cached_root_conflicts = None;
                vec!["10.0.0.0/8".to_string()]
            }
        };
        let (reader, processes) = tokio::task::spawn_blocking(move || {
            let result = inventory.snapshot(&ids);
            (inventory, result)
        })
        .await
        .handle_err(location!())?;
        inventory = reader;
        if bridge_cache.conflict_revision() != conflict_revision {
            cached_root_conflicts = None;
            continue;
        }
        let report = ServiceReport {
            containers,
            processes: processes.handle_err(location!())?,
            conflicting_cidrs,
        };

        let num_services = (report.containers.len() + report.processes.len()) as u32;

        // canonical snapshot for change detection (order-independent)
        let mut snapshot: Vec<String> = report
            .containers
            .iter()
            .map(|c| format!("c:{}|{}", c.match_key, c.real_name))
            .chain(
                report
                    .processes
                    .iter()
                    .map(|l| format!("p:{:?}|{}", l.container, l.path)),
            )
            .collect();
        snapshot.sort_unstable();

        // send observations to gRPC server; response carries the trigger ports
        // attached to the services the server matched us to.
        match grpc_server.services_list(report).await {
            Err(e) => {
                inventory
                    .replace_sources(Vec::new())
                    .handle_err(location!())?;
                report_services_list_failure(&grpc_server, &mut last_rpc_error, e, num_services)
                    .await;
            }
            Ok(response) => {
                last_rpc_error = None;
                let firewall_result = firewall_allow_ports.lock().unwrap().update_ingress(
                    &response.ingress_allow_tcp_ports,
                    &response.ingress_allow_udp_ports,
                );
                if let Err(e) = firewall_result {
                    eprintln!("Failed to refresh eBPF ingress ports: {e:?}");
                    let _ = grpc_server
                        .report_event(AgentEvent {
                            event: Some(AgentEventKind::FirewallRulesLoadFailed(
                                AgentFirewallRulesLoadFailed {
                                    path: "ebpf ingress ports".to_string(),
                                    error_message: format!("{e:?}"),
                                },
                            )),
                        })
                        .await;
                }
                if snapshot != last_snapshot {
                    last_snapshot = snapshot;
                    #[cfg(debug_assertions)]
                    let grpc = grpc_server.clone();
                    #[cfg(debug_assertions)]
                    tokio::spawn(async move {
                        let _ = grpc
                            .report_event(AgentEvent {
                                event: Some(AgentEventKind::ServicesListUpdated(
                                    AgentServicesListUpdated { num_services },
                                )),
                            })
                            .await;
                    });
                }

                // One port may be claimed by several services on this node, so
                // each maps to a list of owners rather than a single service.
                let mut trigger_owners: TriggerMap = HashMap::new();
                for st in response.service_triggers {
                    for port in st.ports {
                        let Ok(port) = u16::try_from(port) else {
                            eprintln!("server returned invalid trigger port {port}; skipping");
                            continue;
                        };
                        trigger_owners.entry(port).or_default().push(TriggerOwner {
                            service: st.service_name.clone(),
                            containers: st.containers.clone(),
                        });
                    }
                }
                if let Err(error) = source_queues
                    .reconcile(
                        &mut inventory,
                        response.sources,
                        &response.process_containers,
                        response.process_egress,
                        &mut trigger_owners,
                    )
                    .await
                {
                    inventory
                        .replace_sources(Vec::new())
                        .handle_err(location!())?;
                    report_services_list_failure(
                        &grpc_server,
                        &mut last_source_error,
                        format!("Process source interception: {error}"),
                        num_services,
                    )
                    .await;
                } else {
                    last_source_error = None;
                }
                let mut local = response.local_encrypted_egress_containers;
                local.retain(|name| !response.process_containers.contains(name));
                if let Err(error) = task_queues
                    .reconcile(&bridge_cache, &local, &trigger_owners)
                    .await
                {
                    report_services_list_failure(
                        &grpc_server,
                        &mut last_task_queue_error,
                        format!("Task egress interception: {error}"),
                        num_services,
                    )
                    .await;
                } else {
                    last_task_queue_error = None;
                }
                if config_tx.send(trigger_owners).is_err() {
                    // observer task gone; nothing more to do here
                    return Ok(());
                }
            }
        }

        // Wait up to 10 s before re-declaring, but cut the wait short on a
        // docker container start/die — that's what populates the ipset for
        // a freshly-started task before its app dials a trigger port.
        if wait_for_declaration_refresh(&docker_changed).await {
            cached_root_conflicts = None;
        }
    }
}

async fn report_services_list_failure(
    grpc: &NullnetGrpcInterface,
    previous: &mut Option<(String, std::time::Instant)>,
    message: String,
    num_services: u32,
) {
    eprintln!("service declaration refresh failed: {message}");
    if previous
        .as_ref()
        .is_some_and(|(last, when)| last == &message && when.elapsed() < Duration::from_secs(300))
    {
        return;
    }
    if send_services_list_failure(grpc, message.clone(), num_services).await {
        *previous = Some((message, std::time::Instant::now()));
    }
}

fn pending_namespace_alerts(
    previous: &HashMap<String, bool>,
    current: &mut HashMap<String, bool>,
) -> Vec<String> {
    let mut pending = Vec::new();
    for (name, reported) in current {
        if let Some(&acked) = previous.get(name) {
            *reported = acked;
            if !acked {
                pending.push(name.clone());
            }
        }
    }
    pending
}

async fn send_services_list_failure(
    grpc: &NullnetGrpcInterface,
    error_message: String,
    num_services: u32,
) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_secs(1),
            grpc.report_event(AgentEvent {
                event: Some(AgentEventKind::ServicesListUpdateFailed(
                    AgentServicesListUpdateFailed {
                        error_message,
                        num_services,
                    },
                )),
            })
        )
        .await,
        Ok(Ok(()))
    )
}

async fn wait_for_declaration_refresh(docker_changed: &Notify) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(10)) => false,
        _ = docker_changed.notified() => true,
    }
}

/// Report running and paused containers, using Swarm labels when present.
type DockerReport = (Vec<Container>, HashMap<String, String>);
async fn get_running_docker_containers() -> Result<DockerReport, String> {
    let output = docker::run(
        &[
            "ps",
            "--no-trunc",
            "--format",
            "{{.Names}}\t{{.Label \"com.docker.swarm.service.name\"}}\t{{.State}}\t{{.ID}}",
        ],
        "docker ps for service discovery",
    )
    .await?;
    Ok(parse_container_report(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

fn parse_container_report(output: &str) -> DockerReport {
    let mut ids = HashMap::new();
    let containers = output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let real_name = parts.next()?.trim();
            if real_name.is_empty() {
                return None;
            }
            let label = parts.next()?.trim();
            let state = parts.next()?.trim();
            ids.insert(parts.next()?.trim().to_owned(), real_name.to_owned());
            Some(Container {
                match_key: if label.is_empty() { real_name } else { label }.to_string(),
                real_name: real_name.to_string(),
                paused: state == "paused",
                conflicting_cidrs: Vec::new(),
            })
        })
        .collect();
    (containers, ids)
}

// fn redirect_stdout_stderr_to_file()
// -> Option<(gag::Redirect<std::fs::File>, gag::Redirect<std::fs::File>)> {
//     let dir = "/var/log/nullnet";
//     std::fs::create_dir_all(dir).handle_err(location!()).ok()?;
//     let timestamp = chrono::Utc::now().format("%Y-%m-%d_%H-%M-%S");
//     let file_path = format!("{dir}/tun_{timestamp}.txt");
//     if let Ok(logs_file) = std::fs::OpenOptions::new()
//         .create(true)
//         .append(true)
//         .open(&file_path)
//     {
//         println!("Writing logs to '{file_path}'");
//         return Some((
//             gag::Redirect::stdout(logs_file.try_clone().ok()?).ok()?,
//             gag::Redirect::stderr(logs_file).ok()?,
//         ));
//     }
//     None
// }

#[cfg(test)]
mod container_report_tests {
    #[test]
    fn missing_namespace_retries_until_reported_and_rearms_after_recovery() {
        let mut previous = super::HashMap::new();
        for (missing, delivered, expected) in [
            (true, false, false),
            (true, false, true),
            (true, true, true),
            (true, false, false),
            (false, false, false),
            (true, false, false),
            (true, true, true),
        ] {
            let mut current = super::HashMap::new();
            if missing {
                current.insert("worker".to_owned(), false);
            }
            let pending = super::pending_namespace_alerts(&previous, &mut current);
            assert_eq!(!pending.is_empty(), expected);
            if delivered {
                for name in pending {
                    current.insert(name, true);
                }
            }
            previous = current;
        }
    }

    #[test]
    fn reports_pause_state_for_standalone_and_swarm() {
        let (report, _) = super::parse_container_report(
            "web\t\trunning\ta\nworker.1.x\tstack_worker\tpaused\tb\n",
        );
        assert_eq!(report.len(), 2);
        assert_eq!(report[0].match_key, "web");
        assert!(!report[0].paused);
        assert_eq!(report[1].match_key, "stack_worker");
        assert!(report[1].paused);
    }
}
