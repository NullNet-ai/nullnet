use crate::events::Event;
use crate::orchestrator::Orchestrator;
use crate::services::clients::Client;
use crate::services::service_info::ServiceInfo;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

pub(crate) enum ServiceChange {
    /// Service removed from config entirely.
    Removed { name: String },
    /// Service's `triggers` changed in config.
    TriggersChanged { name: String },
    /// Service entry-point timeout toggled in config (Some ↔ None).
    ReachabilityChanged { name: String, now_reachable: bool },
    /// All replicas on a specific IP were removed (node disconnected).
    ReplicasRemoved { name: String, ip: IpAddr },
    /// A container default switched between task and process steering.
    SourceModeChanged {
        name: String,
        ip: IpAddr,
        docker_container: Option<String>,
    },
    /// A single replica was removed (host re-registered without this container).
    ReplicaRemoved {
        name: String,
        ip: IpAddr,
        docker_container: Option<String>,
    },
    /// A proxy node disconnected; tear down its ingress connections.
    ProxyDisconnected { ip: IpAddr },
    /// A proxy client's timeout expired; tear down its ingress session.
    ProxyClientTimedOut { name: String, client: Client },
    /// An operator explicitly requested teardown of a proxy session.
    ForceSessionTeardown { name: String, client: Client },
}

enum ProxyFilter<'a> {
    /// All proxy clients on the service.
    All,
    /// Proxy clients tunnelled through a specific proxy IP.
    ByIp(IpAddr),
    /// A single proxy client.
    ByClient(&'a Client),
    /// Proxy clients on a specific service replica (ip + docker).
    OnReplica(IpAddr, Option<&'a str>),
    /// Proxy clients on any service replica at a given IP.
    OnIp(IpAddr),
}

impl ProxyFilter<'_> {
    fn matches(&self, client: &Client, replica_ip: IpAddr, replica_docker: Option<&str>) -> bool {
        if client.is_proxy().is_none() {
            return false;
        }
        match self {
            ProxyFilter::All => true,
            ProxyFilter::ByIp(ip) => client.is_proxy() == Some(*ip),
            ProxyFilter::ByClient(c) => client == *c,
            ProxyFilter::OnReplica(ip, docker) => replica_ip == *ip && replica_docker == *docker,
            ProxyFilter::OnIp(ip) => replica_ip == *ip,
        }
    }
}

pub(crate) fn detect_config_changes(
    current: &HashMap<String, ServiceInfo>,
    loaded: &HashMap<String, ServiceInfo>,
) -> Vec<ServiceChange> {
    let mut changes = Vec::new();

    // services removed from config
    for name in current.keys() {
        if !loaded.contains_key(name) {
            changes.push(ServiceChange::Removed { name: name.clone() });
        }
    }

    // services with changed backends, reachability, or timeout
    for (name, loaded_info) in loaded {
        if let Some(old_info) = current.get(name) {
            if loaded_info.triggers() != old_info.triggers() {
                changes.push(ServiceChange::TriggersChanged { name: name.clone() });
            }
            if loaded_info.timeout().is_some() != old_info.timeout().is_some() {
                // reachability toggled (Some <-> None)
                changes.push(ServiceChange::ReachabilityChanged {
                    name: name.clone(),
                    now_reachable: loaded_info.timeout().is_some(),
                });
            } else if let (Some(new_timeout), Some(old_timeout)) =
                (loaded_info.timeout(), old_info.timeout())
                && new_timeout != old_timeout
                && new_timeout > 0
                && (old_timeout == 0 || new_timeout < old_timeout)
            {
                // timeout tightened or introduced: expire clients already past the new limit
                if let ServiceInfo::Registered(reg) = old_info {
                    for client in reg.expired_proxy_clients(Duration::from_secs(new_timeout)) {
                        changes.push(ServiceChange::ProxyClientTimedOut {
                            name: name.clone(),
                            client,
                        });
                    }
                }
            }
        }
    }

    changes
}

pub(crate) fn detect_services_list_changes(
    current: &HashMap<String, ServiceInfo>,
    sender_ip: IpAddr,
    service_list: &[(String, Option<u16>, Option<String>)],
) -> Vec<ServiceChange> {
    let mut changes = Vec::new();

    for (name, si) in current {
        let ServiceInfo::Registered(reg) = si else {
            continue;
        };

        for replica in reg.replicas() {
            if replica.ip() != sender_ip {
                continue;
            }
            // Check if this specific replica is still in the sender's list
            let is_in_list = service_list
                .iter()
                .any(|(n, _, dc)| n == name && dc.as_deref() == replica.docker_container());
            if !is_in_list {
                changes.push(ServiceChange::ReplicaRemoved {
                    name: name.clone(),
                    ip: sender_ip,
                    docker_container: replica.docker_container().map(String::from),
                });
            }
        }
    }

    changes
}

pub(crate) fn detect_node_disconnect_changes(
    current: &HashMap<String, ServiceInfo>,
    disconnected_ip: IpAddr,
) -> Vec<ServiceChange> {
    let mut changes: Vec<ServiceChange> = current
        .iter()
        .filter_map(|(name, si)| {
            if let ServiceInfo::Registered(reg) = si
                && reg.has_replica_on_ip(disconnected_ip)
            {
                return Some(ServiceChange::ReplicasRemoved {
                    name: name.clone(),
                    ip: disconnected_ip,
                });
            }
            None
        })
        .collect();

    let has_proxy_clients = current.iter().any(|(_, si)| {
        if let ServiceInfo::Registered(reg) = si {
            reg.replicas().iter().any(|replica| {
                replica
                    .clients()
                    .keys()
                    .any(|c| c.is_proxy() == Some(disconnected_ip))
            })
        } else {
            false
        }
    });
    if has_proxy_clients {
        changes.push(ServiceChange::ProxyDisconnected {
            ip: disconnected_ip,
        });
    }

    changes
}

// --- Teardown helpers ---

async fn teardown_invalidated_service(
    invalidated_service: &str,
    is_failed: bool,
    services: &mut HashMap<String, ServiceInfo>,
    orchestrator: &Orchestrator,
) {
    let backend_dependents: Vec<String> = services
        .iter()
        .filter(|(service_name, si)| {
            service_name.as_str() != invalidated_service
                && matches!(si, ServiceInfo::Registered(_))
                && si
                    .triggers()
                    .values()
                    .any(|peer| peer == invalidated_service)
        })
        .map(|(service_name, _)| service_name.clone())
        .collect();

    teardown_proxy_sessions(
        invalidated_service,
        services,
        orchestrator,
        ProxyFilter::All,
    )
    .await;
    teardown_all_backend_edges_for(invalidated_service, None, services, orchestrator).await;
    for name in backend_dependents {
        teardown_all_backend_edges_for(&name, Some(invalidated_service), services, orchestrator)
            .await;
    }

    if is_failed && let Some(si @ ServiceInfo::Registered(_)) = services.get(invalidated_service) {
        let triggers = si.triggers().clone();
        let timeout = si.timeout();
        let max_nets = si.max_networks();
        let protocol = si.protocol();
        let listen_port = si.listen_port();
        let egress_policy = si.egress_policy().clone();
        let ingress_policy = si.ingress_policy().clone();
        let pausable = si.pausable();
        services.insert(
            invalidated_service.to_string(),
            ServiceInfo::new(
                triggers,
                timeout,
                max_nets,
                protocol,
                listen_port,
                egress_policy,
                ingress_policy,
            )
            .with_pausable(pausable),
        );
    }
}

/// Tear down proxy sessions on a service, filtered by `proxy_filter`.
async fn teardown_proxy_sessions(
    name: &str,
    services: &mut HashMap<String, ServiceInfo>,
    orchestrator: &Orchestrator,
    proxy_filter: ProxyFilter<'_>,
) {
    let Some(ServiceInfo::Registered(reg)) = services.get(name) else {
        return;
    };

    let mut proxy_teardowns = Vec::new();
    for replica in reg.replicas() {
        let ip = replica.ip();
        let docker = replica.docker_container();
        let mut collect = |(client, info): (&Client, &super::clients::ClientInfo)| {
            if !info.is_pending() && proxy_filter.matches(client, ip, docker) {
                proxy_teardowns.push((
                    client.clone(),
                    info.client_ip(),
                    info.net_id(),
                    info.docker_container().cloned(),
                    ip,
                    docker.map(str::to_owned),
                    info.group_carrier().is_some(),
                ));
            }
        };
        if let ProxyFilter::ByClient(client) = proxy_filter {
            if let Some(entry) = replica.clients().get_key_value(client) {
                collect(entry);
            }
        } else {
            replica.clients().iter().for_each(collect);
        }
    }

    // Remove client entries first, then tear down proxy→service networks
    // only if no other client still shares the same net_id.
    if let Some(ServiceInfo::Registered(reg)) = services.get_mut(name) {
        for (client, _, _, _, _, _, _) in &proxy_teardowns {
            reg.remove_client(client);
        }
    }

    // Every torn-down proxy client had its own `session_created`, so each one's
    // history row is closed here — including clients that share a net_id with
    // another. The network teardown below is per-net_id and stays deduped; a
    // row is per-client, and leaving one open would both read as permanently
    // live and let a later reuse of that net id land on it.
    for (client, _, net_id, _, _, _, _) in &proxy_teardowns {
        // Keyed on the client's name — the external peer the row was opened
        // under, not the tunnel's near end (which is the shared proxy host).
        orchestrator
            .sessions
            .close_ingress(*net_id, name, client.name())
            .await;
    }

    let mut torn_down_net_ids = HashSet::new();
    for (_, client_ip, net_id, client_docker, service_ip, service_docker, group) in &proxy_teardowns
    {
        if !torn_down_net_ids.insert(*net_id) {
            continue; // already handled this net_id
        }
        let shared = if let Some(ServiceInfo::Registered(reg)) = services.get(name) {
            reg.has_clients_with_net_id(*net_id)
        } else {
            false
        };
        if !shared {
            orchestrator
                .send_net_teardown_kind(
                    *client_ip,
                    client_docker.clone(),
                    *service_ip,
                    service_docker.clone(),
                    *net_id,
                    *group,
                )
                .await;
            if crate::routine_diagnostics() {
                orchestrator
                    .events
                    .emit(Event::session_torn_down(
                        *net_id,
                        name.to_string(),
                        client_ip.to_string(),
                    ))
                    .await;
            }
        }
    }
}

/// Trigger ports matching the peer and port filters. Each port has its own liveness.
fn matching_trigger_ports(
    initiator_name: &str,
    only_through: Option<&str>,
    only_port: Option<u16>,
    services: &HashMap<String, ServiceInfo>,
) -> Vec<u16> {
    let Some(triggers) = services.get(initiator_name).map(ServiceInfo::triggers) else {
        return Vec::new();
    };
    triggers
        .iter()
        .filter(|(port, peer)| {
            only_port.is_none_or(|p| **port == p)
                && only_through.is_none_or(|dep| peer.as_str() == dep)
        })
        .map(|(port, _)| *port)
        .collect()
}

/// One direct edge per matching trigger, rooted at the initiator replica.
fn collect_backend_edges(
    initiator_name: &str,
    initiator_ip: IpAddr,
    initiator_docker: Option<&str>,
    only_through: Option<&str>,
    only_port: Option<u16>,
    services: &HashMap<String, ServiceInfo>,
) -> Vec<(Client, String)> {
    matching_trigger_ports(initiator_name, only_through, only_port, services)
        .into_iter()
        .map(|port| {
            let peer = services[initiator_name].triggers()[&port].clone();
            let client = Client::new_service(
                initiator_name.to_string(),
                initiator_ip,
                initiator_docker.map(String::from),
            );
            (client, peer)
        })
        .collect()
}

/// Release matching backend edges and their session claims.
async fn teardown_backend_edges(
    initiator_name: &str,
    initiator_ip: IpAddr,
    initiator_docker: Option<&str>,
    only_through: Option<&str>,
    only_port: Option<u16>,
    services: &mut HashMap<String, ServiceInfo>,
    orchestrator: &Orchestrator,
) {
    let ports = matching_trigger_ports(initiator_name, only_through, only_port, services);
    let mut edges = Vec::new();
    for port in &ports {
        let key = (
            initiator_name.to_string(),
            initiator_ip,
            initiator_docker.map(String::from),
            *port,
        );
        if !orchestrator.cancel_backend_build(&key).await {
            edges.extend(collect_backend_edges(
                initiator_name,
                initiator_ip,
                initiator_docker,
                only_through,
                Some(*port),
                services,
            ));
        }
    }
    for (client, dep_name) in edges {
        if let Some(ServiceInfo::Registered(dep_reg)) = services.get_mut(&dep_name) {
            dep_reg.release_hold(&client, orchestrator).await;
        }
    }
    // This teardown consumed whatever refcount the trigger sessions on these
    // ports were holding. Dropping the sessions is what stops a later close
    // from decrementing a second time — see `Orchestrator::claim_backend_session`.
    orchestrator
        .forget_backend_sessions(initiator_name, initiator_ip, initiator_docker, &ports)
        .await;
}

/// Release the one refcount a trigger session holds, now that its connections
/// are provably gone. Never a teardown: the same edge may still be held by
/// another trigger port.
pub(crate) async fn release_backend_edge(
    initiator_name: &str,
    initiator_ip: IpAddr,
    initiator_docker: Option<&str>,
    port: u16,
    services: &mut HashMap<String, ServiceInfo>,
    orchestrator: &Orchestrator,
) {
    teardown_backend_edges(
        initiator_name,
        initiator_ip,
        initiator_docker,
        None,
        Some(port),
        services,
        orchestrator,
    )
    .await;
}

/// Tear down every backend edge initiated by any replica of `initiator_name`.
/// `only_through` filters to edges targeting the given dependency.
async fn teardown_all_backend_edges_for(
    initiator_name: &str,
    only_through: Option<&str>,
    services: &mut HashMap<String, ServiceInfo>,
    orchestrator: &Orchestrator,
) {
    let replicas: Vec<(IpAddr, Option<String>)> = match services.get(initiator_name) {
        Some(ServiceInfo::Registered(reg)) => reg
            .replicas()
            .iter()
            .map(|r| (r.ip(), r.docker_container().map(String::from)))
            .collect(),
        _ => vec![],
    };
    for (ip, docker) in replicas {
        teardown_backend_edges(
            initiator_name,
            ip,
            docker.as_deref(),
            only_through,
            None,
            services,
            orchestrator,
        )
        .await;
    }
}

/// Partial replica removal: tear down edges on specific replicas of a service,
/// then remove those replicas.
///
/// Handles both service-to-service and proxy clients on removed replicas.
async fn teardown_partial_replicas(
    name: &str,
    proxy_filter: ProxyFilter<'_>,
    services: &mut HashMap<String, ServiceInfo>,
    orchestrator: &Orchestrator,
) {
    // Service-to-service clients on the affected replicas.
    // Each carries its source replica identity.
    let affected: Vec<Client> = {
        let Some(ServiceInfo::Registered(reg)) = services.get(name) else {
            return;
        };
        match &proxy_filter {
            ProxyFilter::OnIp(ip) => reg.service_clients_on_ip(*ip),
            ProxyFilter::OnReplica(ip, docker) => reg.service_clients_on_replica(*ip, *docker),
            _ => vec![],
        }
    };

    for client in affected {
        if let Some((src_ip, src_docker)) = client.replica_identity() {
            teardown_backend_edges(
                client.name(),
                src_ip,
                src_docker,
                Some(name),
                None,
                services,
                orchestrator,
            )
            .await;
        }
    }

    // Proxy clients on the affected replicas.
    teardown_proxy_sessions(name, services, orchestrator, proxy_filter).await;
}

// --- Main apply function ---

pub(crate) async fn apply_changes(
    changes: Vec<ServiceChange>,
    services: &mut HashMap<String, ServiceInfo>,
    loaded_services: Option<&HashMap<String, ServiceInfo>>,
    orchestrator: &Orchestrator,
    stack: &str,
) {
    for change in changes {
        match change {
            ServiceChange::Removed { name } => {
                if crate::routine_diagnostics() {
                    orchestrator
                        .events
                        .emit(Event::service_unregistered(name.clone(), stack.to_string()))
                        .await;
                }
                teardown_invalidated_service(&name, true, services, orchestrator).await;
                services.remove(&name);
            }
            ServiceChange::TriggersChanged { name } => {
                teardown_all_backend_edges_for(&name, None, services, orchestrator).await;
            }
            ServiceChange::ReachabilityChanged {
                name,
                now_reachable,
            } => {
                orchestrator
                    .events
                    .emit(Event::service_reachability_toggled(
                        name.clone(),
                        stack.to_string(),
                        now_reachable,
                    ))
                    .await;
                teardown_proxy_sessions(&name, services, orchestrator, ProxyFilter::All).await;
                teardown_all_backend_edges_for(&name, None, services, orchestrator).await;
            }
            ServiceChange::ReplicasRemoved { name, ip } => {
                let is_last = if let Some(ServiceInfo::Registered(reg)) = services.get(&name) {
                    reg.replicas().iter().all(|r| r.ip() == ip)
                } else {
                    false
                };

                if is_last {
                    // Last replica gone — config-based cascade to transitive dependents
                    teardown_invalidated_service(&name, true, services, orchestrator).await;
                } else {
                    // Backend edges initiated by replicas of `name` at `ip`
                    let dockers: Vec<Option<String>> =
                        if let Some(ServiceInfo::Registered(reg)) = services.get(&name) {
                            reg.replicas()
                                .iter()
                                .filter(|r| r.ip() == ip)
                                .map(|r| r.docker_container().map(String::from))
                                .collect()
                        } else {
                            vec![]
                        };
                    for docker in dockers {
                        teardown_backend_edges(
                            &name,
                            ip,
                            docker.as_deref(),
                            None,
                            None,
                            services,
                            orchestrator,
                        )
                        .await;
                    }
                    teardown_partial_replicas(&name, ProxyFilter::OnIp(ip), services, orchestrator)
                        .await;
                    if let Some(si) = services.get_mut(&name) {
                        si.remove_replicas_on_ip(ip);
                    }
                }
            }
            ServiceChange::SourceModeChanged {
                name,
                ip,
                docker_container,
            } => {
                teardown_backend_edges(
                    &name,
                    ip,
                    docker_container.as_deref(),
                    None,
                    None,
                    services,
                    orchestrator,
                )
                .await;
            }
            ServiceChange::ReplicaRemoved {
                name,
                ip,
                docker_container,
            } => {
                let is_last = if let Some(ServiceInfo::Registered(reg)) = services.get(&name) {
                    reg.replicas().len() == 1
                } else {
                    false
                };

                if is_last {
                    teardown_invalidated_service(&name, true, services, orchestrator).await;
                } else {
                    // Backend edges initiated by this specific replica
                    teardown_backend_edges(
                        &name,
                        ip,
                        docker_container.as_deref(),
                        None,
                        None,
                        services,
                        orchestrator,
                    )
                    .await;
                    teardown_partial_replicas(
                        &name,
                        ProxyFilter::OnReplica(ip, docker_container.as_deref()),
                        services,
                        orchestrator,
                    )
                    .await;
                    if let Some(si) = services.get_mut(&name) {
                        si.remove_replica(ip, docker_container.as_deref());
                    }
                }
            }
            ServiceChange::ProxyDisconnected { ip } => {
                let proxy_services: Vec<String> = services
                    .iter()
                    .filter(|(_, si)| {
                        if let ServiceInfo::Registered(reg) = si {
                            reg.replicas().iter().any(|replica| {
                                replica.clients().keys().any(|c| c.is_proxy() == Some(ip))
                            })
                        } else {
                            false
                        }
                    })
                    .map(|(name, _)| name.clone())
                    .collect();
                for name in proxy_services {
                    teardown_proxy_sessions(&name, services, orchestrator, ProxyFilter::ByIp(ip))
                        .await;
                }
            }
            ServiceChange::ProxyClientTimedOut { name, client } => {
                routine_log!(
                    "Proxy client '{}' timed out on service '{name}'",
                    client.display_name()
                );
                if crate::routine_diagnostics() {
                    orchestrator
                        .events
                        .emit(Event::proxy_client_timed_out(
                            name.clone(),
                            client.display_name().to_string(),
                        ))
                        .await;
                }
                teardown_proxy_sessions(
                    &name,
                    services,
                    orchestrator,
                    ProxyFilter::ByClient(&client),
                )
                .await;
            }
            ServiceChange::ForceSessionTeardown { name, client } => {
                routine_log!(
                    "Force teardown of proxy client '{}' on service '{name}'",
                    client.display_name()
                );
                teardown_proxy_sessions(
                    &name,
                    services,
                    orchestrator,
                    ProxyFilter::ByClient(&client),
                )
                .await;
            }
        }
    }

    // for config updates: update existing services and insert new ones
    if let Some(loaded) = loaded_services {
        for (name, loaded_info) in loaded {
            services
                .entry(name.clone())
                .and_modify(|existing| {
                    existing.update_from_file(loaded_info);
                })
                .or_insert(loaded_info.clone());
        }
    }
}
