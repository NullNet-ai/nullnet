mod lifecycle;

use crate::commands::{RtNetLinkHandle, dnat, egress, nat};
use crate::conntrack::LivenessSets;
use crate::ebpf::{FirewallPeers, NetId};
use crate::egress_policy::{PolicyVerdicts, flush_container_conntrack};
use crate::egress_state::{EgressRecord, EgressState};
use crate::host_mappings::{
    HOSTS_MARKER, HostMappingsState, edit_container_hosts, hosts_file_lock, write_hosts_file,
};
use crate::nfqueue::{BridgeIpCache, source::Target};
use crate::triggers::TriggersState;
use ipnetwork::Ipv4Network;
use nullnet_grpc_lib::NullnetGrpcInterface;
use nullnet_grpc_lib::nullnet_grpc::{
    AgentContainerResumeFailed, AgentContainerSuspendFailed, AgentControlChannelAckFailed,
    AgentControlChannelClosed, AgentDnatInstallFailed, AgentDnatRemovalFailed,
    AgentEgressSteerInstallFailed, AgentGatewayForwardInstallFailed, AgentHostMappingFailed,
    AgentVxlanSetupFailed, AgentVxlanTeardownFailed,
};
#[cfg(debug_assertions)]
use nullnet_grpc_lib::nullnet_grpc::{AgentControlChannelEstablished, AgentVxlanSetupCompleted};
use nullnet_grpc_lib::nullnet_grpc::{
    AgentEvent, ContainerResume, ContainerSuspend, HostMapping, MsgId, VxlanSetup, VxlanTeardown,
    agent_event::Event as AgentEventKind, net_message,
};
use nullnet_liberror::{Error, ErrorHandler, Location, location};
use std::net::Ipv4Addr;
use std::sync::{Arc, PoisonError};
use tokio::sync::mpsc;
use tokio::sync::mpsc::Sender;

/// Fire-and-forget: send an agent event to the server without blocking the caller.
fn fire_event(grpc: &NullnetGrpcInterface, kind: AgentEventKind) {
    let grpc = grpc.clone();
    let event = AgentEvent { event: Some(kind) };
    tokio::spawn(async move {
        let _ = grpc.report_event(event).await;
    });
}

fn egress_source(triggers_state: &TriggersState, container: Option<&str>) -> Option<Ipv4Addr> {
    let source = triggers_state.peek_container_ip(container?, crate::triggers::EGRESS_TRIGGER_PORT);
    (!source.is_unspecified()).then_some(source)
}

/// Confirm a completed control operation. Teardown acknowledgements follow
/// all kernel cleanup so the server can safely reuse the net id.
async fn ack_control(
    outbound: &Sender<MsgId>,
    msg_id: Option<MsgId>,
    grpc: &NullnetGrpcInterface,
    message_type: &str,
) {
    let Some(msg_id) = msg_id else {
        return;
    };
    if outbound.send(msg_id.clone()).await.is_err() {
        fire_event(
            grpc,
            AgentEventKind::ControlChannelAckFailed(AgentControlChannelAckFailed {
                msg_id: msg_id.id,
                message_type: message_type.to_string(),
            }),
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn control_channel(
    server: NullnetGrpcInterface,
    egress_gateway: bool,
    rtnetlink_handle: RtNetLinkHandle,
    triggers_state: Arc<TriggersState>,
    host_mappings_state: Arc<HostMappingsState>,
    firewall_peers: Arc<FirewallPeers>,
    egress_state: Arc<EgressState>,
    bridge_cache: BridgeIpCache,
    policy_verdicts: Arc<PolicyVerdicts>,
    sets: LivenessSets,
) -> Result<(), Error> {
    let (outbound, grpc_rx) = mpsc::channel(64);
    let mut inbound = server
        .control_channel(grpc_rx)
        .await
        .handle_err(location!())?;

    // The firewall is attached and the server has accepted the control stream.
    if let Some(path) = std::env::var_os("NULLNET_READY_FILE") {
        let status = format!("{} {egress_gateway}\n", std::process::id());
        if let Err(error) = tokio::fs::write(path, status).await {
            eprintln!("Failed to publish client readiness: {error}");
        }
    }

    #[cfg(debug_assertions)]
    fire_event(
        &server,
        AgentEventKind::ControlChannelEstablished(AgentControlChannelEstablished {}),
    );

    let lifecycle = lifecycle::LifecycleTasks::default();
    let mut heartbeat_watch = tokio::time::interval(std::time::Duration::from_millis(500));
    let mut heartbeat_valid = None;
    loop {
        let message = tokio::select! {
            message = inbound.message() => match message {
                Ok(Some(message)) => message,
                Ok(None) => break,
                Err(error) => {
                    eprintln!("Control channel from server failed: {error:?}");
                    break;
                }
            },
            _ = heartbeat_watch.tick() => {
                let current = crate::commands::policy::heartbeat_valid();
                if heartbeat_valid.is_some()
                    && current != heartbeat_valid
                    && let Some(valid) = current
                {
                    if valid {
                        eprintln!("Policy control heartbeat restored");
                    } else {
                        fire_event(
                            &server,
                            AgentEventKind::VxlanEnvironmentFailed(
                                nullnet_grpc_lib::nullnet_grpc::AgentVxlanEnvironmentFailed {
                                    error_message:
                                        "Policy transport blocked: control heartbeat expired"
                                            .into(),
                                },
                            ),
                        );
                    }
                }
                heartbeat_valid = current;
                continue;
            }
        };
        let rtnetlink_handle = rtnetlink_handle.clone();
        let outbound = outbound.clone();
        let host_mappings_state = host_mappings_state.clone();
        let server = server.clone();
        let firewall_peers = firewall_peers.clone();
        match message.message {
            Some(net_message::Message::PolicyHeartbeat(heartbeat)) => {
                crate::commands::policy::heartbeat(&heartbeat.server_epoch, &bridge_cache)
                    .await
                    .handle_err(location!())?;
            }
            Some(net_message::Message::VxlanSetup(vxlan_setup)) => {
                let rtnetlink_handle = rtnetlink_handle.clone();
                let bridge_cache = bridge_cache.clone();
                let triggers_state = triggers_state.clone();
                let egress_state = egress_state.clone();
                let sets = sets.clone();
                lifecycle.spawn(vxlan_setup.vxlan_id, async move {
                    let _ = handle_vxlan_setup(
                        vxlan_setup,
                        rtnetlink_handle,
                        outbound,
                        triggers_state,
                        host_mappings_state,
                        server,
                        firewall_peers,
                        egress_state,
                        sets,
                        bridge_cache,
                    )
                    .await;
                });
            }
            Some(net_message::Message::VxlanTeardown(vxlan_teardown)) => {
                let rtnetlink_handle = rtnetlink_handle.clone();
                let bridge_cache = bridge_cache.clone();
                let triggers_state = triggers_state.clone();
                let egress_state = egress_state.clone();
                let sets = sets.clone();
                lifecycle.spawn(vxlan_teardown.vxlan_id, async move {
                    handle_vxlan_teardown(
                        vxlan_teardown,
                        egress_gateway,
                        rtnetlink_handle,
                        triggers_state,
                        outbound,
                        host_mappings_state,
                        server,
                        firewall_peers,
                        egress_state,
                        sets,
                        bridge_cache,
                    )
                    .await;
                });
            }
            Some(net_message::Message::NetReady(ready)) => {
                let triggers_state = triggers_state.clone();
                lifecycle.spawn(ready.net_id, async move {
                    let policy = match crate::commands::policy::ready(ready.net_id).await {
                        Ok(policy) => policy,
                        Err(error) => {
                            eprintln!("Policy readiness for {} failed: {error}", ready.net_id);
                            return;
                        }
                    };
                    if policy {
                        ack_control(&outbound, ready.msg_id, &server, "net_ready").await;
                        return;
                    }
                    if let Err(error) = crate::commands::vxlan::ready(ready.net_id).await {
                        eprintln!("Endpoint readiness for {} failed: {error:?}", ready.net_id);
                        fire_event(
                            &server,
                            AgentEventKind::VxlanSetupFailed(AgentVxlanSetupFailed {
                                vxlan_id: ready.net_id,
                                ns_name: format!("ns_{}_c", ready.net_id),
                                error_code: -1,
                                detail: Some(format!("activate endpoint · {}", error.to_str())),
                            }),
                        );
                        return;
                    }
                    let grpc = server.clone();
                    let published = tokio::task::spawn_blocking(move || {
                        let mut published = true;
                        host_mappings_state.with_vxlan(ready.net_id, |mapping, container| {
                            if add_host_mapping(mapping, container).is_err() {
                                published = false;
                                fire_event(
                                    &grpc,
                                    AgentEventKind::HostMappingFailed(AgentHostMappingFailed {
                                        hostname: mapping.name.clone(),
                                        ip: mapping.ip.clone(),
                                        docker_container: container.map(String::from),
                                    }),
                                );
                            }
                        });
                        published
                    })
                    .await
                    .expect("host mapping publication task panicked");
                    if !published {
                        return;
                    }
                    if triggers_state.mark_ready(ready.net_id) {
                        ack_control(&outbound, ready.msg_id, &server, "net_ready").await;
                    } else {
                        fire_event(
                            &server,
                            AgentEventKind::VxlanSetupFailed(AgentVxlanSetupFailed {
                                vxlan_id: ready.net_id,
                                ns_name: format!("ns_{}_c", ready.net_id),
                                error_code: -1,
                                detail: Some("activate steering · no installed steering".into()),
                            }),
                        );
                        eprintln!("NetReady for {} has no installed steering", ready.net_id);
                    }
                });
            }
            Some(net_message::Message::ContainerSuspend(container_suspend)) => {
                tokio::spawn(async move {
                    handle_container_suspend(container_suspend, server);
                });
            }
            Some(net_message::Message::ContainerResume(container_resume)) => {
                tokio::spawn(async move {
                    let _ = handle_container_resume(container_resume, outbound, server).await;
                });
            }
            Some(net_message::Message::EgressPolicyChanged(_)) => {
                // Re-verdict everything: drop cached verdicts, then flush
                // conntrack for the containers' flows so live connections
                // re-enter the NFQUEUE as NEW — newly-denied ones die there.
                let verdicts = policy_verdicts.clone();
                let cache = bridge_cache.clone();
                let grpc = server.clone();
                let sets = sets.clone();
                tokio::spawn(async move {
                    eprintln!("[egress-policy] policy changed on server; re-verdicting flows");
                    verdicts.clear();
                    flush_container_conntrack(&grpc, cache.policy_ips(), &sets, &cache).await;
                });
            }
            None => {}
        }
    }

    crate::commands::policy::disable()
        .await
        .handle_err(location!())?;

    fire_event(
        &server,
        AgentEventKind::ControlChannelClosed(AgentControlChannelClosed {}),
    );

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_vxlan_setup(
    message: VxlanSetup,
    rtnetlink_handle: RtNetLinkHandle,
    outbound: Sender<MsgId>,
    triggers_state: Arc<TriggersState>,
    host_mappings_state: Arc<HostMappingsState>,
    grpc: NullnetGrpcInterface,
    firewall_peers: Arc<FirewallPeers>,
    egress_state: Arc<EgressState>,
    sets: LivenessSets,
    bridge_cache: BridgeIpCache,
) -> Result<(), Error> {
    let group_message = message.group_transport.is_some().then(|| message.clone());
    let egress_steer = message.egress_steer.unwrap_or(false);
    let egress_intercept = message.egress_intercept.unwrap_or(false);
    let msg_id = &message
        .msg_id
        .ok_or("Missing message ID in VXLAN setup message")
        .handle_err(location!())?;
    let vxlan_id = message.vxlan_id;
    let ns_name = message.ns_name;
    let br_name = message.br_name;
    let ns_net = message
        .ns_net
        .parse::<Ipv4Network>()
        .handle_err(location!())?;
    let br_net = message
        .br_net
        .parse::<Ipv4Network>()
        .handle_err(location!())?;
    let local_ip = message
        .local_ip
        .parse::<Ipv4Addr>()
        .handle_err(location!())?;
    let remote_ip = message
        .remote_ip
        .parse::<Ipv4Addr>()
        .handle_err(location!())?;
    if message.task_egress != ((egress_steer || egress_intercept) && local_ip == remote_ip) {
        return Err("Inconsistent gateway-local egress setup").handle_err(location!());
    }
    let dstport = u16::try_from(message.dstport).handle_err(location!())?;
    let encryption_key: [u8; 32] = message
        .encryption_key
        .try_into()
        .map_err(|_| "VXLAN setup message carried a malformed encryption key")
        .handle_err(location!())
        .inspect_err(|e| {
            fire_event(
                &grpc,
                AgentEventKind::VxlanSetupFailed(AgentVxlanSetupFailed {
                    vxlan_id,
                    ns_name: ns_name.clone(),
                    error_code: -1,
                    detail: Some(format!("validate encryption key · {}", e.to_str())),
                }),
            );
            eprintln!("[vxlan_setup] {}", e.to_str());
        })?;

    // allow this peer's data-plane (VXLAN underlay) traffic through the host
    // firewall before the tunnel comes up, so the first packets aren't dropped.
    if local_ip != remote_ip {
        firewall_peers.add(NetId(vxlan_id), remote_ip);
    }

    // setup VXLAN on this machine (optionally attaching a Docker container)
    #[cfg(debug_assertions)]
    let init_t = std::time::Instant::now();
    let source_container = message.docker_container.as_deref().unwrap_or("");
    let service = message.source_service.as_deref().unwrap_or("");
    let source_key = crate::nfqueue::source::key(source_container, service);
    let process_egress = egress_steer
        && !triggers_state
            .peek_container_ip(&source_key, crate::triggers::EGRESS_TRIGGER_PORT)
            .is_unspecified();
    let vxlan_params = crate::commands::vxlan::VxlanSetupParams {
        vxlan_id,
        ns_name: ns_name.clone(),
        ns_net,
        br_name: br_name.clone(),
        br_net,
        local_ip,
        remote_ip,
        key_hex: hex_encode(&encryption_key),
        dstport,
        // A colocated encrypted gateway receives the original task packet over the encrypted edge.
        // Other egress routes are selected when the Docker packet reaches the host.
        docker_container: if egress_steer && !process_egress && local_ip != remote_ip {
            None
        } else {
            message.docker_container.clone()
        },
    };
    let setup_result = if let Some(group_message) = &group_message {
        crate::commands::policy::setup(group_message, &rtnetlink_handle, &bridge_cache)
            .await
            .handle_err(location!())
    } else {
        crate::commands::vxlan::setup(&rtnetlink_handle, &vxlan_params, &bridge_cache).await
    };
    let error_code = if setup_result.is_err() { -1 } else { 0 };
    if let Err(e) = &setup_result {
        fire_event(
            &grpc,
            AgentEventKind::VxlanSetupFailed(AgentVxlanSetupFailed {
                vxlan_id,
                ns_name: ns_name.clone(),
                error_code,
                detail: Some(e.to_str().to_owned()),
            }),
        );
        eprintln!("[vxlan_setup] {}", e.to_str());
    }
    #[cfg(debug_assertions)]
    println!(
        "VXLAN {vxlan_id} {} in {} ms (docker: {})",
        if setup_result.is_ok() {
            "setup completed"
        } else {
            "setup FAILED"
        },
        init_t.elapsed().as_millis(),
        message.docker_container.as_deref().unwrap_or("none"),
    );
    setup_result?;

    // Egress edges install steering (initiator) or interception (proxy) instead
    // of the host-mapping + DNAT path used by proxy/backend edges.
    if egress_steer {
        // Proxy overlay IP (gateway) is carried in host_mapping.ip; our own
        // overlay bridge IP is the SNAT source; the container IP scopes the
        // source-based routing.
        let proxy_gw = message
            .host_mapping
            .as_ref()
            .and_then(|hm| hm.ip.parse::<Ipv4Addr>().ok());
        let snat_src = br_net.ip();
        let local_gateway = local_ip == remote_ip;
        let container_ip = egress_source(&triggers_state, message.docker_container.as_deref());
        if process_egress {
            let result = if let Some(gw) = proxy_gw {
                bridge_cache
                    .source_routes
                    .install(
                        &triggers_state,
                        source_container,
                        service,
                        0,
                        Target {
                            id: vxlan_id,
                            ip: gw,
                            local_output: local_gateway && message.docker_container.is_none(),
                        },
                    )
                    .await
            } else {
                Ok(false)
            };
            let result = if matches!(result, Ok(true))
                && local_gateway
                && message.docker_container.is_some()
                && !bridge_cache.bind_process_egress(&ns_name, ns_net.ip(), source_key.clone())
            {
                Err(std::io::Error::other("missing process egress overlay"))
            } else {
                result
            };
            if !matches!(result, Ok(true)) {
                let error = format!("process egress setup failed: {result:?}");
                fire_event(
                    &grpc,
                    AgentEventKind::EgressSteerInstallFailed(AgentEgressSteerInstallFailed {
                        vxlan_id,
                        docker_container: message.docker_container.clone(),
                        error_message: error.clone(),
                    }),
                );
                return Err(error).handle_err(location!());
            }
        } else {
            match (proxy_gw, container_ip) {
                (Some(gw), Some(cip)) => {
                    let installed = if local_gateway {
                        let container = message
                            .docker_container
                            .as_deref()
                            .ok_or("Missing egress task")
                            .handle_err(location!())?;
                        let ns = bridge_cache
                            .namespace(container)
                            .await
                            .handle_err(location!())?;
                        match bridge_cache
                            .task_routes
                            .install(container, &ns, &format!("{ns_name}-in"), gw)
                            .await
                        {
                            Ok(()) => {
                                bridge_cache.expect_encrypted_egress(
                                    container,
                                    &ns_name,
                                    ns_net.ip(),
                                );
                                true
                            }
                            Err(e) => {
                                eprintln!("Task egress route: {e}");
                                false
                            }
                        }
                    } else {
                        egress::install_steer(
                            &rtnetlink_handle,
                            vxlan_id,
                            &br_name,
                            gw,
                            snat_src,
                            cip,
                        )
                        .await
                    };
                    if !local_gateway {
                        egress_state.record(
                            vxlan_id,
                            EgressRecord::Steer {
                                br_name: br_name.clone(),
                                snat_src,
                                container_ip: cip,
                            },
                        );
                    }
                    if installed {
                        // Record local steering; NetReady releases packets only
                        // after the gateway also acknowledges setup.
                        if let Some(container) = message.docker_container.as_deref() {
                            triggers_state.mark_prepared(
                                container,
                                crate::triggers::EGRESS_TRIGGER_PORT,
                                vxlan_id,
                                gw,
                                cip,
                            );
                        }
                    } else {
                        // Mirrors the DNAT path below: without steering the held
                        // packet is never woken and drops at ACTIVE_TIMEOUT.
                        fire_event(
                            &grpc,
                            AgentEventKind::EgressSteerInstallFailed(
                                AgentEgressSteerInstallFailed {
                                    vxlan_id,
                                    docker_container: message.docker_container.clone(),
                                    error_message: "steer rules failed to install".to_string(),
                                },
                            ),
                        );
                        return Err("egress steering installation failed").handle_err(location!());
                    }
                }
                _ => {
                    eprintln!(
                        "[vxlan_setup] egress steer missing gateway/container_ip \
                     (gw={proxy_gw:?}, cip={container_ip:?}); steering not installed"
                    );
                    fire_event(
                        &grpc,
                        AgentEventKind::EgressSteerInstallFailed(AgentEgressSteerInstallFailed {
                            vxlan_id,
                            docker_container: message.docker_container.clone(),
                            error_message: format!(
                                "missing gateway/container_ip (gw={proxy_gw:?}, cip={container_ip:?})"
                            ),
                        }),
                    );
                    return Err("egress steering has no gateway or source").handle_err(location!());
                }
            }
        }
    } else if egress_intercept {
        egress_state.record(vxlan_id, EgressRecord::Gateway(br_net));
        if let Err(e) = nat::gateway(br_net, true).await {
            eprintln!("[egress] install gateway net {vxlan_id}: {e}");
            fire_event(
                &grpc,
                AgentEventKind::GatewayForwardInstallFailed(AgentGatewayForwardInstallFailed {
                    vxlan_id,
                    br_net: message.br_net.clone(),
                }),
            );
            return Err("gateway forwarding installation failed").handle_err(location!());
        }
    } else if group_message.is_none()
        && let Some(host_mapping) = &message.host_mapping
    {
        // Backend DNAT keeps the trigger address so each new flow remains
        // visible to root conntrack; direct overlay resolution bypasses it.
        if message.dnat_port.is_none() {
            host_mappings_state.record_vxlan(
                vxlan_id,
                host_mapping.clone(),
                message.docker_container.clone(),
            );
            if add_host_mapping(host_mapping, message.docker_container.as_deref()).is_err() {
                fire_event(
                    &grpc,
                    AgentEventKind::HostMappingFailed(AgentHostMappingFailed {
                        hostname: host_mapping.name.clone(),
                        ip: host_mapping.ip.clone(),
                        docker_container: message.docker_container.clone(),
                    }),
                );
                return Err("host mapping installation failed").handle_err(location!());
            }
        }

        // Install scoped DNAT before acknowledging local setup. NetReady
        // releases held packets once the receiving endpoint is also ready.
        if let Some(dnat_port) = message.dnat_port
            && let Ok(dnat_port) = u16::try_from(dnat_port)
            && let Ok(overlay_ip) = host_mapping.ip.parse::<Ipv4Addr>()
        {
            let container_key = message.docker_container.as_deref().unwrap_or("");
            let service = message
                .source_service
                .as_deref()
                .ok_or("missing backend service")
                .handle_err(location!())?;
            let installed = match bridge_cache
                .source_routes
                .install(
                    &triggers_state,
                    container_key,
                    service,
                    dnat_port,
                    Target {
                        id: vxlan_id,
                        ip: overlay_ip,
                        local_output: false,
                    },
                )
                .await
            {
                Ok(true) => true,
                Ok(false)
                    if !container_key.is_empty()
                        && !triggers_state
                            .peek_container_ip(container_key, dnat_port)
                            .is_unspecified() =>
                {
                    dnat::install(
                        &triggers_state,
                        &sets,
                        container_key,
                        dnat_port,
                        vxlan_id,
                        overlay_ip,
                    )
                    .await
                }
                Ok(false) => false,
                Err(error) => {
                    eprintln!("backend output setup failed: {error}");
                    false
                }
            };
            if !installed {
                fire_event(
                    &grpc,
                    AgentEventKind::DnatInstallFailed(AgentDnatInstallFailed {
                        port: u32::from(dnat_port),
                        overlay_ip: overlay_ip.to_string(),
                    }),
                );
                return Err("backend DNAT installation failed").handle_err(location!());
            }
        } else if message.dnat_port.is_some() {
            // Backend-entry edge with a malformed port or host IP — DNAT
            // can't be installed and the trigger waiter on this host will
            // block until `ACTIVE_TIMEOUT` then drop the held packet. Log
            // loudly and surface a structured event instead of silently
            // no-op'ing.
            eprintln!(
                "[vxlan_setup] backend entry malformed: dnat_port={:?}, host_mapping.ip={:?}; \
                 DNAT not installed, trigger waiter will time out",
                message.dnat_port, host_mapping.ip
            );
            fire_event(
                &grpc,
                AgentEventKind::DnatInstallFailed(AgentDnatInstallFailed {
                    port: message.dnat_port.unwrap_or(0),
                    overlay_ip: host_mapping.ip.clone(),
                }),
            );
            return Err("invalid backend DNAT mapping").handle_err(location!());
        }
    }

    // acknowledge message
    if outbound.send(msg_id.clone()).await.is_err() {
        fire_event(
            &grpc,
            AgentEventKind::ControlChannelAckFailed(AgentControlChannelAckFailed {
                msg_id: msg_id.id.clone(),
                message_type: "vxlan_setup".to_string(),
            }),
        );
    }

    #[cfg(debug_assertions)]
    if error_code == 0 {
        fire_event(
            &grpc,
            AgentEventKind::VxlanSetupCompleted(AgentVxlanSetupCompleted { vxlan_id, ns_name }),
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_vxlan_teardown(
    message: VxlanTeardown,
    egress_gateway: bool,
    rtnetlink_handle: RtNetLinkHandle,
    triggers_state: Arc<TriggersState>,
    outbound: Sender<MsgId>,
    host_mappings_state: Arc<HostMappingsState>,
    grpc: NullnetGrpcInterface,
    firewall_peers: Arc<FirewallPeers>,
    egress_state: Arc<EgressState>,
    sets: LivenessSets,
    bridge_cache: BridgeIpCache,
) {
    let ack_id = message.msg_id.clone();
    let group_cleanup_ok = if message.group {
        let result = async {
            crate::commands::policy::retire(&message.ns_name, &bridge_cache).await?;
            if !egress_gateway {
                crate::commands::policy::retire_idle_host().await?;
            }
            Ok::<_, String>(())
        }
        .await;
        match result {
            Ok(()) => true,
            Err(error) => {
                eprintln!("Group revocation failed: {error}");
                false
            }
        }
    } else {
        true
    };
    // reverse egress steering/interception if this was an egress edge
    let mut local_cleanup_ok = group_cleanup_ok;
    if !message.group
        && let Some(rec) = egress_state.take(message.vxlan_id)
    {
        match rec {
            EgressRecord::Steer {
                br_name,
                snat_src,
                container_ip,
            } => {
                local_cleanup_ok =
                    egress::remove_steer(message.vxlan_id, &br_name, snat_src, container_ip).await;
            }
            EgressRecord::Gateway(network) => {
                if let Err(e) = nat::gateway(network, false).await {
                    eprintln!("[egress] remove gateway net {}: {e}", message.vxlan_id);
                    local_cleanup_ok = false;
                }
            }
        }
    }

    // drop this peer's firewall allowance (refcounted; only removed if unused)
    firewall_peers.remove(NetId(message.vxlan_id));

    // Process routes also own port zero (egress) in the originating namespace.
    let mut retry_source = None;
    if !message.group
        && let Some((container, port, overlay_ip, container_ip)) =
            triggers_state.remove_by_vxlan(message.vxlan_id)
        && (port != crate::triggers::EGRESS_TRIGGER_PORT || container.starts_with('/'))
        && !(if container.starts_with('/') {
            bridge_cache
                .source_routes
                .remove(&container, message.vxlan_id)
                .await
                .is_ok()
        } else {
            dnat::remove(&sets, &container, port, overlay_ip, container_ip).await
        })
    {
        if container.starts_with('/') {
            retry_source = Some(container);
        } else {
            local_cleanup_ok = false;
        }
        fire_event(
            &grpc,
            AgentEventKind::DnatRemovalFailed(AgentDnatRemovalFailed {
                port: u32::from(port),
                overlay_ip: overlay_ip.to_string(),
            }),
        );
    }

    // remove host mapping if one was installed at setup
    let net_id = message.vxlan_id;
    local_cleanup_ok &= tokio::task::spawn_blocking(move || {
        host_mappings_state
            .take_vxlan(net_id)
            .is_none_or(|(mapping, container)| {
                remove_host_mapping(&mapping, container.as_deref()).is_ok()
            })
    })
    .await
    .expect("host mapping cleanup task panicked");

    // teardown VXLAN on this machine
    #[cfg(debug_assertions)]
    let init_t = std::time::Instant::now();
    let vxlan_id = message.vxlan_id;
    let ns_name = message.ns_name.clone();

    let vxlan_params = crate::commands::vxlan::VxlanTeardownParams {
        vxlan_id,
        ns_name: ns_name.clone(),
    };
    let teardown_result = if message.group {
        Ok(())
    } else {
        crate::commands::vxlan::teardown(&rtnetlink_handle, &vxlan_params, &bridge_cache).await
    };
    if !local_cleanup_ok || teardown_result.is_err() {
        fire_event(
            &grpc,
            AgentEventKind::VxlanTeardownFailed(AgentVxlanTeardownFailed {
                vxlan_id,
                ns_name,
                error_code: -1,
            }),
        );
        if let Err(e) = &teardown_result {
            eprintln!("[vxlan_teardown] {}", e.to_str());
        }
    }

    if let Some(key) = retry_source {
        tokio::select! {
            () = bridge_cache.source_routes.retry_remove(&key, net_id) => {}
            () = outbound.closed() => return,
        }
    }

    #[cfg(debug_assertions)]
    println!(
        "VXLAN {vxlan_id} {} in {} ms",
        if local_cleanup_ok && teardown_result.is_ok() {
            "teardown completed"
        } else {
            "teardown FAILED"
        },
        init_t.elapsed().as_millis()
    );

    // Acked last: the server frees the net id on this, so every kernel object
    // named after it — links, crypto maps and DNAT — must already
    // be gone.
    if local_cleanup_ok && teardown_result.is_ok() {
        ack_control(&outbound, ack_id, &grpc, "vxlan_teardown").await;
    }
}

/// Pause an idle container. Fire-and-forget: the server marks the replica
/// suspended optimistically, so we only report a structured event on failure.
/// An already-paused container is treated as success (e.g. after a server
/// restart re-issues the command).
fn handle_container_suspend(message: ContainerSuspend, grpc: NullnetGrpcInterface) {
    let container = message.docker_container;
    #[cfg(debug_assertions)]
    let init_t = std::time::Instant::now();
    match docker_action("pause", &container, "is already paused") {
        Ok(()) => {
            #[cfg(debug_assertions)]
            println!(
                "Paused container '{container}' in {} ms",
                init_t.elapsed().as_millis()
            );
        }
        Err(error_message) => fire_event(
            &grpc,
            AgentEventKind::ContainerSuspendFailed(AgentContainerSuspendFailed {
                docker_container: container,
                error_message,
            }),
        ),
    }
}

/// Resume a suspended container, confirm it is actually running, then ack so the
/// server only returns the upstream to the proxy once the service is serving.
/// On any failure we report an event and deliberately do NOT ack — the server's
/// resume wait then times out and surfaces the failure to the proxy.
async fn handle_container_resume(
    message: ContainerResume,
    outbound: Sender<MsgId>,
    grpc: NullnetGrpcInterface,
) -> Result<(), Error> {
    let msg_id = message
        .msg_id
        .ok_or("Missing message ID in container resume message")
        .handle_err(location!())?;
    let container = message.docker_container;
    #[cfg(debug_assertions)]
    let init_t = std::time::Instant::now();

    // unpause (tolerate an already-running container)
    if let Err(error_message) = docker_action("unpause", &container, "is not paused") {
        fire_event(
            &grpc,
            AgentEventKind::ContainerResumeFailed(AgentContainerResumeFailed {
                docker_container: container,
                error_message,
            }),
        );
        return Ok(());
    }

    // confirm it is running and not paused before acking; unpause preserves the
    // listening socket, so a running container is immediately serving.
    if !container_running(&container) {
        fire_event(
            &grpc,
            AgentEventKind::ContainerResumeFailed(AgentContainerResumeFailed {
                docker_container: container,
                error_message: "container not running after unpause".to_string(),
            }),
        );
        return Ok(());
    }

    #[cfg(debug_assertions)]
    println!(
        "Resumed container '{container}' in {} ms",
        init_t.elapsed().as_millis()
    );

    // acknowledge — tells the server the service is serving again
    if outbound.send(msg_id.clone()).await.is_err() {
        fire_event(
            &grpc,
            AgentEventKind::ControlChannelAckFailed(AgentControlChannelAckFailed {
                msg_id: msg_id.id.clone(),
                message_type: "container_resume".to_string(),
            }),
        );
    }

    Ok(())
}

/// Run `docker <action> <container>`, treating a non-zero exit whose stderr
/// contains `benign` (the container is already in the target state) as success.
fn docker_action(action: &str, container: &str, benign: &str) -> Result<(), String> {
    match std::process::Command::new("docker")
        .args([action, container])
        .output()
    {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains(benign) {
                Ok(())
            } else {
                Err(stderr.trim().to_string())
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

/// True when the container is running and not paused.
fn container_running(container: &str) -> bool {
    match std::process::Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{.State.Running}} {{.State.Paused}}",
            container,
        ])
        .output()
    {
        Ok(out) if out.status.success() => {
            String::from_utf8_lossy(&out.stdout).trim() == "true false"
        }
        _ => false,
    }
}

fn add_host_mapping(hm: &HostMapping, docker_container: Option<&str>) -> Result<(), Error> {
    let path = "/etc/hosts";
    // Marked so a restarted process can sweep its predecessor's entries without
    // touching the operator's (see `host_mappings::purge_stale_mappings`).
    let entry = format!("{} {} {HOSTS_MARKER}", hm.ip, hm.name);

    // Serialize against every other mapping change on this same file; the
    // read-modify-write below is only atomic while this is held.
    let lock = hosts_file_lock(docker_container);
    let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);

    if let Some(container) = docker_container {
        // container-targeted: the resolver that needs this name lives inside
        // the container, so write only there and leave the host's file alone.
        // Edited from the host side (see `read_container_hosts`) so a paused
        // container is served just as well as a running one.
        //
        // Bail rather than write on a failed read: treating a missing file as
        // empty content would truncate a live `/etc/hosts` down to this one
        // entry.
        edit_container_hosts(container, |current| {
            upsert_hosts_entry(current, &hm.name, &entry)
        })
        .handle_err(location!())?;
    } else {
        // host-targeted: upsert into the host's /etc/hosts
        let content = std::fs::read_to_string(path).handle_err(location!())?;
        write_hosts_file(
            std::path::Path::new(path),
            &upsert_hosts_entry(&content, &hm.name, &entry),
        )
        .handle_err(location!())?;
    }

    Ok(())
}

fn upsert_hosts_entry(content: &str, name: &str, entry: &str) -> String {
    let mut lines: Vec<String> = content.lines().map(ToString::to_string).collect();
    let mut found = false;
    for line in &mut lines {
        if line.split_whitespace().skip(1).any(|tok| tok == name) {
            *line = entry.to_string();
            found = true;
        }
    }
    if !found {
        lines.push(entry.to_string());
    }
    lines.join("\n") + "\n"
}

fn remove_host_mapping(hm: &HostMapping, docker_container: Option<&str>) -> Result<(), Error> {
    let path = "/etc/hosts";

    let lock = hosts_file_lock(docker_container);
    let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);

    if let Some(container) = docker_container {
        // container-targeted: setup only wrote inside the container, so the
        // matching removal is container-only too. Host-side, so this still
        // works when the container has already been paused — the teardown and
        // the `docker pause` that follows it race, and losing that race used to
        // strand the entry, leaving the name pointing at a dead overlay IP for
        // as long as the container kept being resumed rather than restarted.
        edit_container_hosts(container, |current| {
            remove_hosts_entry(current, &hm.name, &hm.ip)
        })
        .handle_err(location!())?;
    } else {
        // host-targeted: drop this net's line from the host file
        let content = std::fs::read_to_string(path).handle_err(location!())?;
        write_hosts_file(
            std::path::Path::new(path),
            &remove_hosts_entry(&content, &hm.name, &hm.ip),
        )
        .handle_err(location!())?;
    }

    Ok(())
}

/// Drop the line mapping `name`, but only while it still points at `ip`.
///
/// NET IDs are recycled, so a teardown can land after a *newer* net has already
/// re-installed the same name at a different overlay IP (`upsert_hosts_entry`
/// keys on the name alone, which is what makes the replacement correct).
/// Matching the IP too makes the late teardown a no-op instead of deleting a
/// mapping that belongs to a live tunnel.
fn remove_hosts_entry(content: &str, name: &str, ip: &str) -> String {
    let lines: Vec<String> = content
        .lines()
        .filter(|line| {
            let mut tokens = line.split_whitespace();
            let line_ip = tokens.next();
            !(line_ip == Some(ip) && tokens.any(|tok| tok == name))
        })
        .map(ToString::to_string)
        .collect();
    lines.join("\n") + "\n"
}

/// Lowercase hex encoding, used to pass the tunnel's AES key to
/// `commands::vxlan::setup`, which installs the key through native Netlink.
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod failure_tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires root, nnreview0 dummy interface, and the lab TLS server"]
    async fn failed_kernel_teardown_is_not_acknowledged() {
        let grpc = NullnetGrpcInterface::new(
            &crate::env::CONTROL_SERVICE_ADDR,
            *crate::env::CONTROL_SERVICE_PORT,
            std::path::Path::new(&*crate::env::CONTROL_SERVICE_CA_CERT),
        )
        .await
        .unwrap();
        let firewall = crate::ebpf::enable(
            &["nnreview0".into()],
            &crate::ebpf::FirewallConfig {
                server_ip: crate::env::CONTROL_SERVICE_ADDR.parse().unwrap(),
                control_port: *crate::env::CONTROL_SERVICE_PORT,
                egress_gateway: false,
                ingress_tcp: vec![],
                ingress_udp: vec![],
                egress_tcp: vec![],
                egress_udp: vec![],
            },
        )
        .unwrap();
        let (outbound, mut acks) = mpsc::channel(2);
        let setup = handle_vxlan_setup(
            VxlanSetup {
                msg_id: Some(MsgId {
                    id: "review-failed-setup".into(),
                }),
                vxlan_id: 2_000_000,
                ns_name: "ns_2000000_c".into(),
                br_name: "br_2000000_c".into(),
                ns_net: "10.250.0.2/29".into(),
                br_net: "10.250.0.1/29".into(),
                local_ip: "127.0.0.1".into(),
                remote_ip: "127.0.0.1".into(),
                dstport: u32::from(crate::DEFAULT_VXLAN_DSTPORT),
                docker_container: Some("nullnet-review-deliberately-absent".into()),
                ..Default::default()
            },
            RtNetLinkHandle::disconnected(),
            outbound.clone(),
            Arc::default(),
            Arc::default(),
            grpc.clone(),
            firewall.peers.clone(),
            Arc::default(),
            LivenessSets::new(),
            BridgeIpCache::new(),
        )
        .await;
        assert!(setup.is_err());
        assert!(
            acks.try_recv().is_err(),
            "failed setup was acknowledged as completed"
        );
        handle_vxlan_teardown(
            VxlanTeardown {
                msg_id: Some(MsgId {
                    id: "review-failed-teardown".into(),
                }),
                vxlan_id: 2_000_000,
                ns_name: "ns_2000000_c".into(),
                br_name: "br_2000000_c".into(),
                dstport: u32::from(crate::DEFAULT_VXLAN_DSTPORT),
                ..Default::default()
            },
            false,
            RtNetLinkHandle::disconnected(),
            Arc::default(),
            outbound,
            Arc::default(),
            grpc,
            firewall.peers.clone(),
            Arc::default(),
            LivenessSets::new(),
            BridgeIpCache::new(),
        )
        .await;
        assert!(
            acks.try_recv().is_err(),
            "failed kernel cleanup was acknowledged as completed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::triggers::{EGRESS_TRIGGER_PORT, TriggerClaim};

    #[test]
    fn egress_uses_the_source_observed_by_nfqueue() {
        let state = TriggersState::default();
        let source = Ipv4Addr::new(172, 18, 0, 8);
        assert!(matches!(
            state.claim("swarm-task", EGRESS_TRIGGER_PORT, source),
            TriggerClaim::Start(_)
        ));

        assert_eq!(egress_source(&state, Some("swarm-task")), Some(source));
        assert_eq!(egress_source(&state, Some("missing-task")), None);
        assert_eq!(egress_source(&state, None), None);
    }
}
