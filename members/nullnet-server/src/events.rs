mod persistence;
#[cfg(test)]
pub(crate) const PERSISTENCE_QUEUE_CAPACITY: usize = persistence::QUEUE_CAPACITY;

use crate::net_id_pool::NetIdAllocationError;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::db::Db;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

pub(crate) fn add_event_summary(event: &mut serde_json::Value) {
    if let Some(summary) = crate::event_summary::event_summary(event) {
        event["summary"] = summary.into();
    }
}

/// Wraps an event with its severity for serialization. Produces a flat JSON
/// object: `{"type":"...","severity":"...","field":...}`.
#[derive(Serialize)]
pub(crate) struct EventEnvelope<'a> {
    pub(crate) severity: Severity,
    #[serde(flatten)]
    pub(crate) event: &'a Event,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum Event {
    #[serde(rename = "event_persistence_overflow")]
    PersistenceOverflow {
        dropped_events: u64,
        timestamp: u64,
    },
    #[serde(rename = "event_persistence_failed")]
    PersistenceFailed {
        error_message: String,
        queued_events: usize,
        timestamp: u64,
    },
    #[serde(rename = "event_persistence_recovered")]
    PersistenceRecovered {
        queued_events: usize,
        timestamp: u64,
    },
    SessionPersistenceOverflow {
        dropped_updates: u64,
        timestamp: u64,
    },
    SessionPersistenceFailed {
        error_message: String,
        queued_updates: usize,
        timestamp: u64,
    },
    SessionPersistenceRecovered {
        queued_updates: usize,
        timestamp: u64,
    },
    NodeConnected {
        ip: String,
        timestamp: u64,
    },
    NodeDisconnected {
        ip: String,
        unavailable_services: Vec<String>,
        timestamp: u64,
    },
    ServiceRegistered {
        name: String,
        stack: String,
        timestamp: u64,
    },
    ServiceUnregistered {
        name: String,
        stack: String,
        timestamp: u64,
    },
    ServiceDeclarationSkipped {
        node: String,
        service: String,
        reason: String,
        timestamp: u64,
    },
    SetupStarted {
        net_id: u32,
        service: String,
        client_ip: String,
        timestamp: u64,
    },
    SetupAck {
        net_id: u32,
        service: String,
        latency_ms: u64,
        timestamp: u64,
    },
    EdgeSetupUnconfirmed {
        net_id: u32,
        service: String,
        timestamp: u64,
    },
    /// An ingress edge finished building but its proxy client had been torn
    /// down meanwhile, so the edge was unwound. Means a teardown
    /// crossed a setup; repeated occurrences point at a timeout shorter than
    /// the time the edge takes to come up.
    IngressOwnerLost {
        stack: String,
        timestamp: u64,
    },
    /// An egress build left a reservation behind and a later trigger reclaimed
    /// it. The reservation is invisible to the topology and to the reaper, so
    /// until it is reclaimed that initiator's egress stays dead — this is the
    /// recovery. Means the earlier build's task died without unwinding; a run of
    /// these points at builds routinely outliving the client's trigger timeout.
    EgressReservationReclaimed {
        service: String,
        initiator_ip: String,
        /// How long the reservation had been stranded, in seconds.
        stranded_secs: u64,
        timestamp: u64,
    },
    /// An edge came up on both hosts but the replica it was built for was gone
    /// by the time it was recorded, so the tunnel was taken back down. Means a
    /// replica moved mid-setup; a run of these points at a flapping service.
    EdgePromotionLost {
        net_id: u32,
        service: String,
        replica_ip: String,
        timestamp: u64,
    },
    SessionCreated {
        net_id: u32,
        service: String,
        client_ip: String,
        timestamp: u64,
    },
    SessionTornDown {
        net_id: u32,
        service: String,
        client_ip: String,
        timestamp: u64,
    },
    /// Cleanup exceeded its deadline. Keep the id reserved until completion
    /// or disconnect rather than colliding with the endpoint's old state.
    NetTeardownUnconfirmed {
        net_id: u32,
        node_ip: String,
        timestamp: u64,
    },
    ObservationChanged {
        stack: String,
        observation_id: i64,
        action: String,
        timestamp: u64,
    },
    ConfigReloaded {
        stack: String,
        timestamp: u64,
    },
    ConfigStackRemoved {
        stack: String,
        timestamp: u64,
    },
    PortMappingConflict {
        stack_a: String,
        service_a: String,
        stack_b: String,
        service_b: String,
        protocol: String,
        listen_port: u16,
        timestamp: u64,
    },
    RouteConflict {
        stack_a: String,
        stack_b: String,
        host: String,
        path: String,
        timestamp: u64,
    },
    /// Two stacks declare or reference the same backend service name.
    /// Name-based lookups carry no stack, so both
    /// stacks are dropped rather than served from an arbitrary one.
    ServiceNameConflict {
        stack_a: String,
        stack_b: String,
        service: String,
        timestamp: u64,
    },
    ServiceReplicaCountChanged {
        service: String,
        stack: String,
        node: String,
        before: usize,
        after: usize,
        timestamp: u64,
    },
    ReplicaUnregistered {
        node: String,
        container: String,
        operation: String,
        persistent: bool,
        timestamp: u64,
    },
    ServiceReachabilityToggled {
        service: String,
        stack: String,
        reachable: bool,
        timestamp: u64,
    },
    ProxyClientTimedOut {
        service: String,
        client_ip: String,
        timestamp: u64,
    },
    MaxNetworksLimitEnforced {
        service: String,
        proxy_ip: String,
        net_id: u32,
        limit: u32,
        timestamp: u64,
    },
    IngressCongestionControlChanged {
        node_ip: String,
        active: bool,
        timestamp: u64,
    },
    IngressCongestionRecoveryStarted {
        node_ip: String,
        timestamp: u64,
    },
    NetIdPoolExhausted {
        service: String,
        client_ip: String,
        timestamp: u64,
    },
    NetIdRouteConflicts {
        service: String,
        first_ip: String,
        second_ip: String,
        timestamp: u64,
    },
    IngressServiceUnregistered {
        stack: String,
        service: String,
        timestamp: u64,
    },
    IngressSetupFailed {
        reason: String,
        service: String,
        client_ip: String,
        timestamp: u64,
    },
    BackendTriggerSetupBailed {
        service: String,
        port: u16,
        timestamp: u64,
    },
    /// A file watcher never started (or died), so changes to what it watched are
    /// no longer picked up for the lifetime of this process.
    FileWatchFailed {
        target: String,
        error_message: String,
        timestamp: u64,
    },

    // --- Client error events ---
    VxlanSetupFailed {
        vxlan_id: u32,
        ns_name: String,
        error_code: i32,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        timestamp: u64,
    },
    VlanSetupFailed {
        vlan_id: u16,
        local_veth: String,
        error_reason: String,
        timestamp: u64,
    },
    VxlanTeardownFailed {
        vxlan_id: u32,
        ns_name: String,
        error_code: i32,
        timestamp: u64,
    },
    VlanTeardownFailed {
        vlan_id: u16,
        error_reason: String,
        timestamp: u64,
    },
    DnatInstallFailed {
        port: u16,
        overlay_ip: String,
        timestamp: u64,
    },
    DnatRemovalFailed {
        port: u16,
        overlay_ip: String,
        timestamp: u64,
    },
    HostMappingFailed {
        hostname: String,
        ip: String,
        docker_container: Option<String>,
        timestamp: u64,
    },
    ControlChannelClosed {
        timestamp: u64,
    },
    ControlChannelAckFailed {
        msg_id: String,
        message_type: String,
        timestamp: u64,
    },
    ServicesListUpdateFailed {
        error_message: String,
        num_services: u32,
        timestamp: u64,
    },
    BackendTriggerSendFailed {
        service_name: String,
        port: u16,
        error_message: String,
        timestamp: u64,
    },
    EgressTriggerSendFailed {
        service_name: String,
        dst_ip: String,
        dst_port: u32,
        error_message: String,
        timestamp: u64,
    },
    GatewayForwardInstallFailed {
        vxlan_id: u32,
        br_net: String,
        timestamp: u64,
    },
    VxlanEnvironmentFailed {
        error_message: String,
        timestamp: u64,
    },
    DeviceEventBypassChanged {
        available: bool,
        detail: String,
        timestamp: u64,
    },
    /// The kernel marked the peer address of an active edge failed, or
    /// subsequently confirmed it reachable again.
    EdgeDataPlaneStatus {
        net_id: u32,
        docker_container: String,
        local_ip: String,
        destination_ip: String,
        reachable: bool,
        signal: String,
        timestamp: u64,
    },
    FirewallRulesLoadFailed {
        path: String,
        error_message: String,
        timestamp: u64,
    },
    ContainerSuspendFailed {
        docker_container: String,
        error_message: String,
        timestamp: u64,
    },
    ContainerResumeFailed {
        docker_container: String,
        error_message: String,
        timestamp: u64,
    },
    /// A held first packet was dropped because the edge never became active in
    /// time. The trigger itself was accepted — this is the setup not landing,
    /// not the RPC failing (see [`Self::BackendTriggerSendFailed`]).
    BackendTriggerSetupTimedOut {
        service_name: String,
        port: u16,
        docker_container: String,
        error_message: String,
        timestamp: u64,
    },
    /// Egress counterpart of [`Self::BackendTriggerSetupTimedOut`]: the held
    /// packet was dropped because steering never went live.
    EgressSteerSetupTimedOut {
        docker_container: String,
        dst_ip: String,
        dst_port: u32,
        error_message: String,
        timestamp: u64,
    },
    /// Egress steering rules could not be installed for a new edge, so the
    /// initiator's held packet will time out and drop.
    EgressSteerInstallFailed {
        vxlan_id: u32,
        docker_container: Option<String>,
        error_message: String,
        timestamp: u64,
    },
    /// An NFQUEUE consumer never started. Trigger detection and egress policy
    /// enforcement are both off on that queue for the rest of the process.
    NfqueueBindFailed {
        queue_id: u32,
        error_message: String,
        timestamp: u64,
    },
    /// The client never subscribed to conntrack `DESTROY` events, so it cannot
    /// see connections closing. Every edge on that node is pinned for the rest
    /// of the process: liveness only ever adds flows, never retires them.
    ConntrackSubscribeFailed {
        error_message: String,
        timestamp: u64,
    },
    /// The TCP MSS clamp could not be installed, so oversized segments can be
    /// silently black-holed once they enter an overlay tunnel.
    MssClampInstallFailed {
        error_message: String,
        timestamp: u64,
    },
    /// An egress country-policy check could not be resolved. The flow is denied
    /// (fail-closed), so this is a drop the operator should see.
    EgressPolicyCheckFailed {
        docker_container: String,
        dst_ip: String,
        error_message: String,
        timestamp: u64,
    },
    /// Conntrack could not be flushed after a policy change, so flows the new
    /// policy denies may keep running until they close on their own.
    ConntrackFlushFailed {
        ip: String,
        error_message: String,
        timestamp: u64,
    },

    // --- Client info events ---
    VxlanSetupCompleted {
        vxlan_id: u32,
        ns_name: String,
        timestamp: u64,
    },
    VlanSetupCompleted {
        vlan_id: u16,
        timestamp: u64,
    },
    ControlChannelEstablished {
        timestamp: u64,
    },
    ServicesListUpdated {
        num_services: u32,
        timestamp: u64,
    },

    // --- Proxy error events ---
    UpstreamLookupFailed {
        service_name: String,
        client_ip: String,
        error_message: String,
        timestamp: u64,
    },
    UpstreamIpParseFailed {
        raw_ip: String,
        service_name: String,
        timestamp: u64,
    },
    ProxyClientNotInet {
        address_family: String,
        timestamp: u64,
    },
    TlsCertificateInvalid {
        domain: String,
        reason: String,
        timestamp: u64,
    },
    TcpListenerBindFailed {
        listen_port: u16,
        service_name: String,
        error_message: String,
        timestamp: u64,
    },
    UdpListenerBindFailed {
        listen_port: u16,
        service_name: String,
        error_message: String,
        timestamp: u64,
    },
    TcpUpstreamConnectFailed {
        service_name: String,
        client_ip: String,
        error_message: String,
        timestamp: u64,
    },
    UdpUpstreamConnectFailed {
        service_name: String,
        client_ip: String,
        error_message: String,
        timestamp: u64,
    },

    /// A proxy opened its certificate stream — i.e. a proxy came up. Paired
    /// with [`Self::ProxyDisconnected`], mirroring the node events.
    ProxyConnected {
        ip: String,
        timestamp: u64,
    },
    ProxyDisconnected {
        ip: String,
        timestamp: u64,
    },

    // --- Certificate events ---
    UiTlsCertificateActive {
        domain: String,
        timestamp: u64,
    },
    UiTlsCertificateUnavailable {
        domain: String,
        reason: String,
        using_self_signed: bool,
        timestamp: u64,
    },
    CertificateInstalled {
        domain: String,
        timestamp: u64,
    },
    CertificateRenewed {
        domain: String,
        timestamp: u64,
    },
    CertificateRemoved {
        domain: String,
        timestamp: u64,
    },
    /// Unattended renewal did not produce a usable certificate. Left unattended
    /// this ends in an expired cert, so it is an error even though the current
    /// one is still serving.
    CertificateRenewalFailed {
        domain: String,
        error_message: String,
        timestamp: u64,
    },
    /// A certificate was issued but its DNS credentials could not be stored, so
    /// unattended renewal will never run for it.
    CertificateCredentialsStoreFailed {
        domain: String,
        error_message: String,
        timestamp: u64,
    },
}

impl Event {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::SessionPersistenceOverflow { .. } => "session_persistence_overflow",
            Self::SessionPersistenceFailed { .. } => "session_persistence_failed",
            Self::SessionPersistenceRecovered { .. } => "session_persistence_recovered",
            Self::PersistenceOverflow { .. } => "event_persistence_overflow",
            Self::PersistenceFailed { .. } => "event_persistence_failed",
            Self::PersistenceRecovered { .. } => "event_persistence_recovered",
            Self::NodeConnected { .. } => "node_connected",
            Self::NodeDisconnected { .. } => "node_disconnected",
            Self::ServiceRegistered { .. } => "service_registered",
            Self::ServiceUnregistered { .. } => "service_unregistered",
            Self::ServiceDeclarationSkipped { .. } => "service_declaration_skipped",
            Self::SetupStarted { .. } => "setup_started",
            Self::SetupAck { .. } => "setup_ack",
            Self::EdgeSetupUnconfirmed { .. } => "edge_setup_unconfirmed",
            Self::EgressReservationReclaimed { .. } => "egress_reservation_reclaimed",
            Self::EdgePromotionLost { .. } => "edge_promotion_lost",
            Self::IngressOwnerLost { .. } => "ingress_owner_lost",
            Self::SessionCreated { .. } => "session_created",
            Self::SessionTornDown { .. } => "session_torn_down",
            Self::NetTeardownUnconfirmed { .. } => "net_teardown_unconfirmed",
            Self::ObservationChanged { .. } => "observation_changed",
            Self::ConfigReloaded { .. } => "config_reloaded",
            Self::ConfigStackRemoved { .. } => "config_stack_removed",
            Self::PortMappingConflict { .. } => "port_mapping_conflict",
            Self::RouteConflict { .. } => "route_conflict",
            Self::ServiceNameConflict { .. } => "service_name_conflict",
            Self::ServiceReplicaCountChanged { .. } => "service_replica_count_changed",
            Self::ReplicaUnregistered { .. } => "replica_unregistered",
            Self::ServiceReachabilityToggled { .. } => "service_reachability_toggled",
            Self::ProxyClientTimedOut { .. } => "proxy_client_timed_out",
            Self::MaxNetworksLimitEnforced { .. } => "max_networks_limit_enforced",
            Self::IngressCongestionControlChanged { .. } => "ingress_congestion_control_changed",
            Self::IngressCongestionRecoveryStarted { .. } => "ingress_congestion_recovery_started",
            Self::NetIdPoolExhausted { .. } => "net_id_pool_exhausted",
            Self::NetIdRouteConflicts { .. } => "net_id_route_conflicts",
            Self::IngressServiceUnregistered { .. } => "ingress_service_unregistered",
            Self::IngressSetupFailed { .. } => "ingress_setup_failed",
            Self::BackendTriggerSetupBailed { .. } => "backend_trigger_setup_bailed",
            Self::FileWatchFailed { .. } => "file_watch_failed",
            Self::BackendTriggerSetupTimedOut { .. } => "backend_trigger_setup_timed_out",
            Self::EgressSteerSetupTimedOut { .. } => "egress_steer_setup_timed_out",
            Self::EgressSteerInstallFailed { .. } => "egress_steer_install_failed",
            Self::NfqueueBindFailed { .. } => "nfqueue_bind_failed",
            Self::ConntrackSubscribeFailed { .. } => "conntrack_subscribe_failed",
            Self::MssClampInstallFailed { .. } => "mss_clamp_install_failed",
            Self::EgressPolicyCheckFailed { .. } => "egress_policy_check_failed",
            Self::ConntrackFlushFailed { .. } => "conntrack_flush_failed",
            Self::ProxyConnected { .. } => "proxy_connected",
            Self::ProxyDisconnected { .. } => "proxy_disconnected",
            Self::CertificateRenewalFailed { .. } => "certificate_renewal_failed",
            Self::CertificateCredentialsStoreFailed { .. } => {
                "certificate_credentials_store_failed"
            }
            Self::VxlanSetupFailed { .. } => "vxlan_setup_failed",
            Self::VlanSetupFailed { .. } => "vlan_setup_failed",
            Self::VxlanTeardownFailed { .. } => "vxlan_teardown_failed",
            Self::VlanTeardownFailed { .. } => "vlan_teardown_failed",
            Self::DnatInstallFailed { .. } => "dnat_install_failed",
            Self::DnatRemovalFailed { .. } => "dnat_removal_failed",
            Self::HostMappingFailed { .. } => "host_mapping_failed",
            Self::ControlChannelClosed { .. } => "control_channel_closed",
            Self::ControlChannelAckFailed { .. } => "control_channel_ack_failed",
            Self::ServicesListUpdateFailed { .. } => "services_list_update_failed",
            Self::BackendTriggerSendFailed { .. } => "backend_trigger_send_failed",
            Self::EgressTriggerSendFailed { .. } => "egress_trigger_send_failed",
            Self::GatewayForwardInstallFailed { .. } => "gateway_forward_install_failed",
            Self::VxlanEnvironmentFailed { .. } => "vxlan_environment_failed",
            Self::DeviceEventBypassChanged { .. } => "device_event_bypass_changed",
            Self::EdgeDataPlaneStatus { .. } => "edge_data_plane_status",
            Self::FirewallRulesLoadFailed { .. } => "firewall_rules_load_failed",
            Self::ContainerSuspendFailed { .. } => "container_suspend_failed",
            Self::ContainerResumeFailed { .. } => "container_resume_failed",
            Self::VxlanSetupCompleted { .. } => "vxlan_setup_completed",
            Self::VlanSetupCompleted { .. } => "vlan_setup_completed",
            Self::ControlChannelEstablished { .. } => "control_channel_established",
            Self::ServicesListUpdated { .. } => "services_list_updated",
            Self::UpstreamLookupFailed { .. } => "upstream_lookup_failed",
            Self::UpstreamIpParseFailed { .. } => "upstream_ip_parse_failed",
            Self::ProxyClientNotInet { .. } => "proxy_client_not_inet",
            Self::TlsCertificateInvalid { .. } => "tls_certificate_invalid",
            Self::TcpListenerBindFailed { .. } => "tcp_listener_bind_failed",
            Self::UdpListenerBindFailed { .. } => "udp_listener_bind_failed",
            Self::TcpUpstreamConnectFailed { .. } => "tcp_upstream_connect_failed",
            Self::UdpUpstreamConnectFailed { .. } => "udp_upstream_connect_failed",
            Self::UiTlsCertificateActive { .. } => "ui_tls_certificate_active",
            Self::UiTlsCertificateUnavailable { .. } => "ui_tls_certificate_unavailable",
            Self::CertificateInstalled { .. } => "certificate_installed",
            Self::CertificateRenewed { .. } => "certificate_renewed",
            Self::CertificateRemoved { .. } => "certificate_removed",
        }
    }

    /// Repeated attempts share a cooldown by incident and reporting node.
    /// Keep client addresses and transient network IDs in the example event.
    fn repeat_scope(&self) -> Option<String> {
        use Event::*;
        Some(match self {
            NetIdPoolExhausted { .. } | GatewayForwardInstallFailed { .. } => String::new(),
            NetIdRouteConflicts {
                service,
                first_ip,
                second_ip,
                ..
            } => format!("{service} {first_ip} {second_ip}"),
            BackendTriggerSetupBailed { service, port, .. } => format!("{service}:{port}"),
            BackendTriggerSendFailed {
                service_name, port, ..
            }
            | BackendTriggerSetupTimedOut {
                service_name, port, ..
            } => format!("{service_name}:{port}"),
            IngressSetupFailed {
                service, reason, ..
            } => format!("{service} {reason}"),
            UpstreamLookupFailed {
                service_name,
                error_message,
                ..
            }
            | EgressTriggerSendFailed {
                service_name,
                error_message,
                ..
            } => format!("{service_name} {}", rpc_failure_class(error_message)),
            EgressPolicyCheckFailed {
                docker_container,
                error_message,
                ..
            } => format!("{docker_container} {}", rpc_failure_class(error_message)),
            UdpUpstreamConnectFailed {
                service_name,
                error_message,
                ..
            } => format!("{service_name} {error_message}"),
            UpstreamIpParseFailed { service_name, .. } => service_name.clone(),
            ProxyClientNotInet { address_family, .. } => address_family.clone(),
            EdgeSetupUnconfirmed { service, .. } => service.clone(),
            NetTeardownUnconfirmed { node_ip, .. } => node_ip.clone(),
            EgressSteerSetupTimedOut {
                docker_container, ..
            }
            | ContainerResumeFailed {
                docker_container, ..
            }
            | ContainerSuspendFailed {
                docker_container, ..
            } => docker_container.clone(),
            EgressSteerInstallFailed {
                docker_container, ..
            } => docker_container.clone().unwrap_or_default(),
            VxlanSetupFailed { error_code, .. } | VxlanTeardownFailed { error_code, .. } => {
                error_code.to_string()
            }
            VlanSetupFailed { error_reason, .. } | VlanTeardownFailed { error_reason, .. } => {
                error_reason.clone()
            }
            DnatInstallFailed { port, .. } | DnatRemovalFailed { port, .. } => port.to_string(),
            HostMappingFailed {
                hostname,
                docker_container,
                ..
            } => format!(
                "{hostname} {}",
                docker_container.as_deref().unwrap_or("<host>")
            ),
            ControlChannelAckFailed { message_type, .. } => message_type.clone(),
            _ => return None,
        })
    }

    pub(crate) fn severity(&self) -> Severity {
        match self {
            Self::VxlanEnvironmentFailed { .. } => Severity::Error,
            Self::DeviceEventBypassChanged {
                available: true, ..
            } => Severity::Info,
            Self::DeviceEventBypassChanged {
                available: false, ..
            } => Severity::Warning,
            Self::EdgeDataPlaneStatus {
                reachable: true, ..
            } => Severity::Info,
            Self::EdgeDataPlaneStatus {
                reachable: false, ..
            } => Severity::Error,
            Self::IngressCongestionControlChanged { active: true, .. } => Severity::Warning,
            Self::IngressCongestionControlChanged { active: false, .. } => Severity::Info,
            Self::IngressCongestionRecoveryStarted { .. } => Severity::Info,
            Self::UiTlsCertificateUnavailable {
                using_self_signed, ..
            } => {
                if *using_self_signed {
                    Severity::Warning
                } else {
                    Severity::Error
                }
            }
            Self::ServiceReplicaCountChanged { after: 0, .. } => Severity::Error,
            Self::ServiceReplicaCountChanged { before, after, .. } if after > before => {
                Severity::Info
            }
            Self::ReplicaUnregistered {
                persistent: false, ..
            }
            | Self::ControlChannelClosed { .. }
            | Self::EdgePromotionLost { .. }
            | Self::IngressOwnerLost { .. }
            | Self::SessionPersistenceRecovered { .. }
            | Self::PersistenceRecovered { .. }
            | Self::NodeConnected { .. }
            | Self::ServiceRegistered { .. }
            | Self::SetupStarted { .. }
            | Self::SetupAck { .. }
            | Self::SessionCreated { .. }
            | Self::SessionTornDown { .. }
            | Self::ProxyClientTimedOut { .. }
            | Self::MaxNetworksLimitEnforced { .. }
            | Self::ObservationChanged { .. }
            | Self::ConfigReloaded { .. }
            | Self::ConfigStackRemoved { .. }
            | Self::ServiceUnregistered { .. }
            | Self::ServiceReachabilityToggled { .. }
            | Self::VxlanSetupCompleted { .. }
            | Self::VlanSetupCompleted { .. }
            | Self::ControlChannelEstablished { .. }
            | Self::ServicesListUpdated { .. }
            | Self::ProxyConnected { .. }
            | Self::UiTlsCertificateActive { .. }
            | Self::CertificateInstalled { .. }
            | Self::CertificateRenewed { .. }
            | Self::CertificateRemoved { .. } => Severity::Info,

            Self::NodeDisconnected { .. }
            | Self::ServiceDeclarationSkipped { .. }
            | Self::ServiceReplicaCountChanged { .. }
            | Self::ReplicaUnregistered {
                persistent: true, ..
            }
            | Self::EgressReservationReclaimed { .. }
            | Self::IngressServiceUnregistered { .. }
            | Self::BackendTriggerSetupBailed { .. }
            | Self::ContainerSuspendFailed { .. }
            | Self::ProxyClientNotInet { .. }
            | Self::ProxyDisconnected { .. } => Severity::Warning,

            Self::SessionPersistenceOverflow { .. }
            | Self::SessionPersistenceFailed { .. }
            | Self::PersistenceOverflow { .. }
            | Self::PersistenceFailed { .. }
            | Self::EdgeSetupUnconfirmed { .. }
            | Self::NetTeardownUnconfirmed { .. }
            | Self::ConntrackFlushFailed { .. }
            | Self::CertificateCredentialsStoreFailed { .. }
            | Self::NetIdPoolExhausted { .. }
            | Self::NetIdRouteConflicts { .. }
            | Self::FileWatchFailed { .. }
            | Self::BackendTriggerSetupTimedOut { .. }
            | Self::EgressSteerSetupTimedOut { .. }
            | Self::EgressSteerInstallFailed { .. }
            | Self::NfqueueBindFailed { .. }
            | Self::ConntrackSubscribeFailed { .. }
            | Self::MssClampInstallFailed { .. }
            | Self::EgressPolicyCheckFailed { .. }
            | Self::CertificateRenewalFailed { .. }
            | Self::IngressSetupFailed { .. }
            | Self::VxlanSetupFailed { .. }
            | Self::VlanSetupFailed { .. }
            | Self::VxlanTeardownFailed { .. }
            | Self::VlanTeardownFailed { .. }
            | Self::DnatInstallFailed { .. }
            | Self::DnatRemovalFailed { .. }
            | Self::HostMappingFailed { .. }
            | Self::ControlChannelAckFailed { .. }
            | Self::ServicesListUpdateFailed { .. }
            | Self::BackendTriggerSendFailed { .. }
            | Self::EgressTriggerSendFailed { .. }
            | Self::GatewayForwardInstallFailed { .. }
            | Self::FirewallRulesLoadFailed { .. }
            | Self::ContainerResumeFailed { .. }
            | Self::UpstreamLookupFailed { .. }
            | Self::UpstreamIpParseFailed { .. }
            | Self::TlsCertificateInvalid { .. }
            | Self::PortMappingConflict { .. }
            | Self::RouteConflict { .. }
            | Self::ServiceNameConflict { .. }
            | Self::TcpListenerBindFailed { .. }
            | Self::UdpListenerBindFailed { .. }
            | Self::TcpUpstreamConnectFailed { .. }
            | Self::UdpUpstreamConnectFailed { .. } => Severity::Error,
        }
    }

    pub(crate) fn node_connected(ip: String) -> Self {
        Self::NodeConnected {
            ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn service_declaration_skipped(
        node: String,
        service: String,
        reason: String,
    ) -> Self {
        Self::ServiceDeclarationSkipped {
            node,
            service,
            reason,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn node_disconnected(ip: String, unavailable_services: Vec<String>) -> Self {
        Self::NodeDisconnected {
            ip,
            unavailable_services,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn service_registered(name: String, stack: String) -> Self {
        Self::ServiceRegistered {
            name,
            stack,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn service_unregistered(name: String, stack: String) -> Self {
        Self::ServiceUnregistered {
            name,
            stack,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn setup_started(net_id: u32, service: String, client_ip: String) -> Self {
        Self::SetupStarted {
            net_id,
            service,
            client_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn setup_ack(net_id: u32, service: String, latency_ms: u64) -> Self {
        Self::SetupAck {
            net_id,
            service,
            latency_ms,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn edge_setup_unconfirmed(net_id: u32, service: String) -> Self {
        Self::EdgeSetupUnconfirmed {
            net_id,
            service,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn ingress_owner_lost(stack: String) -> Self {
        Self::IngressOwnerLost {
            stack,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn edge_promotion_lost(net_id: u32, service: String, replica_ip: String) -> Self {
        Self::EdgePromotionLost {
            net_id,
            service,
            replica_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn session_created(net_id: u32, service: String, client_ip: String) -> Self {
        Self::SessionCreated {
            net_id,
            service,
            client_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn session_torn_down(net_id: u32, service: String, client_ip: String) -> Self {
        Self::SessionTornDown {
            net_id,
            service,
            client_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn net_teardown_unconfirmed(net_id: u32, node_ip: String) -> Self {
        Self::NetTeardownUnconfirmed {
            net_id,
            node_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn observation_changed(stack: String, observation_id: i64, action: &str) -> Self {
        Self::ObservationChanged {
            stack,
            observation_id,
            action: action.to_string(),
            timestamp: now_secs(),
        }
    }

    pub(crate) fn config_reloaded(stack: String) -> Self {
        Self::ConfigReloaded {
            stack,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn config_stack_removed(stack: String) -> Self {
        Self::ConfigStackRemoved {
            stack,
            timestamp: now_secs(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn port_mapping_conflict(
        stack_a: String,
        service_a: String,
        stack_b: String,
        service_b: String,
        protocol: String,
        listen_port: u16,
    ) -> Self {
        Self::PortMappingConflict {
            stack_a,
            service_a,
            stack_b,
            service_b,
            protocol,
            listen_port,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn route_conflict(
        stack_a: String,
        stack_b: String,
        host: String,
        path: String,
    ) -> Self {
        Self::RouteConflict {
            stack_a,
            stack_b,
            host,
            path,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn service_name_conflict(stack_a: String, stack_b: String, service: String) -> Self {
        Self::ServiceNameConflict {
            stack_a,
            stack_b,
            service,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn replica_count(
        service: String,
        stack: String,
        node: String,
        before: usize,
        after: usize,
    ) -> Self {
        Self::ServiceReplicaCountChanged {
            service,
            stack,
            node,
            before,
            after,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn replica_unregistered(
        node: String,
        container: String,
        operation: String,
        persistent: bool,
    ) -> Self {
        Self::ReplicaUnregistered {
            node,
            container,
            operation,
            persistent,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn service_reachability_toggled(
        service: String,
        stack: String,
        reachable: bool,
    ) -> Self {
        Self::ServiceReachabilityToggled {
            service,
            stack,
            reachable,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn proxy_client_timed_out(service: String, client_ip: String) -> Self {
        Self::ProxyClientTimedOut {
            service,
            client_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn max_networks_limit_enforced(
        service: String,
        proxy_ip: String,
        net_id: u32,
        limit: u32,
    ) -> Self {
        Self::MaxNetworksLimitEnforced {
            service,
            proxy_ip,
            net_id,
            limit,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn ingress_congestion_control_changed(node_ip: String, active: bool) -> Self {
        Self::IngressCongestionControlChanged {
            node_ip,
            active,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn ingress_congestion_recovery_started(node_ip: String) -> Self {
        Self::IngressCongestionRecoveryStarted {
            node_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn net_id_pool_exhausted(service: String, client_ip: String) -> Self {
        Self::NetIdPoolExhausted {
            service,
            client_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn net_id_route_conflicts(
        service: String,
        first_ip: String,
        second_ip: String,
    ) -> Self {
        Self::NetIdRouteConflicts {
            service,
            first_ip,
            second_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn ingress_unregistered(stack: String, service: String) -> Self {
        Self::IngressServiceUnregistered {
            stack,
            service,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn ingress_setup_failed(service: String, client_ip: String, reason: String) -> Self {
        Self::IngressSetupFailed {
            reason,
            service,
            client_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn backend_trigger_setup_bailed(service: String, port: u16) -> Self {
        Self::BackendTriggerSetupBailed {
            service,
            port,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn vxlan_setup_failed(
        vxlan_id: u32,
        ns_name: String,
        error_code: i32,
        detail: Option<String>,
    ) -> Self {
        Self::VxlanSetupFailed {
            vxlan_id,
            ns_name,
            error_code,
            detail,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn vlan_setup_failed(
        vlan_id: u16,
        local_veth: String,
        error_reason: String,
    ) -> Self {
        Self::VlanSetupFailed {
            vlan_id,
            local_veth,
            error_reason,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn vxlan_teardown_failed(vxlan_id: u32, ns_name: String, error_code: i32) -> Self {
        Self::VxlanTeardownFailed {
            vxlan_id,
            ns_name,
            error_code,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn vlan_teardown_failed(vlan_id: u16, error_reason: String) -> Self {
        Self::VlanTeardownFailed {
            vlan_id,
            error_reason,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn dnat_install_failed(port: u16, overlay_ip: String) -> Self {
        Self::DnatInstallFailed {
            port,
            overlay_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn dnat_removal_failed(port: u16, overlay_ip: String) -> Self {
        Self::DnatRemovalFailed {
            port,
            overlay_ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn host_mapping_failed(
        hostname: String,
        ip: String,
        docker_container: Option<String>,
    ) -> Self {
        Self::HostMappingFailed {
            hostname,
            ip,
            docker_container,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn control_channel_closed() -> Self {
        Self::ControlChannelClosed {
            timestamp: now_secs(),
        }
    }

    pub(crate) fn control_channel_ack_failed(msg_id: String, message_type: String) -> Self {
        Self::ControlChannelAckFailed {
            msg_id,
            message_type,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn services_list_update_failed(error_message: String, num_services: u32) -> Self {
        Self::ServicesListUpdateFailed {
            error_message,
            num_services,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn backend_trigger_send_failed(
        service_name: String,
        port: u16,
        error_message: String,
    ) -> Self {
        Self::BackendTriggerSendFailed {
            service_name,
            port,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn egress_trigger_send_failed(
        service_name: String,
        dst_ip: String,
        dst_port: u32,
        error_message: String,
    ) -> Self {
        Self::EgressTriggerSendFailed {
            service_name,
            dst_ip,
            dst_port,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn gateway_forward_install_failed(vxlan_id: u32, br_net: String) -> Self {
        Self::GatewayForwardInstallFailed {
            vxlan_id,
            br_net,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn vxlan_environment_failed(error_message: String) -> Self {
        Self::VxlanEnvironmentFailed {
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn device_event_bypass_changed(available: bool, detail: String) -> Self {
        Self::DeviceEventBypassChanged {
            available,
            detail,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn edge_data_plane_status(
        net_id: u32,
        docker_container: String,
        local_ip: String,
        destination_ip: String,
        reachable: bool,
        signal: String,
    ) -> Self {
        Self::EdgeDataPlaneStatus {
            net_id,
            docker_container,
            local_ip,
            destination_ip,
            reachable,
            signal,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn firewall_rules_load_failed(path: String, error_message: String) -> Self {
        Self::FirewallRulesLoadFailed {
            path,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn container_suspend_failed(
        docker_container: String,
        error_message: String,
    ) -> Self {
        Self::ContainerSuspendFailed {
            docker_container,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn container_resume_failed(docker_container: String, error_message: String) -> Self {
        Self::ContainerResumeFailed {
            docker_container,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn vxlan_setup_completed(vxlan_id: u32, ns_name: String) -> Self {
        Self::VxlanSetupCompleted {
            vxlan_id,
            ns_name,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn vlan_setup_completed(vlan_id: u16) -> Self {
        Self::VlanSetupCompleted {
            vlan_id,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn control_channel_established() -> Self {
        Self::ControlChannelEstablished {
            timestamp: now_secs(),
        }
    }

    pub(crate) fn services_list_updated(num_services: u32) -> Self {
        Self::ServicesListUpdated {
            num_services,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn upstream_lookup_failed(
        service_name: String,
        client_ip: String,
        error_message: String,
    ) -> Self {
        Self::UpstreamLookupFailed {
            service_name,
            client_ip,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn upstream_ip_parse_failed(raw_ip: String, service_name: String) -> Self {
        Self::UpstreamIpParseFailed {
            raw_ip,
            service_name,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn proxy_client_not_inet(address_family: String) -> Self {
        Self::ProxyClientNotInet {
            address_family,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn tls_certificate_invalid(domain: String, reason: String) -> Self {
        Self::TlsCertificateInvalid {
            domain,
            reason,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn tcp_listener_bind_failed(
        listen_port: u16,
        service_name: String,
        error_message: String,
    ) -> Self {
        Self::TcpListenerBindFailed {
            listen_port,
            service_name,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn udp_listener_bind_failed(
        listen_port: u16,
        service_name: String,
        error_message: String,
    ) -> Self {
        Self::UdpListenerBindFailed {
            listen_port,
            service_name,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn tcp_upstream_connect_failed(
        service_name: String,
        client_ip: String,
        error_message: String,
    ) -> Self {
        Self::TcpUpstreamConnectFailed {
            service_name,
            client_ip,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn udp_upstream_connect_failed(
        service_name: String,
        client_ip: String,
        error_message: String,
    ) -> Self {
        Self::UdpUpstreamConnectFailed {
            service_name,
            client_ip,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn ui_tls_certificate_active(domain: String) -> Self {
        Self::UiTlsCertificateActive {
            domain,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn ui_tls_certificate_unavailable(
        domain: String,
        reason: String,
        using_self_signed: bool,
    ) -> Self {
        Self::UiTlsCertificateUnavailable {
            domain,
            reason,
            using_self_signed,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn certificate_installed(domain: String) -> Self {
        Self::CertificateInstalled {
            domain,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn certificate_renewed(domain: String) -> Self {
        Self::CertificateRenewed {
            domain,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn certificate_removed(domain: String) -> Self {
        Self::CertificateRemoved {
            domain,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn certificate_renewal_failed(domain: String, error_message: String) -> Self {
        Self::CertificateRenewalFailed {
            domain,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn certificate_credentials_store_failed(
        domain: String,
        error_message: String,
    ) -> Self {
        Self::CertificateCredentialsStoreFailed {
            domain,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn file_watch_failed(target: String, error_message: String) -> Self {
        Self::FileWatchFailed {
            target,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn proxy_connected(ip: String) -> Self {
        Self::ProxyConnected {
            ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn proxy_disconnected(ip: String) -> Self {
        Self::ProxyDisconnected {
            ip,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn backend_trigger_setup_timed_out(
        service_name: String,
        port: u16,
        docker_container: String,
        error_message: String,
    ) -> Self {
        Self::BackendTriggerSetupTimedOut {
            service_name,
            port,
            docker_container,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn egress_reservation_reclaimed(
        service: String,
        initiator_ip: String,
        stranded_secs: u64,
    ) -> Self {
        Self::EgressReservationReclaimed {
            service,
            initiator_ip,
            stranded_secs,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn egress_steer_setup_timed_out(
        docker_container: String,
        dst_ip: String,
        dst_port: u32,
        error_message: String,
    ) -> Self {
        Self::EgressSteerSetupTimedOut {
            docker_container,
            dst_ip,
            dst_port,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn egress_steer_install_failed(
        vxlan_id: u32,
        docker_container: Option<String>,
        error_message: String,
    ) -> Self {
        Self::EgressSteerInstallFailed {
            vxlan_id,
            docker_container,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn nfqueue_bind_failed(queue_id: u32, error_message: String) -> Self {
        Self::NfqueueBindFailed {
            queue_id,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn conntrack_subscribe_failed(error_message: String) -> Self {
        Self::ConntrackSubscribeFailed {
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn mss_clamp_install_failed(error_message: String) -> Self {
        Self::MssClampInstallFailed {
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn egress_policy_check_failed(
        docker_container: String,
        dst_ip: String,
        error_message: String,
    ) -> Self {
        Self::EgressPolicyCheckFailed {
            docker_container,
            dst_ip,
            error_message,
            timestamp: now_secs(),
        }
    }

    pub(crate) fn conntrack_flush_failed(ip: String, error_message: String) -> Self {
        Self::ConntrackFlushFailed {
            ip,
            error_message,
            timestamp: now_secs(),
        }
    }
}

/// One page of persisted events: each entry is the flat envelope JSON
/// (`{"severity":...,"type":...,...fields}`, matching what `EventEnvelope`
/// used to produce) built straight from the stored payload, so callers never
/// need to deserialize back into an `Event`. `next_before_id`, when present,
/// is the cursor for fetching the next (older) page.
pub(crate) struct EventPage {
    pub(crate) events: Vec<serde_json::Value>,
    pub(crate) next_before_id: Option<i64>,
}

struct RegistrationMiss {
    first: Instant,
    warned: bool,
}

impl RegistrationMiss {
    fn observe(&mut self, now: Instant) -> Option<bool> {
        if !self.warned && now.duration_since(self.first) >= Duration::from_secs(10) {
            self.warned = true;
            return Some(true);
        }
        None
    }
}

type RegistrationMisses = lru::LruCache<(IpAddr, Option<String>, Option<String>), RegistrationMiss>;

fn rpc_failure_class(message: &str) -> &str {
    // Tonic's per-request message can contain the client address or target.
    message
        .split_once(", message: ")
        .map_or(message, |(code, _)| code)
}

type RepeatKey = (Option<IpAddr>, &'static str, String);

/// Bounded persistence queue with batched commits and live SSE after commit.
/// Unattached stores only broadcast, as used by in-process orchestrator tests.
#[derive(Clone)]
pub(crate) struct EventStore {
    writer: Arc<OnceLock<persistence::Writer>>,
    registration_misses: Arc<Mutex<RegistrationMisses>>,
    repeated_failures: Arc<nullnet_grpc_lib::FailureReports<RepeatKey>>,
    tx: broadcast::Sender<Event>,
}

impl std::fmt::Debug for EventStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventStore")
            .field("db_attached", &self.writer.get().is_some())
            .finish()
    }
}

impl EventStore {
    pub(crate) fn new() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            writer: Arc::new(OnceLock::new()),
            repeated_failures: Arc::default(),
            registration_misses: Arc::new(Mutex::new(lru::LruCache::new(1024.try_into().unwrap()))),
            tx,
        }
    }

    pub(crate) async fn allocation_failure(
        &self,
        error: NetIdAllocationError,
        service: &str,
        first: IpAddr,
        second: IpAddr,
    ) -> Option<&'static str> {
        let (event, reason) = match error {
            NetIdAllocationError::Exhausted => (
                Event::net_id_pool_exhausted(service.to_string(), first.to_string()),
                "NET ID pool exhausted",
            ),
            NetIdAllocationError::RouteConflicts => (
                Event::net_id_route_conflicts(
                    service.to_string(),
                    first.to_string(),
                    second.to_string(),
                ),
                "No NET ID is compatible with endpoint routes",
            ),
            NetIdAllocationError::ConflictDataUnavailable => {
                eprintln!(
                    "Endpoint route conflict data is unavailable for {service} ({first} -> {second})"
                );
                return None;
            }
        };
        eprintln!("{reason} for {service} ({first} -> {second})");
        self.emit(event).await;
        Some(reason)
    }

    pub(crate) async fn registration_miss(
        &self,
        node: IpAddr,
        container: Option<&str>,
        service: Option<&str>,
        operation: impl FnOnce() -> String,
    ) {
        let operation = operation();
        eprintln!(
            "{operation} denied: no registered replica for {} on {node}",
            container.unwrap_or("<host>")
        );
        let key = (
            node,
            container.map(str::to_owned),
            service.map(str::to_owned),
        );
        let persistent = {
            let mut misses = self.registration_misses.lock().unwrap();
            let now = Instant::now();
            if let Some(miss) = misses.get_mut(&key) {
                miss.observe(now)
            } else {
                misses.put(
                    key,
                    RegistrationMiss {
                        first: now,
                        warned: false,
                    },
                );
                Some(false)
            }
        };
        if let Some(persistent) = persistent {
            self.emit(Event::replica_unregistered(
                node.to_string(),
                container.unwrap_or("<host>").to_string(),
                operation,
                persistent,
            ))
            .await;
        }
    }

    pub(crate) fn replica_registered(&self, node: IpAddr, container: Option<&str>, service: &str) {
        let mut misses = self.registration_misses.lock().unwrap();
        if !misses.is_empty() {
            for scope in [None, Some(service.to_string())] {
                misses.pop(&(node, None, scope.clone()));
                if let Some(name) = container {
                    misses.pop(&(node, Some(name.to_string()), scope));
                }
            }
        }
    }

    /// Attach one bounded, batching writer shared by every store clone.
    pub(crate) fn attach_db(&self, db: Db) {
        self.writer
            .get_or_init(|| persistence::Writer::start(db, self.tx.clone()));
    }

    pub(crate) fn publish_storage_failure(&self, event: Event) {
        let _ = self.tx.send(event);
    }

    pub(crate) async fn emit(&self, event: Event) {
        self.emit_from(None, event).await;
    }

    pub(crate) async fn emit_from(&self, node: Option<IpAddr>, event: Event) {
        if let Some(scope) = event.repeat_scope()
            && !self
                .repeated_failures
                .should_report((node, event.kind(), scope), Instant::now())
        {
            return;
        }
        if let Some(writer) = self.writer.get() {
            writer.emit(event).await;
        } else {
            let _ = self.tx.send(event);
        }
    }

    pub(crate) async fn shutdown(&self) {
        if let Some(writer) = self.writer.get() {
            writer.shutdown().await;
        }
    }

    #[cfg(test)]
    pub(crate) async fn flush(&self) {
        if let Some(writer) = self.writer.get() {
            writer.flush().await;
        }
    }

    /// Most-recent-first page of persisted events, optionally filtered by
    /// kind/severity/time range and cursor-paginated via `before_id`. Returns
    /// an empty page (no error) if no DB has been attached yet.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn query(
        &self,
        kind: Option<&str>,
        severity: Option<Severity>,
        since: Option<i64>,
        until: Option<i64>,
        before_id: Option<i64>,
        limit: i64,
    ) -> EventPage {
        let Some(writer) = self.writer.get() else {
            return EventPage {
                events: vec![],
                next_before_id: None,
            };
        };
        let severity_str = severity.map(Severity::as_str);
        let rows = writer
            .db
            .events()
            .query(kind, severity_str, since, until, before_id, limit)
            .await
            .unwrap_or_default();
        // Another row exists past this page only if it came back full.
        let next_before_id = (rows.len() as i64 >= limit)
            .then(|| rows.last().map(|r| r.id))
            .flatten();
        let events = rows
            .into_iter()
            .map(|row| {
                let obj = serde_json::from_str::<serde_json::Value>(&row.payload)
                    .ok()
                    .and_then(|v| match v {
                        serde_json::Value::Object(map) => Some(map),
                        _ => None,
                    })
                    .unwrap_or_default();
                let mut event = serde_json::Value::Object(obj);
                add_event_summary(&mut event);
                event["severity"] = serde_json::Value::String(row.severity);
                event
            })
            .collect();
        EventPage {
            events,
            next_before_id,
        }
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retry_alerts_ignore_client_churn_and_keep_distinct_nodes_causes_and_transitions() {
        let store = EventStore::new();
        let mut rx = store.subscribe();
        let node = Some(IpAddr::from([10, 0, 0, 1]));
        let other = Some(IpAddr::from([10, 0, 0, 2]));
        for client in 1..=64 {
            store
                .emit_from(
                    node,
                    Event::upstream_lookup_failed(
                        "api".into(),
                        format!("192.0.2.{client}"),
                        tonic::Status::unavailable(format!("target {client}")).to_string(),
                    ),
                )
                .await;
        }
        for (peer, service, cause) in [
            (other, "api", tonic::Code::Unavailable),
            (node, "web", tonic::Code::Unavailable),
            (node, "api", tonic::Code::Internal),
        ] {
            store
                .emit_from(
                    peer,
                    Event::upstream_lookup_failed(
                        service.into(),
                        "192.0.2.1".into(),
                        tonic::Status::new(cause, "test").to_string(),
                    ),
                )
                .await;
        }
        for _ in 0..2 {
            store
                .emit(Event::replica_count(
                    "api".into(),
                    "stack".into(),
                    "node".into(),
                    1,
                    0,
                ))
                .await;
        }
        let kinds: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|e| e.kind())
            .collect();
        assert_eq!(
            kinds,
            [
                "upstream_lookup_failed",
                "upstream_lookup_failed",
                "upstream_lookup_failed",
                "upstream_lookup_failed",
                "service_replica_count_changed",
                "service_replica_count_changed"
            ]
        );
    }

    #[tokio::test]
    async fn policy_and_udp_failures_do_not_alert_for_every_address() {
        let store = EventStore::new();
        let mut rx = store.subscribe();
        for host in 1..=64 {
            let addr = format!("192.0.2.{host}");
            store
                .emit(Event::egress_policy_check_failed(
                    "api.1".into(),
                    addr.clone(),
                    "policy check timed out".into(),
                ))
                .await;
            store
                .emit(Event::udp_upstream_connect_failed(
                    "api".into(),
                    addr,
                    "connect: network unreachable".into(),
                ))
                .await;
        }
        let kinds: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|e| e.kind())
            .collect();
        assert_eq!(
            kinds,
            ["egress_policy_check_failed", "udp_upstream_connect_failed"]
        );
    }

    #[tokio::test]
    async fn repeated_allocation_failures_share_pool_alerts_and_preserve_distinct_conflicts() {
        use NetIdAllocationError::{Exhausted, RouteConflicts};
        let store = EventStore::new();
        let mut rx = store.subscribe();
        let first = IpAddr::from([10, 0, 0, 1]);
        let second = IpAddr::from([10, 0, 0, 2]);
        for service in ["api", "api", "web"] {
            for error in [Exhausted, RouteConflicts] {
                assert!(
                    store
                        .allocation_failure(error, service, first, second)
                        .await
                        .is_some()
                );
            }
        }
        let kinds: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|e| e.kind())
            .collect();
        assert_eq!(
            kinds,
            [
                "net_id_pool_exhausted",
                "net_id_route_conflicts",
                "net_id_route_conflicts"
            ]
        );
    }

    #[tokio::test]
    async fn registration_warning_rearms_only_for_the_matching_service() {
        let store = EventStore::new();
        let mut rx = store.subscribe();
        let node = IpAddr::from([10, 0, 0, 1]);
        let observe = || {
            store.registration_miss(node, None, Some("api"), || {
                "backend trigger for api:80".into()
            })
        };
        observe().await;
        let key = (node, None, Some("api".to_string()));
        store
            .registration_misses
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .first -= Duration::from_secs(11);
        store.replica_registered(node, None, "other");
        observe().await;
        observe().await;
        store.replica_registered(node, None, "api");
        observe().await;
        let levels: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|e| e.severity())
            .collect();
        assert_eq!(levels, [Severity::Info, Severity::Warning, Severity::Info]);
    }

    #[test]
    fn registration_burst_warns_only_when_it_persists() {
        let start = Instant::now();
        let mut miss = RegistrationMiss {
            first: start,
            warned: false,
        };
        for seconds in 0..10 {
            assert_eq!(miss.observe(start + Duration::from_secs(seconds)), None);
        }
        assert_eq!(miss.observe(start + Duration::from_secs(10)), Some(true));
        assert_eq!(miss.observe(start + Duration::from_secs(11)), None);
        assert_eq!(miss.observe(start + Duration::from_secs(71)), None);
        let mut sparse = RegistrationMiss {
            first: start,
            warned: false,
        };
        assert_eq!(sparse.observe(start + Duration::from_secs(90)), Some(true));
    }

    #[test]
    fn edge_data_plane_status_serializes_failure_and_recovery_severity() {
        for (reachable, expected) in [(false, Severity::Error), (true, Severity::Info)] {
            let event = Event::edge_data_plane_status(
                194,
                "api3".into(),
                "10.0.6.19".into(),
                "10.0.6.17".into(),
                reachable,
                if reachable {
                    "neighbor_reachable".into()
                } else {
                    "neighbor_failed".into()
                },
            );
            assert_eq!(event.kind(), "edge_data_plane_status");
            assert_eq!(event.severity(), expected);
            let value = serde_json::to_value(EventEnvelope {
                severity: event.severity(),
                event: &event,
            })
            .unwrap();
            assert_eq!(value["net_id"], 194);
            assert_eq!(value["docker_container"], "api3");
            assert_eq!(value["reachable"], reachable);
        }
    }
}
