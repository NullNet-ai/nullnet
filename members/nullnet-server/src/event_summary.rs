use serde_json::Value;

// Read only display fields so historical events also retain their detail line.
pub(crate) fn event_summary(event: &Value) -> Option<String> {
    let field = |key: &str| match &event[key] {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        _ => "—".into(),
    };
    let flag = |key: &str| event[key].as_bool().unwrap_or(false);
    Some(match event["type"].as_str()? {
        "session_persistence_overflow" => format!(
            "{} session updates lost · history recording interrupted",
            field("dropped_updates"),
        ),
        "session_persistence_failed" => format!(
            "{} session updates queued · networking continues · {}",
            field("queued_updates"),
            field("error_message"),
        ),
        "session_persistence_recovered" => format!(
            "Session persistence recovered · {} updates draining",
            field("queued_updates"),
        ),
        "event_persistence_overflow" => format!(
            "{} events dropped because persistence could not keep up",
            field("dropped_events"),
        ),
        "event_persistence_failed" => format!(
            "{} queued · {}",
            field("queued_events"),
            field("error_message"),
        ),
        "event_persistence_recovered" => format!(
            "Persistence recovered · {} events draining",
            field("queued_events"),
        ),
        "node_connected" | "proxy_connected" | "proxy_disconnected" => field("ip"),
        "node_disconnected" => {
            let ip = field("ip");
            let services = event["unavailable_services"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            if services.is_empty() {
                ip
            } else {
                format!("{ip} · unavailable: {services}")
            }
        }
        "service_replica_count_changed" => format!(
            "{}/{} · {} → {} registered replicas · {}",
            field("stack"),
            field("service"),
            field("before"),
            field("after"),
            field("node"),
        ),
        "replica_unregistered" => format!(
            "{} · {} · {} denied while unregistered",
            field("node"),
            field("container"),
            field("operation"),
        ),
        "egress_replica_unregistered" => format!(
            "{} · {} → {} · egress denied while unregistered",
            field("node"),
            field("container"),
            field("dst_ip"),
        ),
        "service_registered" | "service_unregistered" => {
            format!("{} · {}", field("name"), field("stack"),)
        }
        "service_declaration_skipped" => format!(
            "{} · {} · {}",
            field("service"),
            field("node"),
            field("reason"),
        ),
        "setup_started" | "session_created" => format!(
            "net {} · {} ← {}",
            field("net_id"),
            field("service"),
            field("client_ip"),
        ),
        "setup_ack" => format!(
            "net {} · {} · {}ms",
            field("net_id"),
            field("service"),
            field("latency_ms"),
        ),
        "edge_setup_unconfirmed" => format!(
            "net {} · {} · endpoint setup or activation was not confirmed",
            field("net_id"),
            field("service"),
        ),
        "setup_timeout" => format!("net {} · {}", field("net_id"), field("service")),
        "ingress_owner_lost" => format!(
            "{} · ingress edge unwound, its client was gone",
            field("stack"),
        ),
        "egress_reservation_reclaimed" => format!(
            "{} · {} · stranded {}s, egress rebuilt",
            field("service"),
            field("initiator_ip"),
            field("stranded_secs"),
        ),
        "edge_promotion_lost" => format!(
            "net {} · {} · replica {} gone mid-setup",
            field("net_id"),
            field("service"),
            field("replica_ip"),
        ),
        "session_torn_down" => format!(
            "net {} · {} · {}",
            field("net_id"),
            field("service"),
            field("client_ip"),
        ),
        "net_teardown_unconfirmed" => format!(
            "net {} · {} teardown overdue; ID kept reserved",
            field("net_id"),
            field("node_ip"),
        ),
        "observation_changed" => format!(
            "{} · observation #{} {}",
            field("stack"),
            field("observation_id"),
            field("action"),
        ),
        "config_reloaded" | "config_stack_removed" => field("stack"),
        "route_conflict" => format!(
            "{}{} · {} vs {}",
            field("host"),
            field("path"),
            field("stack_a"),
            field("stack_b"),
        ),
        "service_name_conflict" => format!(
            "{} · {} vs {}",
            field("service"),
            field("stack_a"),
            field("stack_b"),
        ),
        "all_replicas_removed" => format!(
            "{} · {} · {}",
            field("service"),
            field("stack"),
            field("ip"),
        ),
        "service_reachability_toggled" => format!(
            "{} · {} · {}",
            field("service"),
            field("stack"),
            if flag("reachable") {
                "reachable"
            } else {
                "unreachable"
            },
        ),
        "proxy_client_timed_out" | "net_id_pool_exhausted" => {
            format!("{} · {}", field("service"), field("client_ip"),)
        }
        "max_networks_limit_enforced" => format!(
            "{} · proxy {} · net {} · limit {}",
            field("service"),
            field("proxy_ip"),
            field("net_id"),
            field("limit"),
        ),
        "ingress_congestion_control_changed" => format!(
            "{} · congestion multiplexing {}",
            field("node_ip"),
            if flag("active") {
                "activated"
            } else {
                "deactivated"
            },
        ),
        "ingress_congestion_recovery_started" => format!(
            "{} · dedicated setup recovery test started",
            field("node_ip"),
        ),
        "ingress_setup_failed" => ["service", "client_ip", "reason"]
            .iter()
            .filter_map(|key| event[*key].as_str())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" · "),
        "ingress_service_unregistered" => format!(
            "{}/{} · ingress requested with no registered replica",
            field("stack"),
            field("service"),
        ),
        "net_id_route_conflicts" => format!(
            "{} · {} ↔ {} · no compatible network ID",
            field("service"),
            field("first_ip"),
            field("second_ip"),
        ),
        "backend_trigger_setup_bailed" => format!("{} · port {}", field("service"), field("port")),
        "file_watch_failed" => format!("{} · {}", field("target"), field("error_message")),
        "port_mapping_conflict" => format!(
            "{}/{} · {}/{} vs {}/{}",
            field("protocol"),
            field("listen_port"),
            field("stack_a"),
            field("service_a"),
            field("stack_b"),
            field("service_b"),
        ),
        "vxlan_setup_failed" if event["detail"].as_str().is_some_and(|s| !s.is_empty()) => {
            format!(
                "vxlan {} · {} · {}",
                field("vxlan_id"),
                field("ns_name"),
                field("detail")
            )
        }
        "vxlan_setup_failed" | "vxlan_teardown_failed" => format!(
            "vxlan {} · {} · code {}",
            field("vxlan_id"),
            field("ns_name"),
            field("error_code"),
        ),
        "vlan_setup_failed" => format!(
            "vlan {} · {} · {}",
            field("vlan_id"),
            field("local_veth"),
            field("error_reason"),
        ),
        "vlan_teardown_failed" => format!("vlan {} · {}", field("vlan_id"), field("error_reason")),
        "dnat_install_failed" | "dnat_removal_failed" => {
            format!("port {} → {}", field("port"), field("overlay_ip"),)
        }
        "host_mapping_failed" => {
            let host = format!("{} → {}", field("hostname"), field("ip"));
            match event["docker_container"].as_str().filter(|s| !s.is_empty()) {
                Some(container) => format!("{host} ({container})"),
                None => host,
            }
        }
        "control_channel_closed" | "control_channel_established" => "—".into(),
        "control_channel_ack_failed" => {
            format!("{} · msg {}", field("message_type"), field("msg_id"),)
        }
        "services_list_update_failed" => format!(
            "{} services · {}",
            field("num_services"),
            field("error_message"),
        ),
        "backend_trigger_send_failed" => format!(
            "{} · port {} · {}",
            field("service_name"),
            field("port"),
            field("error_message"),
        ),
        "egress_trigger_send_failed" => format!(
            "{} → {}:{} · {}",
            field("service_name"),
            field("dst_ip"),
            field("dst_port"),
            field("error_message"),
        ),
        "gateway_forward_install_failed" => {
            format!("vxlan {} · {}", field("vxlan_id"), field("br_net"),)
        }
        "vxlan_environment_failed" | "conntrack_subscribe_failed" | "mss_clamp_install_failed" => {
            field("error_message")
        }
        "device_event_bypass_changed" => format!(
            "Device-event bypass {}: {}",
            if flag("available") {
                "active"
            } else {
                "unavailable"
            },
            field("detail"),
        ),
        "edge_data_plane_status" => format!(
            "net {} · {} · {} → {} · {} ({})",
            field("net_id"),
            field("docker_container"),
            field("local_ip"),
            field("destination_ip"),
            if flag("reachable") {
                "recovered"
            } else {
                "unreachable (likely EHOSTUNREACH)"
            },
            field("signal"),
        ),
        "firewall_rules_load_failed" => format!("{} · {}", field("path"), field("error_message")),
        "container_suspend_failed" | "container_resume_failed" => {
            format!("{} · {}", field("docker_container"), field("error_message"),)
        }
        "backend_trigger_setup_timed_out" => format!(
            "{}:{} · {} · {}",
            field("service_name"),
            field("port"),
            field("docker_container"),
            field("error_message"),
        ),
        "egress_steer_setup_timed_out" => format!(
            "{} → {}:{} · {}",
            field("docker_container"),
            field("dst_ip"),
            field("dst_port"),
            field("error_message"),
        ),
        "egress_steer_install_failed" => format!(
            "vxlan {} · {} · {}",
            field("vxlan_id"),
            event["docker_container"].as_str().unwrap_or("—"),
            field("error_message"),
        ),
        "nfqueue_bind_failed" => {
            format!("queue {} · {}", field("queue_id"), field("error_message"),)
        }
        "egress_policy_check_failed" => format!(
            "{} → {} · {}",
            field("docker_container"),
            field("dst_ip"),
            field("error_message"),
        ),
        "conntrack_flush_failed" => format!("{} · {}", field("ip"), field("error_message")),
        "vxlan_setup_completed" => format!("vxlan {} · {}", field("vxlan_id"), field("ns_name")),
        "vlan_setup_completed" => format!("vlan {}", field("vlan_id")),
        "services_list_updated" => format!("{} services", field("num_services")),
        "upstream_lookup_failed"
        | "tcp_upstream_connect_failed"
        | "udp_upstream_connect_failed" => format!(
            "{} · {} · {}",
            field("service_name"),
            field("client_ip"),
            field("error_message"),
        ),
        "upstream_ip_parse_failed" => format!("{} · {}", field("raw_ip"), field("service_name")),
        "proxy_client_not_inet" => field("address_family"),
        "tls_certificate_invalid" => format!("{} · {}", field("domain"), field("reason")),
        "tcp_listener_bind_failed" | "udp_listener_bind_failed" => format!(
            ":{} · {} · {}",
            field("listen_port"),
            field("service_name"),
            field("error_message"),
        ),
        "ui_tls_certificate_unavailable" => format!(
            "{} · {} · {}",
            field("domain"),
            field("reason"),
            if flag("using_self_signed") {
                "Using self-signed setup certificate"
            } else {
                "Retaining last loaded certificate"
            },
        ),
        "ui_tls_certificate_active"
        | "certificate_installed"
        | "certificate_renewed"
        | "certificate_removed" => field("domain"),
        "certificate_renewal_failed" | "certificate_credentials_store_failed" => {
            format!("{} · {}", field("domain"), field("error_message"),)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Event;

    #[test]
    fn vxlan_setup_summary_accepts_current_and_older_clients() {
        let detail = "install peer route · Interrupted system call (os error 4)";
        let current =
            Event::vxlan_setup_failed(21162, "ns_21162_s".into(), -1, Some(detail.into()));
        let payload = serde_json::to_value(current).unwrap();
        assert_eq!(payload["error_code"], -1);
        assert_eq!(
            event_summary(&payload).unwrap(),
            format!("vxlan 21162 · ns_21162_s · {detail}")
        );

        let old = Event::vxlan_setup_failed(21162, "ns_21162_s".into(), -1, None);
        let payload = serde_json::to_value(old).unwrap();
        assert!(payload.get("detail").is_none());
        assert_eq!(
            event_summary(&payload).as_deref(),
            Some("vxlan 21162 · ns_21162_s · code -1")
        );
    }
}
