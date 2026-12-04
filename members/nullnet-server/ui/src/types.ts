export interface HealthJson {
  status: string;
}

export interface ReplicaJson {
  ip: string;
  port: number | null;
  docker_container?: string;
  active_sessions: number;
  suspended: boolean;
}

export interface ServiceJson {
  name: string;
  registered: boolean;
  replicas: ReplicaJson[];
  triggers: Record<string, string>;
  timeout_secs?: number;
  max_networks?: number;
}

export interface HostedServiceJson {
  name: string;
  stack: string;
}

export interface NodeJson {
  ip: string;
  is_proxy: boolean;
  hosted_services: HostedServiceJson[];
  ingress_groups: {
    dedicated: number;
    multiplexed: number;
  };
  ingress_control: {
    state: IngressControlState;
    state_age_ms: number | null;
    rate_per_sec: number | null;
    tokens: number | null;
    token_capacity: number;
    last_token_shortage_age_ms: number | null;
    source_proxy: string | null;
    recent_states: IngressStateJson[];
  };
  pressure_age_ms: number | null;
  pressure_windows: PressureWindowJson[];
  setup_pressure_age_ms: number | null;
  setup_pressure_windows: SetupPressureWindowJson[];
}

export type IngressControlState = 'normal' | 'multiplexing' | 'recovery';

export interface IngressStateJson {
  state: IngressControlState;
  age_ms: number;
  source_proxy: string;
}

export interface PressureWindowJson {
  age_ms: number;
  duration_ms: number;
  arrivals: number;
  completions: number;
  arrivals_per_sec: number;
  completions_per_sec: number;
  waiters: number;
  mean_wait_us: number;
  trend: 'healthy' | 'growing' | 'neutral';
}

export interface SetupPressureWindowJson {
  age_ms: number;
  duration_ms: number;
  arrivals: number;
  completions: number;
  arrivals_per_sec: number;
  completions_per_sec: number;
  in_flight: number;
  mean_setup_us: number;
  trend: 'healthy' | 'growing' | 'neutral';
}

export interface SessionJson {
  id: number;
  network_id: number;
  client_ip: string;
  client_net: string;
  server_net: string;
  service: string;
  created_at: number;
  country_code?: string;
  asn?: string;
  org?: string;
}

/// One row of the persisted session history (`GET /api/sessions/{stack}/history`).
/// `ended_at` absent means the session is still live. `peer_ip` is the external
/// client for ingress, the external destination for egress, or the destination
/// service name for backend.
export interface SessionRecordJson {
  id: number;
  direction: SessionDirection;
  service: string;
  net_id: number;
  peer_ip: string;
  country_code?: string;
  asn?: string;
  org?: string;
  /// The latest attempt was denied by policy: an egress destination the edge
  /// refused, or an ingress connection the proxy closed before any edge existed
  /// (those rows have no net id and are already ended).
  blocked: boolean;
  started_at: number;
  last_seen: number;
  ended_at?: number;
  detail: SessionDetail;
}

export type SessionDirection = 'ingress' | 'egress' | 'backend';

/// Direction-specific fields, stored as JSON on the row.
export interface SessionDetail {
  recording_interrupted?: boolean;
  setup_ms?: number | null;
  // ingress
  client_net?: string;
  server_net?: string;
  // blocked ingress: denials folded into this row
  attempts?: number;
  // backend
  port?: number;
  // egress/backend
  node_ip?: string;
  container?: string | null;
  proxy_ip?: string;
}

/// Response shape of `GET /api/sessions/{stack}/history` — a most-recent-first
/// page. `next_before_id`, when present, is the cursor to pass back as
/// `before_id` for the next (older) page. `active_count` and `services` describe
/// the whole stack, not the filtered page.
export interface SessionsHistoryPage {
  sessions: SessionRecordJson[];
  next_before_id: number | null;
  services: string[];
  active_count: number;
}

export interface CertJson {
  domain: string;
  expires_at: number | null;
}

export const ALL_SCOPES = [
  'certificates:read',
  'certificates:write',
  'config:read',
  'config:write',
  'sessions:read',
  'sessions:write',
  'nodes:read',
  'events:read',
] as const;

export type Scope = (typeof ALL_SCOPES)[number];

export interface UserJson {
  id: string;
  username: string;
  role: 'admin' | 'user';
  scopes: string[];
  mfa_enabled: boolean;
}

export type Severity = 'info' | 'warning' | 'error';

type WithSeverity = { summary: string; severity: Severity; timestamp: number };

export type EventJson =
  | WithSeverity & { type: 'session_persistence_overflow'; dropped_updates: number }
  | WithSeverity & { type: 'session_persistence_failed'; error_message: string; queued_updates: number }
  | WithSeverity & { type: 'session_persistence_recovered'; queued_updates: number }
  | WithSeverity & { type: 'event_persistence_overflow'; dropped_events: number }
  | WithSeverity & { type: 'event_persistence_failed'; error_message: string; queued_events: number }
  | WithSeverity & { type: 'event_persistence_recovered'; queued_events: number }
  // Existing server events
  | WithSeverity & { type: 'node_connected'; ip: string }
  | WithSeverity & { type: 'node_disconnected'; ip: string; unavailable_services?: string[] }
  | WithSeverity & { type: 'service_registered'; name: string; stack: string }
  | WithSeverity & { type: 'service_unregistered'; name: string; stack: string }
  | WithSeverity & { type: 'service_declaration_skipped'; node: string; service: string; reason: string }
  | WithSeverity & { type: 'setup_started'; net_id: number; service: string; client_ip: string }
  | WithSeverity & { type: 'setup_ack'; net_id: number; service: string; latency_ms: number }
  | WithSeverity & { type: 'edge_setup_unconfirmed'; net_id: number; service: string }
  | WithSeverity & { type: 'setup_timeout'; net_id: number; service: string }
  | WithSeverity & { type: 'ingress_owner_lost'; stack: string }
  | WithSeverity & {
      type: 'egress_reservation_reclaimed'
      service: string
      initiator_ip: string
      stranded_secs: number
    }
  | WithSeverity & {
      type: 'edge_promotion_lost'
      net_id: number
      service: string
      replica_ip: string
    }
  | WithSeverity & { type: 'session_created'; net_id: number; service: string; client_ip: string }
  | WithSeverity & { type: 'session_torn_down'; net_id: number; service: string; client_ip: string }
  | WithSeverity & { type: 'net_teardown_unconfirmed'; net_id: number; node_ip: string }
  | WithSeverity & { type: 'observation_changed'; stack: string; observation_id: number; action: string }
  | WithSeverity & { type: 'config_reloaded'; stack: string }
  | WithSeverity & { type: 'config_stack_removed'; stack: string }
  | WithSeverity & { type: 'route_conflict'; stack_a: string; stack_b: string; host: string; path: string }
  | WithSeverity & { type: 'service_name_conflict'; stack_a: string; stack_b: string; service: string }
  | WithSeverity & { type: 'service_replica_count_changed'; service: string; stack: string; node: string; before: number; after: number }
  | WithSeverity & { type: 'replica_unregistered'; node: string; container: string; operation: string; persistent: boolean }
  | WithSeverity & { type: 'egress_replica_unregistered'; node: string; container: string; dst_ip: string; persistent: boolean }
  | WithSeverity & { type: 'all_replicas_removed'; service: string; stack: string; ip: string }
  | WithSeverity & { type: 'service_reachability_toggled'; service: string; stack: string; reachable: boolean }
  | WithSeverity & { type: 'proxy_client_timed_out'; service: string; client_ip: string }
  | WithSeverity & { type: 'max_networks_limit_enforced'; service: string; proxy_ip: string; net_id: number; limit: number }
  | WithSeverity & { type: 'ingress_congestion_control_changed'; node_ip: string; active: boolean }
  | WithSeverity & { type: 'ingress_congestion_recovery_started'; node_ip: string }
  | WithSeverity & { type: 'net_id_pool_exhausted'; service: string; client_ip: string }
  | WithSeverity & { type: 'net_id_route_conflicts'; service: string; first_ip: string; second_ip: string }
  | WithSeverity & { type: 'ingress_service_unregistered'; service: string; stack: string }
  | WithSeverity & { type: 'ingress_setup_failed'; service: string; client_ip: string; reason?: string }
  | WithSeverity & { type: 'backend_trigger_setup_bailed'; service: string; port: number }
  | WithSeverity & { type: 'file_watch_failed'; target: string; error_message: string }
  | WithSeverity & { type: 'port_mapping_conflict'; stack_a: string; service_a: string; stack_b: string; service_b: string; protocol: string; listen_port: number }
  // Client error events
  | WithSeverity & { type: 'vxlan_setup_failed'; vxlan_id: number; ns_name: string; error_code: number; detail?: string }
  | WithSeverity & { type: 'vlan_setup_failed'; vlan_id: number; local_veth: string; error_reason: string }
  | WithSeverity & { type: 'vxlan_teardown_failed'; vxlan_id: number; ns_name: string; error_code: number }
  | WithSeverity & { type: 'vlan_teardown_failed'; vlan_id: number; error_reason: string }
  | WithSeverity & { type: 'dnat_install_failed'; port: number; overlay_ip: string }
  | WithSeverity & { type: 'dnat_removal_failed'; port: number; overlay_ip: string }
  | WithSeverity & { type: 'host_mapping_failed'; hostname: string; ip: string; docker_container?: string }
  | WithSeverity & { type: 'control_channel_closed' }
  | WithSeverity & { type: 'control_channel_ack_failed'; msg_id: string; message_type: string }
  | WithSeverity & { type: 'services_list_update_failed'; error_message: string; num_services: number }
  | WithSeverity & { type: 'backend_trigger_send_failed'; service_name: string; port: number; error_message: string }
  | WithSeverity & { type: 'egress_trigger_send_failed'; service_name: string; dst_ip: string; dst_port: number; error_message: string }
  | WithSeverity & { type: 'gateway_forward_install_failed'; vxlan_id: number; br_net: string }
  | WithSeverity & { type: 'vxlan_environment_failed'; error_message: string }
  | WithSeverity & { type: 'device_event_bypass_changed'; available: boolean; detail: string }
  | WithSeverity & { type: 'edge_data_plane_status'; net_id: number; docker_container: string; local_ip: string; destination_ip: string; reachable: boolean; signal: string }
  | WithSeverity & { type: 'firewall_rules_load_failed'; path: string; error_message: string }
  | WithSeverity & { type: 'container_suspend_failed'; docker_container: string; error_message: string }
  | WithSeverity & { type: 'container_resume_failed'; docker_container: string; error_message: string }
  | WithSeverity & { type: 'backend_trigger_setup_timed_out'; service_name: string; port: number; docker_container: string; error_message: string }
  | WithSeverity & { type: 'egress_steer_setup_timed_out'; docker_container: string; dst_ip: string; dst_port: number; error_message: string }
  | WithSeverity & { type: 'egress_steer_install_failed'; vxlan_id: number; docker_container?: string; error_message: string }
  | WithSeverity & { type: 'nfqueue_bind_failed'; queue_id: number; error_message: string }
  | WithSeverity & { type: 'conntrack_subscribe_failed'; error_message: string }
  | WithSeverity & { type: 'mss_clamp_install_failed'; error_message: string }
  | WithSeverity & { type: 'egress_policy_check_failed'; docker_container: string; dst_ip: string; error_message: string }
  | WithSeverity & { type: 'conntrack_flush_failed'; ip: string; error_message: string }
  // Client info events
  | WithSeverity & { type: 'vxlan_setup_completed'; vxlan_id: number; ns_name: string }
  | WithSeverity & { type: 'vlan_setup_completed'; vlan_id: number }
  | WithSeverity & { type: 'control_channel_established' }
  | WithSeverity & { type: 'services_list_updated'; num_services: number }
  // Proxy error events
  | WithSeverity & { type: 'upstream_lookup_failed'; service_name: string; client_ip: string; error_message: string }
  | WithSeverity & { type: 'upstream_ip_parse_failed'; raw_ip: string; service_name: string }
  | WithSeverity & { type: 'proxy_client_not_inet'; address_family: string }
  | WithSeverity & { type: 'tls_certificate_invalid'; domain: string; reason: string }
  | WithSeverity & { type: 'tcp_listener_bind_failed'; listen_port: number; service_name: string; error_message: string }
  | WithSeverity & { type: 'udp_listener_bind_failed'; listen_port: number; service_name: string; error_message: string }
  | WithSeverity & { type: 'tcp_upstream_connect_failed'; service_name: string; client_ip: string; error_message: string }
  | WithSeverity & { type: 'udp_upstream_connect_failed'; service_name: string; client_ip: string; error_message: string }
  // Proxy info events
  | WithSeverity & { type: 'proxy_connected'; ip: string }
  | WithSeverity & { type: 'proxy_disconnected'; ip: string }
  // Certificate events
  | WithSeverity & { type: 'ui_tls_certificate_active'; domain: string }
  | WithSeverity & { type: 'ui_tls_certificate_unavailable'; domain: string; reason: string; using_self_signed: boolean }
  | WithSeverity & { type: 'certificate_installed'; domain: string }
  | WithSeverity & { type: 'certificate_renewed'; domain: string }
  | WithSeverity & { type: 'certificate_removed'; domain: string }
  | WithSeverity & { type: 'certificate_renewal_failed'; domain: string; error_message: string }
  | WithSeverity & { type: 'certificate_credentials_store_failed'; domain: string; error_message: string };

/// Response shape of `GET /api/events` — a most-recent-first page of
/// persisted events. `next_before_id`, when present, is the cursor to pass
/// back as `before_id` to fetch the next (older) page.
export interface EventsPage {
  events: EventJson[];
  next_before_id: number | null;
}

export interface GraphNodeJson {
  id: string;
  registered: boolean;
  entry_point: boolean;
  replica_count: number;
  active_replica_count: number;
  paused_replica_count: number;
}

export interface EgressDestination {
  ip: string;
  last_seen: number;
  count: number;
  /** Latest attempt denied by the egress country policy. */
  blocked?: boolean;
  /** Whether a connection to this destination is still open. */
  active: boolean;
  /** ISO alpha-2 country code (for the flag), if resolved. */
  country_code?: string;
  asn?: string;
  /** ASN organization name. */
  org?: string;
}

export interface GraphEdgeJson {
  /** Session row represented by this edge; absent on tunnels with no sessions. */
  session?: SessionRecordJson;
  session_count?: number;
  from: string;
  via_proxy?: string;
  to: string;
  net_id: number;
  setup_ms: number;
  /** Outbound egress edge: initiator service → gateway proxy. */
  egress?: boolean;
  /** External destinations contacted through this egress edge. */
  destinations?: EgressDestination[];
}

export interface GraphJson {
  historical?: boolean;
  proxies: string[];
  nodes: GraphNodeJson[];
  edges: GraphEdgeJson[];
}

// Structured stack service config — the widget-based Config page.
// Field-for-field mirror of the server's `ServiceToml`
// (members/nullnet-server/src/services/input.rs), which is reused directly
// as this endpoint's wire format.
// Per-service traffic filter (issue #143) — mirrors the server's
// `FilterField`/`FilterCondition`/`FilterRule`/`FilterPolicy`
// (services/firewall.rs). `values` holds ISO country codes, ASN organization
// names (the `org` shown beside a peer IP), or CIDR/addresses depending on
// `field`. `groups` is OR-of-ANDs: every rule
// within a group must match (AND), and groups are OR'ed together.
export type FilterFieldJson = 'country' | 'org' | 'src_ip' | 'dst_ip';
export type FilterConditionJson = 'equal' | 'not_equal' | 'contains' | 'not_contains';

export interface FilterRuleJson {
  field: FilterFieldJson;
  condition: FilterConditionJson;
  values: string[];
}

export type FilterPolicyJson =
  | 'none'
  | { block: { groups: FilterRuleJson[][] } }
  | { allow: { groups: FilterRuleJson[][] } };

export interface ServiceConfigJson {
  name: string;
  docker_container?: string | null;
  process_path?: string | null;
  host_ip?: string | null;
  pausable?: boolean;
  port?: number | null;
  timeout?: number | null;
  backends: string[];
  max_networks?: number | null;
  protocol?: 'http' | 'tcp' | 'udp' | null;
  listen_port?: number | null;
  egress_filter?: FilterPolicyJson;
  ingress_filter?: FilterPolicyJson;
}

export interface ServiceConfigListJson {
  observation_active: boolean;
  services: ServiceConfigJson[];
}

// HTTP path-based routing — see docs/http-path-routing-design.md.
export type RouteTargetJson =
  | { kind: 'service'; service: string; strip_prefix: boolean }
  | { kind: 'redirect'; to: string; status: number; preserve_path: boolean; preserve_query: boolean };

export interface RouteJson {
  host: string;
  path: string;
  target: RouteTargetJson;
}

export interface RoutesResponseJson {
  routes: RouteJson[];
  /** Declared, proxy-reachable `protocol = "http"` service names in this
   * stack — populates the "backend service" dropdown when adding a route. */
  http_services: string[];
}

export interface ObservationLink { source: string; destination: string }
export interface ObservationJson {
  id: number;
  started_at: number;
  ended_at: number | null;
  applied: boolean;
  services: string[];
  saved_links: ObservationLink[];
  counts: (ObservationLink & { count: number })[];
  added: ObservationLink[];
  removed: ObservationLink[];
}
export interface ObservationListJson {
  stack: string;
  observations: ObservationJson[];
  conflicts: string[];
  trigger_count: number;
}
