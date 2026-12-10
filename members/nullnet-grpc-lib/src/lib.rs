pub mod certificate_names;

/// Bounds repeat diagnostics on failure paths without a background task.
pub struct FailureReports<K>(std::sync::Mutex<lru::LruCache<K, std::time::Instant>>);

impl<K: Eq + std::hash::Hash> Default for FailureReports<K> {
    fn default() -> Self {
        Self(std::sync::Mutex::new(lru::LruCache::new(
            1024.try_into().unwrap(),
        )))
    }
}

impl<K: Eq + std::hash::Hash> FailureReports<K> {
    pub fn should_report(&self, key: K, now: std::time::Instant) -> bool {
        let mut recent = self.0.lock().unwrap();
        if recent.get(&key).is_some_and(|last| {
            now.saturating_duration_since(*last) < std::time::Duration::from_secs(60)
        }) {
            return false;
        }
        recent.put(key, now);
        true
    }
}

mod control_tls_verifier;
mod proto;

use crate::control_tls_verifier::PinnedCa;
use crate::nullnet_grpc::nullnet_grpc_client::NullnetGrpcClient;
use crate::nullnet_grpc::{
    AgentEvent, BackendLivenessReport, BackendTriggerRequest, CertBundle, EgressDestinationEntry,
    EgressDestinationReport, EgressLivenessReport, EgressPolicyCheck, EgressTriggerRequest, Empty,
    HttpRouteBundle, IngressPolicyCheck, MsgId, NetMessage, NetType, PortMappingBundle,
    ProxyConnectionEnd, ProxyRequest, ServiceReport, ServicesListResponse, Upstream,
};
pub use proto::*;
use std::{
    future::Future,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::{Semaphore, mpsc};
use tonic::Request;
pub use tonic::Streaming;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, ClientTlsConfig};

// Bound concurrent RPC work, including cold tunnel creation. Removing this
// limit overloads setup during large bursts even with corrected h2 accounting.
const MAX_IN_FLIGHT_UNARY: usize = 32;
const MAX_IN_FLIGHT_LIFECYCLE: usize = 8;
const MAX_IN_FLIGHT_POLICY: usize = 32;
// Diagnostic bursts must not consume routing admission.
const MAX_IN_FLIGHT_EVENTS: usize = 8;

#[derive(Debug)]
pub enum TriggerFailure {
    Reported(String),
    Other(String),
}

impl std::fmt::Display for TriggerFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reported(reason) | Self::Other(reason) => f.write_str(reason),
        }
    }
}

impl From<tonic::Status> for TriggerFailure {
    fn from(status: tonic::Status) -> Self {
        if status.code() == tonic::Code::FailedPrecondition {
            Self::Reported(status.to_string())
        } else {
            Self::Other(status.to_string())
        }
    }
}

/// Why a `proxy` lookup failed.
#[derive(Debug)]
pub enum ProxyLookupError {
    /// The requested name has no configured ingress entry point.
    UnknownService,
    Reported(String),
    /// The name is one of ours and resolving it failed.
    Failed(String),
}

#[derive(Clone)]
pub struct NullnetGrpcInterface {
    client: NullnetGrpcClient<Channel>,
    unary_slots: Arc<Semaphore>,
    lifecycle_slots: Arc<Semaphore>,
    policy_slots: Arc<Semaphore>,
    event_slots: Arc<Semaphore>,
    proxy_metrics: Arc<ProxyMetrics>,
}

struct ProxyMetrics {
    epoch: u64,
    arrivals: AtomicU64,
    completions: AtomicU64,
    waiters: AtomicU64,
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        static NEXT_EPOCH: AtomicU64 = AtomicU64::new(0);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Self {
            epoch: u64::try_from(timestamp)
                .unwrap_or(u64::MAX)
                .wrapping_add(NEXT_EPOCH.fetch_add(1, Ordering::Relaxed)),
            arrivals: AtomicU64::new(0),
            completions: AtomicU64::new(0),
            waiters: AtomicU64::new(0),
        }
    }
}

struct CounterGuard<'a>(&'a AtomicU64);

impl Drop for CounterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct WaiterGuard<'a>(&'a AtomicU64);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl NullnetGrpcInterface {
    /// Connects over TLS, trusting *only* `ca_cert` (PEM) — the server's
    /// private CA root — for full standard chain validation, including
    /// hostname matching (see `control_tls_verifier::PinnedCa`).
    #[allow(clippy::missing_errors_doc)]
    pub async fn new(host: &str, port: u16, ca_cert: &Path) -> Result<Self, String> {
        let ca_cert_pem = tokio::fs::read(ca_cert)
            .await
            .map_err(|e| format!("failed to read CA cert at {}: {e}", ca_cert.display()))?;
        let verifier = PinnedCa::verifier(&ca_cert_pem)?;

        // Keepalive so a dead/unreachable server breaks open streams within
        // ~30s (PING every 10s, drop if unacked for 20s) instead of hanging.
        // Consumers rely on the stream erroring out to exit and be restarted.
        let endpoint = Channel::from_shared(format!("https://{host}:{port}"))
            .map_err(|e| e.to_string())?
            .connect_timeout(std::time::Duration::from_secs(10))
            .http2_keep_alive_interval(std::time::Duration::from_secs(10))
            .keep_alive_timeout(std::time::Duration::from_secs(20))
            .keep_alive_while_idle(true)
            .tls_config_with_verifier(ClientTlsConfig::new(), verifier)
            .map_err(|e| e.to_string())?;

        loop {
            if let Ok(channel) = endpoint.connect().await {
                return Ok(Self {
                    client: NullnetGrpcClient::new(channel),
                    unary_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_UNARY)),
                    lifecycle_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_LIFECYCLE)),
                    policy_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_POLICY)),
                    event_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_EVENTS)),
                    proxy_metrics: Arc::new(ProxyMetrics::default()),
                });
            }

            // retry connection after a delay
            println!(
                "Could not connect to gRPC server at {host}:{port}; retrying in 10 seconds..."
            );
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        }
    }

    async fn admitted<T>(
        slots: &Semaphore,
        request: impl Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    ) -> Result<tonic::Response<T>, tonic::Status> {
        let _permit = slots.acquire().await.expect("RPC limiter stays open");
        request.await
    }

    // Streams stay independent so setup acknowledgements can always progress.
    async fn unary<T>(
        &self,
        request: impl Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    ) -> Result<tonic::Response<T>, tonic::Status> {
        Self::admitted(&self.unary_slots, request).await
    }

    // Renewals and closes must progress while cold setups occupy unary slots.
    async fn lifecycle<T>(
        &self,
        request: impl Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    ) -> Result<tonic::Response<T>, tonic::Status> {
        Self::admitted(&self.lifecycle_slots, request).await
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn network_type(&self) -> Result<NetType, String> {
        self.unary(self.client.clone().network_type(Request::new(Empty {})))
            .await
            .map(tonic::Response::into_inner)
            .map_err(|e| e.to_string())
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn control_channel(
        &self,
        receiver: mpsc::Receiver<MsgId>,
    ) -> Result<Streaming<NetMessage>, String> {
        self.control_channel_with_inner_esp(receiver, false).await
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn control_channel_with_inner_esp(
        &self,
        receiver: mpsc::Receiver<MsgId>,
        inner_esp: bool,
    ) -> Result<Streaming<NetMessage>, String> {
        let mut request = Request::new(ReceiverStream::new(receiver));
        if inner_esp {
            request
                .metadata_mut()
                .insert("nullnet-inner-esp", "1".parse().unwrap());
        }

        Ok(self
            .client
            .clone()
            .control_channel(request)
            .await
            .map_err(|e| e.to_string())?
            .into_inner())
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn proxy(&self, mut message: ProxyRequest) -> Result<Upstream, ProxyLookupError> {
        self.proxy_metrics.arrivals.fetch_add(1, Ordering::Relaxed);
        let _completed = CounterGuard(&self.proxy_metrics.completions);
        self.proxy_metrics.waiters.fetch_add(1, Ordering::Relaxed);
        let waiting = WaiterGuard(&self.proxy_metrics.waiters);
        let started = std::time::Instant::now();
        let permit = self
            .unary_slots
            .acquire()
            .await
            .expect("RPC limiter stays open");
        drop(waiting);
        let remaining = self.proxy_metrics.waiters.load(Ordering::Relaxed);
        message.routing_arrivals = self.proxy_metrics.arrivals.load(Ordering::Relaxed);
        message.routing_completions = self.proxy_metrics.completions.load(Ordering::Relaxed);
        message.routing_waiters = u32::try_from(remaining).unwrap_or(u32::MAX);
        message.routing_wait_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        message.routing_epoch = self.proxy_metrics.epoch;
        let result = self.client.clone().proxy(Request::new(message)).await;
        drop(permit);
        result.map(tonic::Response::into_inner).map_err(|e| {
            if e.code() == tonic::Code::NotFound {
                ProxyLookupError::UnknownService
            } else if e.code() == tonic::Code::FailedPrecondition {
                ProxyLookupError::Reported(e.message().to_string())
            } else {
                ProxyLookupError::Failed(e.to_string())
            }
        })
    }

    /// Report that a front connection through the proxy has closed.
    ///
    /// Pairs 1:1 with a preceding successful [`Self::proxy`] call. Retried by the
    /// caller on error — a dropped close would leave the count above zero and
    /// pin the edge until the node disconnects.
    #[allow(clippy::missing_errors_doc)]
    pub async fn proxy_connection_closed(&self, message: ProxyConnectionEnd) -> Result<(), String> {
        self.lifecycle(
            self.client
                .clone()
                .proxy_connection_closed(Request::new(message)),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// Report an egress open-connection transition (0<->1) for one container.
    #[allow(clippy::missing_errors_doc)]
    pub async fn egress_liveness(
        &self,
        initiator_container: String,
        active: bool,
    ) -> Result<(), String> {
        self.lifecycle(
            self.client
                .clone()
                .egress_liveness(Request::new(EgressLivenessReport {
                    initiator_container,
                    active,
                })),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// Report a trigger-built chain's open-connection transition (0<->1).
    ///
    /// Keyed by trigger port, not by initiator: one replica can hold several
    /// trigger-built edges at once and they go quiet independently.
    #[allow(clippy::missing_errors_doc)]
    pub async fn backend_liveness(
        &self,
        service_name: String,
        port: u32,
        initiator_container: String,
        active: bool,
    ) -> Result<(), String> {
        self.lifecycle(
            self.client
                .clone()
                .backend_liveness(Request::new(BackendLivenessReport {
                    service_name,
                    port,
                    initiator_container,
                    active,
                })),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn services_list(
        &self,
        message: ServiceReport,
    ) -> Result<ServicesListResponse, String> {
        self.unary(self.client.clone().services_list(Request::new(message)))
            .await
            .map(tonic::Response::into_inner)
            .map_err(|e| e.to_string())
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn backend_trigger(
        &self,
        service_name: String,
        port: u32,
        initiator_container: String,
    ) -> Result<(), TriggerFailure> {
        self.unary(
            self.client
                .clone()
                .backend_trigger(Request::new(BackendTriggerRequest {
                    service_name,
                    port,
                    initiator_container,
                })),
        )
        .await
        .map(|_| ())
        .map_err(TriggerFailure::from)
    }

    /// Fire an egress trigger: the sending host observed a registered service
    /// initiating a flow to an external destination. The server builds (or
    /// reuses) a per-initiator egress edge to the proxy.
    #[allow(clippy::missing_errors_doc)]
    pub async fn egress_trigger(
        &self,
        service_name: String,
        initiator_container: String,
        dst_ip: String,
        dst_port: u32,
    ) -> Result<(), TriggerFailure> {
        self.unary(
            self.client
                .clone()
                .egress_trigger(Request::new(EgressTriggerRequest {
                    service_name,
                    initiator_container,
                    dst_ip,
                    dst_port,
                })),
        )
        .await
        .map(|_| ())
        .map_err(TriggerFailure::from)
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn report_egress_destinations(
        &self,
        entries: Vec<EgressDestinationEntry>,
    ) -> Result<(), String> {
        self.unary(
            self.client
                .clone()
                .report_egress_destination(Request::new(EgressDestinationReport { entries })),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// Ask whether the egress country policy allows `initiator_container` to
    /// reach `dst_ip`. Called with the flow's first packet held in the NFQUEUE.
    #[allow(clippy::missing_errors_doc)]
    pub async fn check_egress_destination(
        &self,
        initiator_container: String,
        dst_ip: String,
    ) -> Result<bool, TriggerFailure> {
        self.unary(
            self.client
                .clone()
                .check_egress_destination(Request::new(EgressPolicyCheck {
                    initiator_container,
                    dst_ip,
                })),
        )
        .await
        .map(|resp| resp.into_inner().allowed)
        .map_err(TriggerFailure::from)
    }

    /// Ask whether the ingress country policy allows an external client at
    /// `client_ip` to reach `service_name`. Called by the proxy per request/
    /// connection before resolving an upstream.
    #[allow(clippy::missing_errors_doc)]
    pub async fn check_ingress(
        &self,
        service_name: String,
        client_ip: String,
    ) -> Result<bool, String> {
        Self::admitted(
            &self.policy_slots,
            self.client
                .clone()
                .check_ingress(Request::new(IngressPolicyCheck {
                    service_name,
                    client_ip,
                })),
        )
        .await
        .map(|resp| resp.into_inner().allowed)
        .map_err(|e| e.to_string())
    }

    #[allow(clippy::missing_errors_doc)]
    pub async fn report_event(&self, event: AgentEvent) -> Result<(), String> {
        Self::admitted(
            &self.event_slots,
            self.client.clone().report_event(Request::new(event)),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// Subscribe to certificate changes: the returned stream yields the full
    /// certificate set immediately on subscribe and again whenever it changes.
    #[allow(clippy::missing_errors_doc)]
    pub async fn watch_certificates(&self) -> Result<Streaming<CertBundle>, String> {
        Ok(self
            .client
            .clone()
            .watch_certificates(Request::new(Empty {}))
            .await
            .map_err(|e| e.to_string())?
            .into_inner())
    }

    /// Subscribe to port-mapping changes: the returned stream yields the full
    /// TCP/UDP port→service table immediately on subscribe and again whenever
    /// it changes.
    #[allow(clippy::missing_errors_doc)]
    pub async fn watch_port_mappings(&self) -> Result<Streaming<PortMappingBundle>, String> {
        Ok(self
            .client
            .clone()
            .watch_port_mappings(Request::new(Empty {}))
            .await
            .map_err(|e| e.to_string())?
            .into_inner())
    }

    /// Subscribe to HTTP route-table changes: the returned stream yields the
    /// full (host, path) → target table immediately on subscribe and again
    /// whenever it changes.
    #[allow(clippy::missing_errors_doc)]
    pub async fn watch_http_routes(&self) -> Result<Streaming<HttpRouteBundle>, String> {
        Ok(self
            .client
            .clone()
            .watch_http_routes(Request::new(Empty {}))
            .await
            .map_err(|e| e.to_string())?
            .into_inner())
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    #[test]
    fn older_encrypted_steer_message_uses_host_routing() {
        use prost::Message;
        // An older server sets egress_steer (12) and encrypted (16).
        let setup = nullnet_grpc::VxlanSetup::decode(&[0x60, 1, 0x80, 1, 1][..]).unwrap();
        assert_eq!(setup.egress_steer, Some(true));
        assert!(setup.encrypted);
        assert!(!setup.task_egress);
    }

    #[test]
    fn proxy_metric_guards_account_for_cancellation() {
        let metrics = ProxyMetrics::default();
        metrics.waiters.store(1, Ordering::Relaxed);
        {
            let _completed = CounterGuard(&metrics.completions);
            let _waiting = WaiterGuard(&metrics.waiters);
        }
        assert_eq!(metrics.waiters.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.completions.load(Ordering::Relaxed), 1);
        assert_ne!(metrics.epoch, ProxyMetrics::default().epoch);
    }

    #[tokio::test]
    async fn liveness_progresses_when_setup_admission_is_full() {
        let interface = NullnetGrpcInterface {
            client: NullnetGrpcClient::new(
                Channel::from_static("http://127.0.0.1:1").connect_lazy(),
            ),
            unary_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_UNARY)),
            lifecycle_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_LIFECYCLE)),
            policy_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_POLICY)),
            event_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_EVENTS)),
            proxy_metrics: Arc::new(ProxyMetrics::default()),
        };
        let _busy = interface
            .unary_slots
            .acquire_many(MAX_IN_FLIGHT_UNARY as u32)
            .await
            .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            interface.backend_liveness("backend".into(), 80, "container".into(), true),
        )
        .await;
        assert!(
            result.is_ok(),
            "liveness was never admitted while setup occupied the slots"
        );
        assert!(
            result.unwrap().is_err(),
            "the intentionally absent server should reject the call"
        );
    }

    #[tokio::test]
    async fn event_reporting_progresses_when_setup_admission_is_full() {
        let interface = NullnetGrpcInterface {
            client: NullnetGrpcClient::new(
                Channel::from_static("http://127.0.0.1:1").connect_lazy(),
            ),
            unary_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_UNARY)),
            lifecycle_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_LIFECYCLE)),
            policy_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_POLICY)),
            event_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_EVENTS)),
            proxy_metrics: Arc::new(ProxyMetrics::default()),
        };
        let _busy = interface
            .unary_slots
            .acquire_many(MAX_IN_FLIGHT_UNARY as u32)
            .await
            .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            interface.report_event(AgentEvent { event: None }),
        )
        .await;
        assert!(
            result.is_ok(),
            "event reporting was queued behind setup admission"
        );
        assert!(
            result.unwrap().is_err(),
            "the intentionally absent server should reject the call"
        );
    }

    #[tokio::test]
    async fn clones_share_admission_and_cancellation_releases_capacity() {
        let interface = NullnetGrpcInterface {
            client: NullnetGrpcClient::new(
                Channel::from_static("http://127.0.0.1:1").connect_lazy(),
            ),
            unary_slots: Arc::new(Semaphore::new(2)),
            lifecycle_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_LIFECYCLE)),
            policy_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_POLICY)),
            event_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_EVENTS)),
            proxy_metrics: Arc::new(ProxyMetrics::default()),
        };
        let (entered, mut received) = mpsc::unbounded_channel();
        let mut calls = tokio::task::JoinSet::new();
        for _ in 0..3 {
            let interface = interface.clone();
            let entered = entered.clone();
            calls.spawn(async move {
                interface
                    .unary(async {
                        entered.send(()).unwrap();
                        std::future::pending::<Result<tonic::Response<Empty>, tonic::Status>>()
                            .await
                    })
                    .await
            });
        }
        received.recv().await.unwrap();
        received.recv().await.unwrap();
        assert_eq!(interface.unary_slots.available_permits(), 0);
        assert!(received.try_recv().is_err());
        calls.shutdown().await;
        assert_eq!(interface.unary_slots.available_permits(), 2);
        let result: Result<tonic::Response<Empty>, _> = interface
            .unary(async { Err(tonic::Status::unavailable("disconnected")) })
            .await;
        assert!(result.is_err());
        assert_eq!(interface.unary_slots.available_permits(), 2);
    }
    #[tokio::test]
    async fn ingress_policy_progresses_when_setup_admission_is_full() {
        let interface = NullnetGrpcInterface {
            client: NullnetGrpcClient::new(
                Channel::from_static("http://127.0.0.1:1").connect_lazy(),
            ),
            unary_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_UNARY)),
            lifecycle_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_LIFECYCLE)),
            policy_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_POLICY)),
            event_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_EVENTS)),
            proxy_metrics: Arc::new(ProxyMetrics::default()),
        };
        let _busy = interface
            .unary_slots
            .acquire_many(MAX_IN_FLIGHT_UNARY as u32)
            .await
            .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            interface.check_ingress("backend".into(), "198.18.81.1".into()),
        )
        .await;
        assert!(
            result.is_ok(),
            "ingress policy was queued behind cold setup"
        );
        assert!(
            result.unwrap().is_err(),
            "the intentionally absent server should reject the call"
        );
    }
}
