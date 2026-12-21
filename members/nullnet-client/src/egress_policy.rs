//! Client-side egress country-policy state.
//!
//! Verdicts are decided by the server (`CheckEgressDestination`) and cached
//! here per `(container, dst_ip)`. The cache is consulted by the egress
//! NFQUEUE handler for the first packet of every NEW external flow; on a
//! server-pushed `EgressPolicyChanged` it is cleared and conntrack is flushed
//! so live flows re-enter the queue as NEW and get re-verdicted — flows the
//! new policy denies die on their next packet.

use crate::conntrack::LivenessSets;
use crate::nfqueue::BridgeIpCache;
use nullnet_grpc_lib::NullnetGrpcInterface;
use nullnet_grpc_lib::nullnet_grpc::{
    AgentConntrackFlushFailed, AgentEvent, agent_event::Event as AgentEventKind,
};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a cached verdict stays valid. Bounds staleness if the server's
/// policy-change push is missed (e.g. control channel down at reload time).
const VERDICT_TTL: Duration = Duration::from_secs(60);
/// Cap on cached verdicts; the least-recently-checked entry is evicted.
const MAX_VERDICTS: usize = 4096;

/// TTL'd `(container, dst_ip)` → allowed cache. Sync mutex; holds are brief
/// and never span an `.await`.
#[derive(Default)]
pub struct PolicyVerdicts {
    map: Mutex<HashMap<(String, Ipv4Addr), (bool, Instant)>>,
}

impl PolicyVerdicts {
    /// Cached verdict, or `None` if absent or older than `VERDICT_TTL`.
    pub fn get(&self, container: &str, dst_ip: Ipv4Addr) -> Option<bool> {
        let map = self.map.lock().unwrap();
        let (allowed, at) = map.get(&(container.to_string(), dst_ip))?;
        (at.elapsed() < VERDICT_TTL).then_some(*allowed)
    }

    pub fn put(&self, container: &str, dst_ip: Ipv4Addr, allowed: bool) {
        let key = (container.to_string(), dst_ip);
        let mut map = self.map.lock().unwrap();
        if map.len() >= MAX_VERDICTS
            && !map.contains_key(&key)
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(key, (allowed, Instant::now()));
    }

    pub fn clear(&self) {
        self.map.lock().unwrap().clear();
    }
}

/// How long a container's emptiness stays untrustworthy after we flush its
/// conntrack entries. Long enough for an active connection to carry a packet
/// and re-register through NFQUEUE; bounded so a genuinely idle container still
/// reaps. See `OpenFlows::suppress_for`.
pub(crate) const FLUSH_SUPPRESSION: Duration = Duration::from_secs(120);

pub async fn flush_container_conntrack(
    grpc: &NullnetGrpcInterface,
    ips: Vec<Ipv4Addr>,
    sets: &LivenessSets,
    cache: &BridgeIpCache,
) {
    // Suppress BEFORE flushing, not after: the DESTROY events our own deletions
    // raise are indistinguishable from real closes, and with no grace window a
    // false zero is an immediate reap of a live edge.
    // `-D -s <ip>` is not port-scoped, so it empties the container's trigger
    // backend edges as well as its egress flows: both sets are marked.
    for ip in &ips {
        if let Some(container) = cache.get(*ip) {
            sets.suppress_container(&container, FLUSH_SUPPRESSION);
        }
    }

    let host = cache.source_routes.has_host_sources().await;
    for source in ips.into_iter().map(Some).chain(host.then_some(None)) {
        let result = match source {
            Some(ip) => crate::commands::clear_source(ip).await,
            None => crate::commands::clear_host_egress(None).await,
        };
        let Err(error) = result else {
            continue;
        };
        let ip = source.map_or_else(|| "host processes".to_owned(), |ip| ip.to_string());
        eprintln!("[egress-policy] conntrack flush {ip}: {error}");
        let error_message = error.to_string();
        let grpc = grpc.clone();
        let event = AgentEvent {
            event: Some(AgentEventKind::ConntrackFlushFailed(
                AgentConntrackFlushFailed { ip, error_message },
            )),
        };
        tokio::spawn(async move {
            let _ = grpc.report_event(event).await;
        });
    }
}
