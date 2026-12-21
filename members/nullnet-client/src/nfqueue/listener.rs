use crate::conntrack::{TriggerOpenFlows, report_backend_liveness};
use crate::nfqueue::cache::BridgeIpCache;
use crate::nfqueue::parse::ipv4_flow;
use crate::nfqueue::recv_loop::spawn_queue_loop;
use crate::triggers::{TriggerClaim, TriggerState, TriggersState};
use nfq::{Message, Verdict};
use nullnet_grpc_lib::NullnetGrpcInterface;
use nullnet_grpc_lib::nullnet_grpc::{
    AgentBackendTriggerSendFailed, AgentBackendTriggerSetupTimedOut, AgentEvent,
    agent_event::Event as AgentEventKind,
};
use std::collections::HashMap;
use std::sync::mpsc::Sender;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Backend-trigger NFQUEUE id.
const QUEUE_ID: u16 = 0;
/// Cap on concurrent in-flight per-packet handlers. Bounds memory + gRPC
/// fan-out under burst. Each permit roughly equals one in-flight
/// `backend_trigger` round-trip.
pub(super) const HANDLER_CONCURRENCY: usize = 128;
/// Bytes of each packet the kernel copies to userspace. Enough for an IPv4
/// header with options + TCP options + a little slack — we only read up to
/// the L4 ports.
const COPY_RANGE: u16 = 128;
/// Per-queue backlog. Once exceeded the kernel silently drops new packets.
const QUEUE_MAX_LEN: u32 = 4096;
/// How long the handler waits for `backend_trigger` to return.
///
/// Matches the server's per-hop `send_net_setup` ack budget (30s), which is the
/// work this RPC is waiting on. At the old 5s this expired on builds that were merely slow,
/// and abandoning the RPC cancels the server's handler mid-build.
const TRIGGER_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the handler waits for the matching `VxlanSetup` to land before
/// giving up on the held packet.
const ACTIVE_TIMEOUT: Duration = Duration::from_secs(5);

/// A service that declared a trigger on a port, and the containers on this node
/// that host it.
#[derive(Debug, Clone)]
pub struct TriggerOwner {
    pub service: String,
    /// Real container names, matching the bridge-IP cache's string space. Empty
    /// means a server predating `ServiceTrigger.containers`, in which case the
    /// owner matches any container — the old port-only behaviour.
    pub containers: Vec<String>,
}

/// Watched port → the services claiming it on this node. More than one may
/// claim the same port, each through its own replicas.
pub type TriggerMap = HashMap<u16, Vec<TriggerOwner>>;

/// The hot-swapped port → owners lookup, shared by the packet path and by the
/// liveness reporters (which need the same container→service resolution when a
/// edge goes quiet as when it opened).
pub type TriggerOwners = Arc<RwLock<TriggerMap>>;

/// [`owner_for`] against the shared lookup, taking the lock.
pub fn service_for(owners: &TriggerOwners, container: &str, port: u16) -> Option<String> {
    owner_for(&owners.read().unwrap(), container, port).map(ToString::to_string)
}

/// Every trigger port `container` owns. The reconcile backstop buckets a
/// conntrack dump by these, and the flush suppression marks them.
pub fn watched_ports(owners: &TriggerOwners, container: &str) -> Vec<u16> {
    let map = owners.read().unwrap();
    map.keys()
        .copied()
        .filter(|p| owner_for(&map, container, *p).is_some())
        .collect()
}

/// The service whose trigger `container` should fire on `port`, if any.
///
/// The ipset that queues these packets matches on destination port alone, so a
/// port watched for one service catches every container on the node. Resolving
/// the owner by container is what keeps a co-located container's traffic from
/// being attributed to — and rejected by — someone else's trigger.
pub(super) fn owner_for<'a>(map: &'a TriggerMap, container: &str, port: u16) -> Option<&'a str> {
    resolve_owner(map, container, port).ok().flatten()
}

fn resolve_owner<'a>(
    map: &'a TriggerMap,
    container: &str,
    port: u16,
) -> Result<Option<&'a str>, ()> {
    let Some(owners) = map.get(&port) else {
        return Ok(None);
    };
    let mut scoped = owners
        .iter()
        .filter(|o| o.containers.iter().any(|c| c == container));
    let owner = scoped.next();
    if scoped.next().is_some() {
        return Err(());
    }
    Ok(owner
        .or_else(|| owners.iter().find(|o| o.containers.is_empty()))
        .map(|o| o.service.as_str()))
}

/// State shared by every per-packet handler. Cloned freely across tokio tasks.
#[derive(Clone)]
pub struct ListenerCtx {
    pub grpc: NullnetGrpcInterface,
    pub cache: BridgeIpCache,
    pub trigger_owners: TriggerOwners,
    pub triggers_state: Arc<TriggersState>,
    pub semaphore: Arc<Semaphore>,
    /// Open connections per `(container, trigger_port)`. Fed here on Accept and
    /// drained by conntrack DESTROY — the edge lives while any remain.
    pub open_flows: TriggerOpenFlows,
}

/// Spawn the backend-trigger recv loop (queue 0). Each packet is held until
/// `handle_packet` resolves a verdict — see `recv_loop::spawn_queue_loop`.
pub fn spawn_recv_thread(ctx: ListenerCtx) {
    let grpc = ctx.grpc.clone();
    spawn_queue_loop(
        &grpc,
        QUEUE_ID,
        COPY_RANGE,
        QUEUE_MAX_LEN,
        move |msg, verdict_tx| {
            let ctx = ctx.clone();
            handle_packet(msg, ctx, verdict_tx)
        },
    );
}

async fn handle_packet(mut msg: Message, ctx: ListenerCtx, verdict_tx: Sender<Message>) {
    // Backpressure: cap concurrent in-flight handlers. A new packet waits
    // for a permit when HANDLER_CONCURRENCY handlers are already busy —
    // better than letting memory/gRPC fan-out grow unbounded. Cloning the
    // Arc preserves `ctx` so it's still borrowable below.
    let _permit = match ctx.semaphore.clone().acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            msg.set_verdict(Verdict::Drop);
            let _ = verdict_tx.send(msg);
            return;
        }
    };

    let Some(flow) = ipv4_flow(msg.get_payload()) else {
        msg.set_verdict(Verdict::Accept);
        let _ = verdict_tx.send(msg);
        return;
    };
    let (src_ip, dst_port) = (flow.src_ip, flow.dst_port);

    let Some(container) = ctx.cache.get(src_ip) else {
        // Host process, K8s pod, rootless docker — anything we can't map to
        // a docker container. Pass through unaltered; no DNAT will be installed.
        msg.set_verdict(Verdict::Accept);
        let _ = verdict_tx.send(msg);
        return;
    };

    let owner = resolve_owner(&ctx.trigger_owners.read().unwrap(), &container, dst_port)
        .map(|service| service.map(str::to_owned));
    let service = match owner {
        Ok(Some(service)) => service,
        other => {
            // An ambiguous source cannot inherit either service's active DNAT mapping.
            msg.set_verdict(if other.is_err() {
                Verdict::Drop
            } else {
                Verdict::Accept
            });
            let _ = verdict_tx.send(msg);
            return;
        }
    };

    let verdict = decide_verdict(&ctx, &container, dst_port, src_ip, &service).await;
    // Release the packet before reporting: the verdict is what unblocks the
    // connection, and the liveness RPC must never sit in front of it.
    msg.set_verdict(verdict);
    let _ = verdict_tx.send(msg);

    // Record on Accept only. A dropped packet's conntrack entry is never
    // confirmed, so no DESTROY follows it and recording one would leave a
    // phantom open flow pinning the edge until the next reconcile. Same
    // add-only-on-Accept rule as the egress listener.
    if matches!(verdict, Verdict::Accept) {
        let transition = ctx
            .open_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((container.clone(), dst_port), flow);
        if transition.owner.is_some() {
            report_backend_liveness(&ctx.grpc, service, container, dst_port, true).await;
        }
    }
}

async fn decide_verdict(
    ctx: &ListenerCtx,
    container: &str,
    dst_port: u16,
    src_ip: std::net::Ipv4Addr,
    service: &str,
) -> Verdict {
    match ctx.triggers_state.claim(container, dst_port, src_ip) {
        TriggerClaim::Active => Verdict::Accept,
        TriggerClaim::Pending(notify) => {
            // Register before checking readiness so a concurrent NetReady
            // notification cannot be lost between the state check and wait.
            let notified = notify.notified();
            tokio::pin!(notified);
            if notified.as_mut().enable()
                || matches!(
                    ctx.triggers_state.state(container, dst_port),
                    TriggerState::Active
                )
            {
                return Verdict::Accept;
            }
            match timeout(ACTIVE_TIMEOUT, notified).await {
                Ok(_) => Verdict::Accept,
                Err(_) => {
                    eprintln!(
                        "[nfqueue] timeout waiting for active state on '{service}' port {dst_port} container {container}"
                    );
                    Verdict::Drop
                }
            }
        }
        TriggerClaim::Start(notify) => {
            // NetReady can precede the unary response. Register first so its
            // notification remains visible while that response is in flight.
            let notified = notify.notified();
            tokio::pin!(notified);
            if notified.as_mut().enable()
                || matches!(
                    ctx.triggers_state.state(container, dst_port),
                    TriggerState::Active
                )
            {
                return Verdict::Accept;
            }
            let res = timeout(
                TRIGGER_TIMEOUT,
                ctx.grpc.backend_trigger(
                    service.to_string(),
                    u32::from(dst_port),
                    container.to_string(),
                ),
            )
            .await;
            match res {
                Ok(Ok(())) => match timeout(ACTIVE_TIMEOUT, notified).await {
                    Ok(_) => Verdict::Accept,
                    Err(_) => {
                        // No `forget`: the trigger was accepted, so activation
                        // is just slow. Forgetting wipes the stashed container_ip,
                        // making the late setup install an unscoped DNAT. Keeping
                        // Pending lets it peek the real IP; entry ages out at
                        // PENDING_TIMEOUT so re-trigger still works.
                        eprintln!(
                            "[nfqueue] tunnel not ready for '{service}' port {dst_port} container {container}"
                        );
                        report_setup_timeout(
                            &ctx.grpc,
                            service,
                            dst_port,
                            container,
                            "timed out waiting for backend NetReady",
                        );
                        Verdict::Drop
                    }
                },
                Ok(Err(e)) => {
                    eprintln!(
                        "[nfqueue] backend_trigger '{service}' port {dst_port} container {container}: {e}"
                    );
                    if let nullnet_grpc_lib::TriggerFailure::Other(e) = e {
                        report_trigger_send_failed(&ctx.grpc, service, dst_port, e);
                    }
                    after_failed_trigger(ctx, container, dst_port, &notify)
                }
                Err(_) => {
                    eprintln!(
                        "[nfqueue] backend_trigger timeout '{service}' port {dst_port} container {container}"
                    );
                    if matches!(
                        ctx.triggers_state.state(container, dst_port),
                        TriggerState::Active
                    ) {
                        Verdict::Accept
                    } else {
                        report_trigger_send_failed(
                            &ctx.grpc,
                            service,
                            dst_port,
                            "backend trigger RPC timed out before activation".to_string(),
                        );
                        Verdict::Drop
                    }
                }
            }
        }
    }
}

/// Verdict for a held packet whose `backend_trigger` errored or timed out.
///
/// Mirrors the egress listener: the RPC failing says nothing about the
/// `VxlanSetup`, which can land, install DNAT and `mark_active` while that RPC
/// is still in flight. Clear the entry only while it is still `Pending` —
/// dropping an `Active` one loses the record that the edge is live, and the
/// server sends no second setup for an edge it already considers up.
fn after_failed_trigger(
    ctx: &ListenerCtx,
    container: &str,
    dst_port: u16,
    owner: &Arc<tokio::sync::Notify>,
) -> Verdict {
    ctx.triggers_state
        .forget_pending(container, dst_port, owner);
    match ctx.triggers_state.state(container, dst_port) {
        TriggerState::Active => Verdict::Accept,
        _ => Verdict::Drop,
    }
}

/// Fire-and-forget: report a failed `backend_trigger` to the server's event
/// stream — restores the event the eBPF observer emitted pre-NFQUEUE.
fn report_trigger_send_failed(
    grpc: &NullnetGrpcInterface,
    service: &str,
    port: u16,
    error_message: String,
) {
    let event = AgentEvent {
        event: Some(AgentEventKind::BackendTriggerSendFailed(
            AgentBackendTriggerSendFailed {
                service_name: service.to_string(),
                port: u32::from(port),
                error_message,
            },
        )),
    };
    super::fire_event(grpc, event);
}

fn report_setup_timeout(
    grpc: &NullnetGrpcInterface,
    service: &str,
    port: u16,
    container: &str,
    error_message: &str,
) {
    let event = AgentEvent {
        event: Some(AgentEventKind::BackendTriggerSetupTimedOut(
            AgentBackendTriggerSetupTimedOut {
                service_name: service.to_string(),
                port: u32::from(port),
                docker_container: container.to_string(),
                error_message: error_message.to_string(),
            },
        )),
    };
    super::fire_event(grpc, event);
}

#[cfg(test)]
mod tests {
    use super::{TriggerMap, TriggerOwner, owner_for};

    fn owner(service: &str, containers: &[&str]) -> TriggerOwner {
        TriggerOwner {
            service: service.to_string(),
            containers: containers.iter().map(|c| (*c).to_string()).collect(),
        }
    }

    /// The instaprotek case: `service` triggers on 8932, which is also
    /// `api-prod-v2`'s backend port. Every co-located container talks to that
    /// port, and before scoping each one was attributed to `service` — the
    /// server then found no matching replica and the client dropped the SYN.
    #[test]
    fn foreign_container_on_a_watched_port_is_not_attributed() {
        let map: TriggerMap = TriggerMap::from([(8932, vec![owner("service", &["svc_c1"])])]);

        assert_eq!(owner_for(&map, "svc_c1", 8932), Some("service"));
        assert_eq!(
            owner_for(&map, "portal_c1", 8932),
            None,
            "a container that doesn't host the declaring service must pass through"
        );
    }

    #[test]
    fn unwatched_port_is_a_miss() {
        let map: TriggerMap = TriggerMap::from([(8932, vec![owner("service", &["svc_c1"])])]);
        assert_eq!(owner_for(&map, "svc_c1", 9999), None);
    }

    /// Several replicas of one service on the same node all own its trigger.
    #[test]
    fn every_replica_of_the_declaring_service_owns_it() {
        let map: TriggerMap =
            TriggerMap::from([(8932, vec![owner("service", &["svc_c1", "svc_c2"])])]);
        assert_eq!(owner_for(&map, "svc_c1", 8932), Some("service"));
        assert_eq!(owner_for(&map, "svc_c2", 8932), Some("service"));
    }

    /// Two services may now claim the same port on one node; each resolves to
    /// its own, which was impossible while the map was keyed by port alone.
    #[test]
    fn two_services_can_share_a_port() {
        let map: TriggerMap = TriggerMap::from([(
            8932,
            vec![owner("service", &["svc_c1"]), owner("other", &["other_c1"])],
        )]);
        assert_eq!(owner_for(&map, "svc_c1", 8932), Some("service"));
        assert_eq!(owner_for(&map, "other_c1", 8932), Some("other"));
        assert_eq!(owner_for(&map, "stranger_c1", 8932), None);
    }

    #[test]
    fn ambiguous_container_port_has_no_default_owner() {
        let map = TriggerMap::from([(
            5432,
            vec![owner("api", &["app"]), owner("worker", &["app"])],
        )]);
        assert!(super::resolve_owner(&map, "app", 5432).is_err());
        assert_eq!(super::resolve_owner(&map, "other", 5432), Ok(None));
    }

    /// A server predating `ServiceTrigger.containers` sends none, and must keep
    /// behaving exactly as before: any container matches.
    #[test]
    fn container_less_owner_matches_anything() {
        let map: TriggerMap = TriggerMap::from([(8932, vec![owner("service", &[])])]);
        assert_eq!(owner_for(&map, "anything", 8932), Some("service"));
    }

    /// Mixed fleet: a scoped owner must win over a legacy catch-all for its own
    /// container, and the catch-all still covers everyone else.
    #[test]
    fn scoped_owner_wins_over_legacy_catch_all() {
        let map: TriggerMap = TriggerMap::from([(
            8932,
            vec![owner("legacy", &[]), owner("scoped", &["scoped_c1"])],
        )]);
        assert_eq!(owner_for(&map, "scoped_c1", 8932), Some("scoped"));
        assert_eq!(owner_for(&map, "someone_else", 8932), Some("legacy"));
    }
}
