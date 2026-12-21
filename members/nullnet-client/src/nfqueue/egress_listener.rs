//! Egress-trigger NFQUEUE listener (queue 1) — hold-until-steered.
//!
//! Hold the first packet while the server builds the initiator's gateway edge.
//! VxlanSetup installs local steering; NetReady releases packets only after
//! both endpoints acknowledge setup, so SYNs cannot enter an unfinished peer.
//!
//! This reuses the backend-trigger machinery wholesale: the shared
//! `recv_loop::spawn_queue_loop` plumbing and the `TriggersState` lifecycle,
//! keyed by the initiator container + `EGRESS_TRIGGER_PORT` (egress is
//! once-per-container, so a single sentinel-port entry covers all its flows).

use crate::conntrack::{EgressOpenFlows, Transition, report_liveness};
use crate::egress_policy::PolicyVerdicts;
use crate::nfqueue::cache::BridgeIpCache;
use crate::nfqueue::parse::{Flow, ipv4_flow};
use crate::nfqueue::recv_loop::spawn_queue_loop;
use crate::triggers::{EGRESS_TRIGGER_PORT, TriggerClaim, TriggerState, TriggersState};
use nfq::{Message, Verdict};
use nullnet_grpc_lib::NullnetGrpcInterface;
use nullnet_grpc_lib::nullnet_grpc::{
    AgentEgressPolicyCheckFailed, AgentEgressSteerSetupTimedOut, AgentEgressTriggerSendFailed,
    AgentEvent, EgressDestinationEntry, agent_event::Event as AgentEventKind,
};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, Semaphore};
use tokio::time::timeout;

const QUEUE_ID: u16 = 1;
const COPY_RANGE: u16 = 128;
const QUEUE_MAX_LEN: u32 = 4096;
/// How long the handler waits for `egress_trigger` to return.
///
/// Matches the server's per-hop `send_net_setup` ack budget (30s), which is the
/// work this RPC is waiting on. At the old 5s this routinely expired on a build
/// that was merely slow — a healthy egress edge measured 3-5s — and abandoning
/// the RPC cancels the server's handler mid-build.
const TRIGGER_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the handler holds the packet waiting for steering to be installed
/// (`mark_ready`) before giving up.
const STEER_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the handler waits for the server's egress policy verdict.
const POLICY_TIMEOUT: Duration = Duration::from_secs(5);
/// How often the accumulated per-destination counts are flushed to the server.
const FLUSH_INTERVAL: Duration = Duration::from_secs(5);
/// Cap on distinct destinations tracked per client. Bounds memory for a service
/// contacting a huge host set; least-recently-seen entries are evicted.
const MAX_PENDING_DSTS: usize = 4096;

/// Per-destination accumulator: a running NEW-connection count and the latest
/// contact time, plus whether it changed since the last flush.
#[derive(Clone, Copy)]
pub struct DstAccum {
    count: u64,
    last_seen: u64,
    dirty: bool,
    /// Whether the latest attempt was denied by the egress country policy.
    blocked: bool,
    /// Whether any connection to this destination is still open, per the
    /// conntrack view in `OpenFlows`. This is what ends one destination's
    /// session while the edge carrying it stays up for the others.
    active: bool,
}

/// Pending contacted destinations, keyed by (container, dst_ip). Accumulated per
/// NEW flow and flushed to the server every `FLUSH_INTERVAL`.
pub type PendingDsts = Arc<Mutex<HashMap<(String, Ipv4Addr), DstAccum>>>;

pub fn new_pending_dsts() -> PendingDsts {
    Arc::new(Mutex::new(HashMap::new()))
}

/// Apply the destination transitions one conntrack update produced, so the next
/// flush carries them.
///
/// Only known destinations are updated: an entry exists for every destination
/// the NFQUEUE `NEW` path recorded, and one it never saw has no counts to
/// report anyway.
pub fn mark_dst_liveness(pending: &PendingDsts, container: &str, dsts: &[(Ipv4Addr, bool)]) {
    if dsts.is_empty() {
        return;
    }
    let mut pending = pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (dst_ip, active) in dsts {
        if let Some(acc) = pending.get_mut(&(container.to_string(), *dst_ip))
            && acc.active != *active
        {
            acc.active = *active;
            acc.dirty = true;
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// State shared by every egress per-packet handler. Cloned freely across tasks.
#[derive(Clone)]
pub(super) struct EgressCtx {
    grpc: NullnetGrpcInterface,
    cache: BridgeIpCache,
    triggers_state: Arc<TriggersState>,
    semaphore: Arc<Semaphore>,
    /// Contacted destinations accumulated locally; the flush task drains this.
    pub(super) pending: PendingDsts,
    /// Cached egress country-policy verdicts (server-decided).
    verdicts: Arc<PolicyVerdicts>,
    /// Which connections each container currently has open. Distinct from
    /// `pending`, which is a per-destination stat and collapses concurrent
    /// flows to one host — see `OpenFlows`.
    open_flows: EgressOpenFlows,
}

/// Spawn the egress-trigger recv loop (queue 1). Shares the bridge-IP cache, the
/// gRPC handle, and the `TriggersState` used by the backend listener.
pub(super) fn spawn_egress_recv_thread(
    grpc: NullnetGrpcInterface,
    cache: BridgeIpCache,
    triggers_state: Arc<TriggersState>,
    verdicts: Arc<PolicyVerdicts>,
    open_flows: EgressOpenFlows,
    pending: PendingDsts,
) -> (super::task_egress::TaskQueues, EgressCtx) {
    spawn_flush_task(grpc.clone(), pending.clone());
    let ctx = EgressCtx {
        grpc,
        cache,
        triggers_state,
        semaphore: Arc::new(Semaphore::new(
            crate::nfqueue::listener::HANDLER_CONCURRENCY,
        )),
        pending,
        verdicts,
        open_flows,
    };
    let queues = super::task_egress::TaskQueues::new(ctx.clone());
    let egress = ctx.clone();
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
    (queues, egress)
}

async fn handle_packet(mut msg: Message, ctx: EgressCtx, verdict_tx: Sender<Message>) {
    // Backpressure: cap concurrent in-flight handlers (mirrors the backend
    // listener). A held egress packet can occupy a task for up to
    // TRIGGER_TIMEOUT + STEER_TIMEOUT, so without this a container spraying new
    // flows would fan out unbounded tasks and trigger RPCs.
    let _permit = match ctx.semaphore.clone().acquire_owned().await {
        Ok(p) => p,
        Err(_) => {
            msg.set_verdict(Verdict::Drop);
            let _ = verdict_tx.send(msg);
            return;
        }
    };
    // Parse before the async work so no borrow of `msg` is held across an await.
    let flow = ipv4_flow(msg.get_payload());
    let decision = decide_verdict(&ctx, flow).await;

    // Record the open flow in exactly one place, and only when the packet is
    // actually accepted. A denied NEW is dropped, so its conntrack entry never
    // confirms and no DESTROY will follow — recording it would leak a phantom
    // "open" until the next reconcile. Scattering this across `decide_verdict`'s
    // several Accept paths is what would make that leak easy to introduce.
    if let (Verdict::Accept, Some(container), Some(flow)) = (decision.verdict, decision.track, flow)
    {
        // Take the transition out from under the lock: reporting it is an RPC,
        // and holding a std Mutex across an await would be unsound.
        let change = ctx
            .open_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(container, flow);
        if let Some(owner) = &change.owner_key {
            mark_dst_liveness(&ctx.pending, owner, &change.dsts);
        }
        if let Some(Transition::Active(container)) = change.owner {
            report_liveness(&ctx.grpc, container, true).await;
        }
    }

    msg.set_verdict(decision.verdict);
    let _ = verdict_tx.send(msg);
}

/// A verdict, plus who owns the flow when it is one we track for liveness.
struct Decision {
    verdict: Verdict,
    /// `Some(container)` only for a brokered egress flow belonging to a
    /// registered container. Host processes and unmapped sources pass through
    /// untracked and must not enter the open-flow set.
    track: Option<String>,
}

impl Decision {
    /// Pass-through or denial: nothing to track either way.
    const fn untracked(verdict: Verdict) -> Self {
        Self {
            verdict,
            track: None,
        }
    }
}

async fn decide_verdict(ctx: &EgressCtx, flow: Option<Flow>) -> Decision {
    let Some(flow) = flow else {
        return Decision::untracked(Verdict::Accept);
    };
    let Flow { src_ip, dst_ip, .. } = flow;
    // Only brokered initiators are held; anything we can't map to a registered
    // container (host process, unmapped source) passes through unaltered.
    let Some(container) = ctx.cache.egress_owner(src_ip) else {
        return Decision::untracked(Verdict::Accept);
    };

    // Gateway-local traffic already owns an edge and is counted in its source namespace.
    if container.starts_with('/') {
        let active = matches!(
            ctx.triggers_state.state(&container, EGRESS_TRIGGER_PORT),
            TriggerState::Active
        );
        return Decision::untracked(if active && policy_allows(ctx, &container, dst_ip).await {
            Verdict::Accept
        } else {
            Verdict::Drop
        });
    }

    // Country-policy gate, before the trigger machinery: a denied flow gets no
    // edge/steering work. Recorded either way (with the blocked flag) so every
    // NEW external attempt is counted regardless of edge state — the Active
    // branch below accepts without triggering, so first-flow-only would miss
    // the rest. The flush task reports the accumulated counts to the server.
    let allowed = policy_allows(ctx, &container, dst_ip).await;
    record_destination(ctx, &container, dst_ip, !allowed);
    if !allowed {
        return Decision::untracked(Verdict::Drop);
    }

    // From here the flow belongs to `container`; `track` is set iff we accept.
    let verdict = ensure_edge(ctx, &container, flow).await;
    if !ctx.cache.allows_egress_source(&container, src_ip) {
        return Decision::untracked(Verdict::Drop);
    }
    Decision {
        track: matches!(verdict, Verdict::Accept).then_some(container),
        verdict,
    }
}

pub(super) async fn task_verdict(ctx: &EgressCtx, container: &str, flow: Flow) -> Verdict {
    let Ok(_permit) = ctx.semaphore.acquire().await else {
        return Verdict::Drop;
    };
    let allowed = policy_allows(ctx, container, flow.dst_ip).await;
    if !allowed || container.starts_with('/') {
        record_destination(ctx, container, flow.dst_ip, !allowed);
    }
    if !allowed {
        return Verdict::Drop;
    }
    ensure_edge(ctx, container, flow).await
}

async fn ensure_edge(ctx: &EgressCtx, container: &str, flow: Flow) -> Verdict {
    let Flow {
        src_ip,
        dst_ip,
        dst_port,
        ..
    } = flow;
    match ctx
        .triggers_state
        .claim(container, EGRESS_TRIGGER_PORT, src_ip)
    {
        TriggerClaim::Active => Verdict::Accept,
        TriggerClaim::Pending(notify) => wait_for_steer(ctx, container, notify).await,
        TriggerClaim::Start(notify) => {
            // Register the waiter BEFORE the gRPC round-trip: the server can
            // dispatch the egress `NetReady` (→ `mark_ready`) faster than its
            // reply to `egress_trigger` returns, and `notify_waiters` only wakes
            // already-registered futures (see the backend listener for the race).
            let notified = notify.notified();
            tokio::pin!(notified);
            if notified.as_mut().enable()
                || matches!(
                    ctx.triggers_state.state(container, EGRESS_TRIGGER_PORT),
                    TriggerState::Active
                )
            {
                return Verdict::Accept;
            }
            let res = timeout(
                TRIGGER_TIMEOUT,
                ctx.grpc.egress_trigger(
                    super::source::split(container).1.to_owned(),
                    super::source::split(container).0.to_owned(),
                    dst_ip.to_string(),
                    u32::from(dst_port),
                ),
            )
            .await;
            match res {
                Ok(Ok(())) => match timeout(STEER_TIMEOUT, notified).await {
                    Ok(_) => Verdict::Accept,
                    Err(_) => {
                        // Trigger accepted but steering is slow. Leave the entry
                        // Pending (ages out at PENDING_TIMEOUT) so a retransmit
                        // re-waits on the same notify; drop this held SYN.
                        eprintln!("[egress-nfq] no egress steer for container {container}");
                        report_setup_timeout(
                            &ctx.grpc,
                            container,
                            dst_ip,
                            dst_port,
                            "timed out waiting for egress NetReady",
                        );
                        Verdict::Drop
                    }
                },
                Ok(Err(e)) => {
                    eprintln!("[egress-nfq] egress_trigger {container}: {e}");
                    if let nullnet_grpc_lib::TriggerFailure::Other(e) = e {
                        report_trigger_send_failed(&ctx.grpc, container, dst_ip, dst_port, e);
                    }
                    after_failed_trigger(ctx, container, &notify)
                }
                Err(_) => {
                    eprintln!("[egress-nfq] egress_trigger timeout for container {container}");
                    if matches!(
                        ctx.triggers_state.state(container, EGRESS_TRIGGER_PORT),
                        TriggerState::Active
                    ) {
                        Verdict::Accept
                    } else {
                        report_trigger_send_failed(
                            &ctx.grpc,
                            container,
                            dst_ip,
                            dst_port,
                            "egress trigger RPC timed out before activation".to_string(),
                        );
                        Verdict::Drop
                    }
                }
            }
        }
    }
}

/// Whether the egress country policy allows `container` → `dst_ip`. Cached
/// verdicts (TTL'd) answer without I/O; misses ask the server while the packet
/// is held. FAIL-CLOSED: an unreachable server or timeout denies the flow —
/// consistent with the Fresh path, where a failed trigger already drops. RPC
/// failures are not cached, so the next packet retries.
async fn policy_allows(ctx: &EgressCtx, container: &str, dst_ip: Ipv4Addr) -> bool {
    if let Some(allowed) = ctx.verdicts.get(container, dst_ip) {
        return allowed;
    }
    let res = timeout(
        POLICY_TIMEOUT,
        ctx.grpc.check_egress_destination(
            super::source::split(container).1.to_owned(),
            super::source::split(container).0.to_owned(),
            dst_ip.to_string(),
        ),
    )
    .await;
    match res {
        Ok(Ok(allowed)) => {
            ctx.verdicts.put(container, dst_ip, allowed);
            allowed
        }
        // Fail-closed means the flow is dropped, so the operator should see it:
        // a control-plane blip blackholes egress with no other symptom.
        Ok(Err(e)) => {
            eprintln!("[egress-nfq] policy check {container} -> {dst_ip}: {e}; failing closed");
            if let nullnet_grpc_lib::TriggerFailure::Other(e) = e {
                report_policy_check_failed(&ctx.grpc, container, dst_ip, e);
            }
            false
        }
        Err(_) => {
            eprintln!(
                "[egress-nfq] policy check timeout for {container} -> {dst_ip}; failing closed"
            );
            report_policy_check_failed(
                &ctx.grpc,
                container,
                dst_ip,
                format!("policy check timed out after {POLICY_TIMEOUT:?}"),
            );
            false
        }
    }
}

/// Verdict for a held packet whose `egress_trigger` errored or timed out.
///
/// The RPC failing says nothing about the `VxlanSetup`: it can land, install
/// steering and `mark_ready` while the RPC is still in flight (observed in
/// production — steer live at +2s, RPC abandoned at +5s). So clear the entry
/// only while it is still `Pending`, and release the packet if steering did go
/// live after all.
fn after_failed_trigger(ctx: &EgressCtx, container: &str, owner: &Arc<Notify>) -> Verdict {
    ctx.triggers_state
        .forget_pending(container, EGRESS_TRIGGER_PORT, owner);
    match ctx.triggers_state.state(container, EGRESS_TRIGGER_PORT) {
        TriggerState::Active => Verdict::Accept,
        _ => Verdict::Drop,
    }
}

/// Hold the packet until steering is marked active (or time out and drop it).
async fn wait_for_steer(ctx: &EgressCtx, container: &str, notify: Arc<Notify>) -> Verdict {
    let notified = notify.notified();
    tokio::pin!(notified);
    if notified.as_mut().enable()
        || matches!(
            ctx.triggers_state.state(container, EGRESS_TRIGGER_PORT),
            TriggerState::Active
        )
    {
        return Verdict::Accept;
    }
    match timeout(STEER_TIMEOUT, notified).await {
        Ok(_) => Verdict::Accept,
        Err(_) => {
            eprintln!("[egress-nfq] timeout waiting for egress steer, container {container}");
            Verdict::Drop
        }
    }
}

/// Accumulate one NEW connection from `container` to `dst_ip`: bump its running
/// count and latest-seen time, mark it dirty for the next flush. Bounded by
/// `MAX_PENDING_DSTS` with least-recently-seen eviction. Cheap and RPC-free —
/// the flush task does the network work.
fn record_destination(ctx: &EgressCtx, container: &str, dst_ip: Ipv4Addr, blocked: bool) {
    let now = now_secs();
    let mut pending = ctx.pending.lock().unwrap();
    if let Some(acc) = pending.get_mut(&(container.to_string(), dst_ip)) {
        acc.count += 1;
        acc.last_seen = now;
        acc.blocked = blocked;
        // A denied flow is dropped, so it never enters `OpenFlows` and no close
        // will ever be reported for it: record it as an attempt that ended
        // where it started.
        if blocked {
            acc.active = false;
        }
        // A first connection still being brokered has nothing to report yet —
        // the Accept path starts its session by marking it active. Reporting
        // here would open a session and immediately close it again.
        acc.dirty = acc.dirty || blocked || acc.active;
        return;
    }
    if pending.len() >= MAX_PENDING_DSTS
        && let Some(oldest) = pending
            .iter()
            .min_by_key(|(_, a)| a.last_seen)
            .map(|(k, _)| k.clone())
    {
        pending.remove(&oldest);
    }
    pending.insert(
        (container.to_string(), dst_ip),
        DstAccum {
            count: 1,
            last_seen: now,
            dirty: blocked,
            blocked,
            active: false,
        },
    );
}

/// Every `FLUSH_INTERVAL`, drain the destinations changed since the last flush
/// and send them to the server in one batch. The client is the sole reporter for
/// its own edge, so it sends absolute counts + latest timestamps and the server
/// stores them verbatim.
fn spawn_flush_task(grpc: NullnetGrpcInterface, pending: PendingDsts) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
        loop {
            ticker.tick().await;
            let mut sent: Vec<(String, Ipv4Addr)> = Vec::new();
            let batch: Vec<EgressDestinationEntry> = {
                let mut map = pending.lock().unwrap();
                map.iter_mut()
                    .filter(|(_, a)| a.dirty)
                    .map(|((container, dst_ip), a)| {
                        a.dirty = false;
                        sent.push((container.clone(), *dst_ip));
                        EgressDestinationEntry {
                            initiator_container: super::source::split(container).0.into(),
                            service_name: super::source::split(container).1.into(),
                            dst_ip: dst_ip.to_string(),
                            count: a.count,
                            last_seen: a.last_seen,
                            blocked: a.blocked,
                            active: a.active,
                        }
                    })
                    .collect()
            };
            if batch.is_empty() {
                continue;
            }
            if let Err(e) = grpc.report_egress_destinations(batch).await {
                eprintln!("[egress-nfq] flush egress destinations: {e}");
                // The map holds the latest values, so re-arming `dirty` is all
                // it takes to re-send. Clearing it before the RPC succeeded is
                // what used to drop a destination from the session history for
                // good — nothing else ever re-sends an unchanged entry.
                let mut map = pending.lock().unwrap();
                for key in sent {
                    if let Some(a) = map.get_mut(&key) {
                        a.dirty = true;
                    }
                }
            }
        }
    });
}

/// Fire-and-forget: report an unresolvable egress policy check. The flow was
/// denied by the fail-closed rule, so this is a drop, not just a warning.
fn report_policy_check_failed(
    grpc: &NullnetGrpcInterface,
    container: &str,
    dst_ip: Ipv4Addr,
    error_message: String,
) {
    let event = AgentEvent {
        event: Some(AgentEventKind::EgressPolicyCheckFailed(
            AgentEgressPolicyCheckFailed {
                docker_container: container.to_string(),
                dst_ip: dst_ip.to_string(),
                error_message,
            },
        )),
    };
    super::fire_event(grpc, event);
}

/// Fire-and-forget: report a failed `egress_trigger` to the server's event stream.
fn report_trigger_send_failed(
    grpc: &NullnetGrpcInterface,
    container: &str,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    error_message: String,
) {
    let event = AgentEvent {
        event: Some(AgentEventKind::EgressTriggerSendFailed(
            AgentEgressTriggerSendFailed {
                service_name: container.to_string(),
                dst_ip: dst_ip.to_string(),
                dst_port: u32::from(dst_port),
                error_message,
            },
        )),
    };
    super::fire_event(grpc, event);
}

fn report_setup_timeout(
    grpc: &NullnetGrpcInterface,
    container: &str,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    error_message: &str,
) {
    let event = AgentEvent {
        event: Some(AgentEventKind::EgressSteerSetupTimedOut(
            AgentEgressSteerSetupTimedOut {
                docker_container: container.to_string(),
                dst_ip: dst_ip.to_string(),
                dst_port: u32::from(dst_port),
                error_message: error_message.to_string(),
            },
        )),
    };
    super::fire_event(grpc, event);
}
