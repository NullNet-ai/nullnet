mod cache;
pub mod egress_listener;
mod listener;
pub(crate) mod parse;
mod recv_loop;
pub(crate) mod source;
pub(crate) mod task_egress;

pub use cache::BridgeIpCache;
pub(crate) use cache::{EdgeDiagnosticContext, EdgeReachabilityChange};
pub use listener::{TriggerMap, TriggerOwner, TriggerOwners, service_for, watched_ports};

use crate::commands::nfqueue as rules;
use crate::conntrack::{LivenessSets, spawn_destroy_listener, spawn_reconcile_task};
use crate::egress_policy::PolicyVerdicts;
use crate::triggers::TriggersState;
use egress_listener::spawn_egress_recv_thread;
use listener::{HANDLER_CONCURRENCY, ListenerCtx, spawn_recv_thread};
use nullnet_grpc_lib::NullnetGrpcInterface;
use nullnet_grpc_lib::nullnet_grpc::AgentEvent;
use std::collections::HashSet;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::sync::Semaphore;
use tokio::sync::mpsc::UnboundedReceiver;

static EVENT_TASKS: Semaphore = Semaphore::const_new(8);
static EVENT_OVERFLOW_REPORTED: AtomicBool = AtomicBool::new(false);

pub(crate) fn open_queue() -> std::io::Result<nfq::Queue> {
    let queue = nfq::Queue::open()?;
    // nfq 0.2 opens an inheritable socket. A helper retaining it prevents rebinding.
    if unsafe { libc::fcntl(queue.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(queue)
}

fn fire_event(grpc: &NullnetGrpcInterface, event: AgentEvent) {
    let Ok(permit) = EVENT_TASKS.try_acquire() else {
        if !EVENT_OVERFLOW_REPORTED.swap(true, Ordering::Relaxed) {
            eprintln!("[nfqueue] event dropped: reason=reporters_busy");
        }
        return;
    };
    let grpc = grpc.clone();
    tokio::spawn(async move {
        let _permit = permit;
        match tokio::time::timeout(Duration::from_secs(5), grpc.report_event(event)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => eprintln!("[nfqueue] event report failed: {error}"),
            Err(_) => eprintln!("[nfqueue] event report failed: timeout"),
        }
    });
}

/// Wire up the NFQUEUE-based trigger pipeline.
///
/// - Populates the bridge-IP → container-name cache from `docker inspect`
///   and keeps it fresh via a `docker events` watcher.
/// - Consumes `config_rx` (driven by the services-list refresh in `main`) to
///   keep the kernel ipset in sync and to maintain a port → service lookup
///   for the per-packet handler.
/// - Spawns the recv thread that owns the netfilter queue. Each packet is
///   handed off to a tokio task; the recv thread drains verdicts in lockstep
///   so packets release back into the netfilter pipeline.
///
/// Returns once everything is spawned. None of the spawned tasks block the
/// caller; lifetime is tied to the tokio runtime + the recv OS thread.
pub fn spawn_listener(
    grpc: NullnetGrpcInterface,
    triggers_state: Arc<TriggersState>,
    config_rx: UnboundedReceiver<TriggerMap>,
    docker_changed: Arc<Notify>,
    cache: BridgeIpCache,
    verdicts: Arc<PolicyVerdicts>,
    sets: LivenessSets,
) -> (task_egress::TaskQueues, source::Queues) {
    // Shared with the liveness machinery, which resolves the same
    // container -> service/port ownership when an edge goes quiet.
    let trigger_owners: TriggerOwners = sets.owners.clone();

    // Initial cache populate + long-running docker-events watcher. The
    // watcher pings `docker_changed` after every refresh so the
    // declare-services loop in `main` can immediately re-declare and
    // re-populate the ipset — closing the window where a fresh task
    // might fire a SYN before its trigger port is being watched.
    cache::spawn_events_watcher(cache.clone(), docker_changed);

    // Config consumer: each services-list refresh produces a port → owners
    // map. We diff the ports vs the previous set, push the diff to the ipset
    // (so the kernel knows which ports to queue), then atomically replace the
    // userspace lookup the handler reads to resolve a packet's owner.
    {
        let trigger_owners = trigger_owners.clone();
        tokio::spawn(async move {
            consume_config(config_rx, trigger_owners).await;
        });
    }

    // Egress-trigger listener shares the bridge-IP cache, gRPC handle, and the
    // trigger-lifecycle state (so it can hold a SYN until steering is installed).
    // Liveness, both kinds: the NFQUEUE Accept paths add flows, conntrack
    // DESTROY events retire them, and an edge lives while any of its remain.
    // One socket and one dump serve both sets — see `LivenessSets`.
    spawn_destroy_listener(sets.clone(), grpc.clone());
    // Backstop: netlink event sockets drop under churn, so a delta-only set
    // drifts. This repairs it; it is not the liveness signal.
    spawn_reconcile_task(sets.clone(), cache.clone(), grpc.clone());
    let (queues, egress) = spawn_egress_recv_thread(
        grpc.clone(),
        cache.clone(),
        triggers_state.clone(),
        verdicts,
        sets.egress.clone(),
        sets.dsts.clone(),
    );

    let ctx = ListenerCtx {
        grpc,
        cache,
        trigger_owners,
        triggers_state,
        semaphore: Arc::new(Semaphore::new(HANDLER_CONCURRENCY)),
        open_flows: sets.triggers,
    };
    spawn_recv_thread(ctx.clone());
    (queues, source::Queues::new(ctx, egress))
}

async fn consume_config(
    mut config_rx: UnboundedReceiver<TriggerMap>,
    trigger_owners: Arc<RwLock<TriggerMap>>,
) {
    let mut current_ports: HashSet<u16> = HashSet::new();
    while let Some(new_map) = config_rx.recv().await {
        let new_ports: HashSet<u16> = new_map.keys().copied().collect();
        rules::apply_ports_diff(&current_ports, &new_ports);
        // Swap the lookup. Sync RwLock; write is brief, never held across
        // an `.await`.
        *trigger_owners.write().unwrap() = new_map;
        current_ports = new_ports;
    }
}
