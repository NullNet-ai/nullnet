//! Classify in the originating namespace, while LOCAL_OUT still has a socket.
use super::egress_listener::{EgressCtx, task_verdict};
use super::{
    TriggerMap,
    listener::{ListenerCtx, decide_verdict},
    parse::ipv4_flow,
    task_egress::{bind, command, jump, restore},
};
use crate::commands::{egress::INTERNAL_RANGES, egress_routes};
use crate::{
    commands::endpoint_namespace::EndpointNamespace, inventory::Inventory, triggers::TriggersState,
};
use nfq::{Message, Queue, Verdict};
use nullnet_grpc_lib::nullnet_grpc::SourceBinding;
use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::Ipv4Addr,
    os::unix::fs::MetadataExt,
    sync::Arc,
};
use tokio::{
    io::unix::AsyncFd,
    sync::Mutex,
    task::{JoinHandle, JoinSet},
};

const QUEUE: u16 = 241;
const MATCH: &str = "/sys/fs/bpf/nullnet-source-match";
const KNOWN: &str = "/sys/fs/bpf/nullnet-source-known";
const RESERVED: &str = "0x2c000000/0xfe000000";
const HOOKS: [(&str, &str, &str); 4] = [
    ("mangle", "POSTROUTING", "NN_SOURCE_GUARD"),
    ("nat", "POSTROUTING", "NN_SOURCE_SNAT"),
    ("nat", "OUTPUT", "NN_SOURCE_DNAT"),
    ("mangle", "OUTPUT", "NN_SOURCE"),
];

type Owners = BTreeMap<(u32, u16), String>;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    pub id: u32,
    pub ip: Ipv4Addr,
    pub local_output: bool,
}

type Targets = BTreeMap<(u32, u16), Target>;

// Docker names never contain a slash. Preserve the service suffix verbatim.
pub(crate) fn split(key: &str) -> (&str, &str) {
    key.strip_prefix('/')
        .and_then(|v| v.split_once('/'))
        .unwrap_or((key, ""))
}

fn device(host: bool, id: u32) -> String {
    if host {
        format!("br_{id}_c")
    } else {
        format!("ns_{id}_c-in")
    }
}

fn outgoing(mark: u32) -> u32 {
    mark & !0x01000000
}

pub(crate) fn key(container: &str, service: &str) -> String {
    format!("/{container}/{service}")
}

// NFQUEUE can reroute after OUTPUT. POSTROUTING sees the final device and
// revalidates the socket before saving the connection mark or applying SNAT.
fn rules(owners: &Owners, targets: &Targets, host: bool, egress: bool) -> String {
    use std::fmt::Write;
    // Clear the routing mark before the VXLAN driver routes its outer packet.
    let mut rules = String::from(
        "*mangle\n:NN_SOURCE_GUARD - [0:0]\n:NN_ADMIT - [0:0]\n-A NN_ADMIT -j CONNMARK --save-mark\n-A NN_ADMIT -j MARK --set-mark 0\n",
    );
    let mut nat = String::from("*nat\n:NN_SOURCE_DNAT - [0:0]\n:NN_SOURCE_SNAT - [0:0]\n");
    let mut local = String::new();
    for (&(mark, port), target) in targets {
        let ip = target.ip;
        // A host process on the gateway already uses its output namespace.
        // Check the socket after policy approval and all overlay guards.
        if target.local_output {
            let mark = outgoing(mark);
            writeln!(local, "-A NN_SOURCE_GUARD -m mark --mark {mark} -m bpf --object-pinned {MATCH} -g NN_ADMIT").unwrap();
            continue;
        }
        if port == 0 {
            let device = device(host, target.id);
            let mark = outgoing(mark);
            let check = format!("-o {device} -m mark --mark {mark} -m bpf --object-pinned {MATCH}");
            writeln!(
                rules,
                "-A NN_SOURCE_GUARD {check} -g NN_ADMIT\n-A NN_SOURCE_GUARD -o {device} -j DROP"
            )
            .unwrap();
            writeln!(
                nat,
                "-A NN_SOURCE_SNAT -o {device} -m connmark --mark {mark} -j MASQUERADE"
            )
            .unwrap();
            continue;
        }
        for proto in ["tcp", "udp"] {
            let check = format!(
                "-p {proto} --dport {port} -m mark --mark {mark} -m bpf --object-pinned {MATCH}"
            );
            writeln!(
                nat,
                "-A NN_SOURCE_DNAT {check} -j DNAT --to-destination {ip}"
            )
            .unwrap();
            writeln!(rules, "-A NN_SOURCE_GUARD -d {ip} {check} -g NN_ADMIT").unwrap();
        }
        writeln!(rules, "-A NN_SOURCE_GUARD -d {ip} -j DROP").unwrap();
        writeln!(
            nat,
            "-A NN_SOURCE_SNAT ! -o lo -d {ip} -m connmark --mark {mark} -j MASQUERADE"
        )
        .unwrap();
    }
    rules.push_str(&local);
    writeln!(rules,"-A NN_SOURCE_GUARD -m mark --mark {RESERVED} -j DROP\n-A NN_SOURCE_GUARD -m connmark --mark {RESERVED} -j DROP\nCOMMIT\n{nat}COMMIT").unwrap();
    rules.push_str("*mangle\n:NN_SOURCE - [0:0]\n:NN_CLASSIFY - [0:0]\n");
    writeln!(rules,"-A NN_SOURCE -m connmark --mark {RESERVED} -j CONNMARK --restore-mark\n-A NN_SOURCE -m connmark --mark {RESERVED} -j RETURN").unwrap();
    writeln!(
        rules,
        "-A NN_SOURCE -m conntrack --ctstate NEW -m bpf --object-pinned {KNOWN} -j NN_CLASSIFY"
    )
    .unwrap();
    for &(mark, port) in owners.keys().filter(|(_, port)| *port != 0) {
        for proto in ["tcp", "udp"] {
            let selector = format!("-A NN_CLASSIFY -p {proto} --dport {port}");
            writeln!(rules,"{selector} -j MARK --set-mark {mark}\n{selector} -m bpf --object-pinned {MATCH} -j NFQUEUE --queue-num {QUEUE}").unwrap();
        }
    }
    if egress {
        for cidr in INTERNAL_RANGES {
            writeln!(
                rules,
                "-A NN_CLASSIFY -d {cidr} -j MARK --set-mark 0\n-A NN_CLASSIFY -d {cidr} -j RETURN"
            )
            .unwrap();
        }
        for &(mark, _) in owners.keys().filter(|(_, port)| *port == 0) {
            for proto in ["tcp", "udp"] {
                writeln!(rules,"-A NN_CLASSIFY -p {proto} -j MARK --set-mark {mark}\n-A NN_CLASSIFY -p {proto} -m bpf --object-pinned {MATCH} -j NFQUEUE --queue-num {QUEUE}").unwrap();
            }
        }
        // A host flow opened before discovery may already have a reply. It
        // cannot acquire NAT retroactively. Require a fresh, admitted flow.
        if host {
            rules.push_str("-A NN_SOURCE -m conntrack ! --ctstate ESTABLISHED -j RETURN\n");
        }
        for cidr in INTERNAL_RANGES {
            writeln!(rules, "-A NN_SOURCE -d {cidr} -j RETURN").unwrap();
        }
        if host {
            writeln!(rules, "-A NN_SOURCE -m bpf --object-pinned {KNOWN} -j DROP").unwrap();
        } else {
            for proto in ["tcp", "udp"] {
                writeln!(rules, "-A NN_SOURCE -p {proto} -j DROP").unwrap();
            }
        }
    }
    writeln!(
        rules,
        "-A NN_CLASSIFY -m mark --mark {RESERVED} -j MARK --set-mark 0\nCOMMIT"
    )
    .unwrap();
    rules
}

async fn hooks(ns: &EndpointNamespace, add: bool) -> io::Result<()> {
    let mut hooks = HOOKS;
    if !add {
        hooks.reverse();
    }
    for (table, parent, chain) in hooks {
        jump(
            ns,
            table,
            parent,
            &["-m", "conntrack", "--ctdir", "ORIGINAL", "-j", chain],
            add,
        )
        .await?;
    }
    Ok(())
}

async fn cleanup(ns: &EndpointNamespace) -> io::Result<()> {
    hooks(ns, false).await?;
    restore(
        ns,
        "*mangle
-F NN_SOURCE
-F NN_CLASSIFY
-F NN_SOURCE_GUARD
-F NN_ADMIT
-X NN_ADMIT
-X NN_CLASSIFY
-X NN_SOURCE
-X NN_SOURCE_GUARD
COMMIT
*nat
-F NN_SOURCE_DNAT
-F NN_SOURCE_SNAT
-X NN_SOURCE_DNAT
-X NN_SOURCE_SNAT
COMMIT
",
    )
    .await
}

type SourceFlows = Arc<std::sync::Mutex<crate::conntrack::OpenFlows<Slot>>>;

struct Scope {
    flows: SourceFlows,
    ns: Arc<EndpointNamespace>,
    host: bool,
    egress: bool,
    owners: Arc<Owners>,
    targets: Targets,
    task: JoinHandle<io::Result<()>>,
    events: JoinHandle<io::Result<()>>,
}

impl Scope {
    async fn stop(&mut self) {
        for task in [&mut self.task, &mut self.events] {
            if !task.is_finished() {
                task.abort();
                let _ = task.await;
            }
        }
    }

    // Keep the original scope available for teardown and retry until replacement succeeds.
    async fn prepare_replacement(&mut self, owners: &Owners) -> io::Result<Targets> {
        let mut targets = Targets::new();
        if !self.ns.exited()? {
            targets = self.targets.clone();
            targets.retain(|slot, _| owners.contains_key(slot));
            self.retire(&targets).await?;
        }
        self.stop().await;
        Ok(targets)
    }

    async fn retire(&self, retained: &Targets) -> io::Result<()> {
        for (&(mark, port), target) in &self.targets {
            if port != 0 || retained.contains_key(&(mark, port)) {
                continue;
            }
            if target.local_output {
                crate::commands::clear_process_egress(self.ns.clone(), Some(outgoing(mark)))
                    .await?;
            } else {
                egress_routes::process_route(&self.ns.handle, outgoing(mark), None).await?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub(crate) struct Routes(Arc<Mutex<HashMap<String, ScopeEntry>>>);

// Only changes to the same namespace serialize across netlink and iptables I/O.
type ScopeEntry = Arc<Mutex<Option<Scope>>>;

impl Routes {
    pub(crate) async fn prepare_egress_flush(&self) -> Vec<(String, Arc<EndpointNamespace>)> {
        let entries = self.0.lock().await.clone();
        let mut namespaces = Vec::new();
        for (name, entry) in entries {
            let guard = entry.lock().await;
            let Some(scope) = guard.as_ref().filter(|s| s.egress) else {
                continue;
            };
            // Deleting conntrack entries must not report open sockets as idle.
            let mut flows = scope.flows.lock().unwrap();
            for &slot in scope.owners.keys().filter(|(_, port)| *port == 0) {
                flows.suppress_for(slot, crate::egress_policy::FLUSH_SUPPRESSION);
            }
            namespaces.push((name, scope.ns.clone()));
        }
        namespaces
    }

    pub(crate) async fn install(
        &self,
        state: &TriggersState,
        container: &str,
        service: &str,
        port: u16,
        target: Target,
    ) -> io::Result<bool> {
        let Some(entry) = self.0.lock().await.get(container).cloned() else {
            return Ok(false);
        };
        let mut guard = entry.lock().await;
        let scope = guard
            .as_mut()
            .ok_or_else(|| io::Error::other("source queue unavailable"))?;
        let (&slot, _) = scope
            .owners
            .iter()
            .find(|((_, p), s)| *p == port && *s == service)
            .ok_or_else(|| io::Error::other("unregistered process trigger"))?;
        let key = key(container, service);
        let source = state.peek_container_ip(&key, port);
        if source.is_unspecified() || scope.task.is_finished() || scope.ns.exited()? {
            return Err(io::Error::other("process trigger no longer pending"));
        }
        let mut next = scope.targets.clone();
        let previous = next.insert(slot, target);
        if previous.is_some_and(|old| old != target) {
            return Err(io::Error::other("process trigger already installed"));
        }
        let route = port == 0 && !target.local_output && previous.is_none();
        if route {
            let device = device(scope.host, target.id);
            egress_routes::process_route(
                &scope.ns.handle,
                outgoing(slot.0),
                Some((&device, target.ip)),
            )
            .await?;
        }
        if let Err(error) = restore(
            &scope.ns,
            &rules(&scope.owners, &next, scope.host, scope.egress),
        )
        .await
        {
            if route {
                egress_routes::process_route(&scope.ns.handle, outgoing(slot.0), None).await?;
            }
            restore(
                &scope.ns,
                &rules(&scope.owners, &scope.targets, scope.host, scope.egress),
            )
            .await?;
            return Err(error);
        }
        scope.targets = next;
        state.mark_prepared(&key, port, target.id, target.ip, source);
        Ok(true)
    }

    pub(crate) async fn remove(&self, key: &str, id: u32) -> io::Result<()> {
        let Some(entry) = self.0.lock().await.get(split(key).0).cloned() else {
            return Ok(());
        };
        let mut guard = entry.lock().await;
        let Some(scope) = guard.as_mut() else {
            return Ok(());
        };
        let mut next = scope.targets.clone();
        next.retain(|_, target| target.id != id);
        if next.len() != scope.targets.len() {
            if !scope.ns.exited()? {
                restore(
                    &scope.ns,
                    &rules(&scope.owners, &next, scope.host, scope.egress),
                )
                .await?;
                scope.retire(&next).await?;
            }
            scope.targets = next;
        }
        Ok(())
    }

    // The trigger has already been consumed. Keep retrying this exact ID
    // without holding the namespace lock while waiting.
    pub(crate) async fn retry_remove(&self, key: &str, id: u32) {
        use std::time::Duration;
        let mut delay = Duration::from_millis(100);
        loop {
            tokio::time::sleep(delay).await;
            if self.remove(key, id).await.is_ok() {
                return;
            }
            delay = (delay * 2).min(Duration::from_secs(10));
        }
    }
}

pub(crate) struct Queues {
    ctx: ListenerCtx,
    egress: EgressCtx,
    marks: HashMap<String, u32>,
    pinned: bool,
}

impl Queues {
    pub(super) fn new(ctx: ListenerCtx, egress: EgressCtx) -> Self {
        Self {
            ctx,
            egress,
            marks: HashMap::new(),
            pinned: false,
        }
    }

    pub(crate) async fn reconcile(
        &mut self,
        inventory: &mut Inventory,
        sources: Vec<SourceBinding>,
        containers: &[String],
        egress: bool,
        triggers: &mut TriggerMap,
    ) -> io::Result<()> {
        let mut desired: HashMap<String, Owners> = HashMap::new();
        let mut register = |name: &str, service: &str, port: u16| {
            let next = 0x2d000001 + self.marks.len() as u32;
            let mark = *self.marks.entry(service.to_owned()).or_insert(next);
            desired
                .entry(name.to_owned())
                .or_default()
                .insert((mark, port), service.to_owned());
        };
        if egress {
            for source in &sources {
                if source
                    .container
                    .as_ref()
                    .is_some_and(|c| !containers.contains(c))
                {
                    continue;
                }
                register(
                    source.container.as_deref().unwrap_or(""),
                    &source.service_name,
                    0,
                );
            }
        }
        triggers.retain(|&port, owners| {
            owners.retain_mut(|o| {
                if o.containers.is_empty() {
                    register("", &o.service, port);
                }
                o.containers.retain(|c| {
                    if containers.contains(c) {
                        register(c, &o.service, port);
                        false
                    } else {
                        true
                    }
                });
                !o.containers.is_empty()
            });
            !owners.is_empty()
        });
        if egress {
            for name in containers {
                desired.entry(name.clone()).or_default();
            }
        }
        let cache = &self.ctx.cache;
        if !self.pinned && (!desired.is_empty() || std::path::Path::new(MATCH).try_exists()?) {
            crate::device_events::ensure_bpffs()?;
            if std::path::Path::new(MATCH).try_exists()? {
                let mut live = cache.live_docker_namespaces();
                live.push(EndpointNamespace::root().await?);
                for ns in live {
                    let old = command(&ns, &["iptables", "-w", "-t", "mangle", "-S", "NN_SOURCE"])
                        .await?;
                    egress_routes::clear_process_routes(&ns.handle).await?;
                    if old.status.success() {
                        cleanup(&ns).await?;
                    }
                }
            }
            for (name, path) in [("source_matches", MATCH), ("source_known", KNOWN)] {
                let path = std::path::Path::new(path);
                if path.try_exists()? {
                    std::fs::remove_file(path)?;
                }
                inventory.pin_matcher(name, path)?;
            }
            self.pinned = true;
        }
        let routes = &cache.source_routes.0;
        let retired: Vec<_> = routes
            .lock()
            .await
            .iter()
            .filter(|(name, _)| !desired.contains_key(*name))
            .map(|(name, entry)| (name.clone(), entry.clone()))
            .collect();
        for (name, entry) in retired {
            let mut guard = entry.lock().await;
            if let Some(scope) = guard.as_ref()
                && !scope.ns.exited()?
            {
                egress_routes::clear_process_routes(&scope.ns.handle).await?;
                if scope.host {
                    crate::commands::clear_process_egress(scope.ns.clone(), None).await?;
                }
                cleanup(&scope.ns).await?;
            }
            if let Some(mut scope) = guard.take() {
                scope.stop().await;
            }
            routes.lock().await.remove(&name);
        }
        let mut namespaces = HashMap::<u64, usize>::new();
        if desired.keys().any(|name| !name.is_empty()) {
            namespaces.insert(std::fs::metadata("/proc/self/ns/net")?.ino(), 1);
            for ns in cache.live_docker_namespaces() {
                *namespaces.entry(ns.file.metadata()?.ino()).or_default() += 1;
            }
        }
        let mut failures = BTreeMap::new();
        for (name, owners) in desired {
            if let Err(error) = self.apply(&name, owners, egress, &namespaces).await {
                failures.insert(name, error);
            }
        }
        publish_ready(inventory, sources, &self.marks, failures)
    }

    async fn apply(
        &self,
        name: &str,
        owners: Owners,
        egress: bool,
        namespaces: &HashMap<u64, usize>,
    ) -> io::Result<()> {
        let cache = &self.ctx.cache;
        let routes = &cache.source_routes.0;
        let entry = routes
            .lock()
            .await
            .entry(name.to_owned())
            .or_default()
            .clone();
        let mut guard = entry.lock().await;

        if let Some(scope) = guard.as_ref()
            && *scope.owners == owners
            && scope.egress == egress
            && !scope.ns.exited()?
            && (name.is_empty() || namespaces.get(&scope.ns.file.metadata()?.ino()) == Some(&1))
            && !scope.task.is_finished()
            && !scope.events.is_finished()
        {
            return Ok(());
        }
        let ns = if name.is_empty() {
            EndpointNamespace::root().await?
        } else {
            let ns = cache.namespace(name).await.map_err(io::Error::other)?;
            if namespaces.get(&ns.file.metadata()?.ino()) != Some(&1) {
                return Err(io::Error::other(format!(
                    "shared network namespace for {name}"
                )));
            }
            ns
        };
        let targets = match guard.as_mut() {
            Some(old) => old.prepare_replacement(&owners).await?,
            None => Targets::new(),
        };
        let events = crate::conntrack::source_events(&ns.file)?;
        let queue = bind(&ns, QUEUE)?;
        let host = name.is_empty();
        restore(&ns, &rules(&owners, &targets, host, egress)).await?;
        hooks(&ns, true).await?;
        let owners = Arc::new(owners);
        let flows = Arc::new(std::sync::Mutex::new(crate::conntrack::OpenFlows::new()));
        let events = tokio::spawn(watch(
            flows.clone(),
            events,
            self.ctx.grpc.clone(),
            self.egress.pending.clone(),
            ns.clone(),
            name.to_owned(),
            owners.clone(),
        ));
        let task = tokio::spawn(serve(
            queue,
            self.ctx.clone(),
            self.egress.clone(),
            name.to_owned(),
            owners.clone(),
        ));
        *guard = Some(Scope {
            flows,
            ns,
            host,
            egress,
            owners,
            targets,
            task,
            events,
        });
        Ok(())
    }
}

fn publish_ready(
    inventory: &mut Inventory,
    mut sources: Vec<SourceBinding>,
    marks: &HashMap<String, u32>,
    failures: BTreeMap<String, io::Error>,
) -> io::Result<()> {
    // Preserve host interception even if a container cannot be reconciled.
    sources.retain(|source| {
        source
            .container
            .as_ref()
            .is_none_or(|name| !failures.contains_key(name))
    });
    inventory.publish(sources, marks)?;
    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(
            failures
                .into_iter()
                .map(|(name, e)| format!("namespace {name:?}: {e}"))
                .collect::<Vec<_>>()
                .join(", "),
        ))
    }
}

async fn serve(
    mut queue: AsyncFd<Queue>,
    ctx: ListenerCtx,
    egress: EgressCtx,
    container: String,
    owners: Arc<Owners>,
) -> io::Result<()> {
    let mut pending = JoinSet::<Message>::new();
    loop {
        tokio::select! {
            Some(result) = pending.join_next(), if !pending.is_empty() => {
                queue.get_mut().verdict(result.map_err(io::Error::other)?)?;
            }
            ready = queue.readable_mut(), if pending.len() < 128 => {
                let mut ready = ready?;
                let Ok(result) = ready.try_io(|queue| queue.get_mut().recv()) else { continue };
                let mut msg = result?;
                let owners = owners.clone();
                let ctx = ctx.clone();
                let egress = egress.clone();
                let container = container.clone();
                pending.spawn(async move {
                    let mut verdict = Verdict::Drop;
                    if let Some(flow) = ipv4_flow(msg.get_payload()) {
                        let mark = msg.get_nfmark();
                        if flow.dst_port != 0
                            && let Some(service) = owners.get(&(mark, flow.dst_port))
                            && let Ok(_permit) = ctx.semaphore.acquire().await
                        {
                            verdict = decide_verdict(
                                &ctx, &container, flow.dst_port, flow.src_ip,
                                service, &key(&container, service),
                            ).await;
                        } else if let Some(service) = owners.get(&(mark, 0))
                            && !crate::commands::egress::is_internal_dst(flow.dst_ip)
                        {
                            verdict = task_verdict(&egress, &key(&container, service), flow).await;
                            msg.set_nfmark(outgoing(mark));
                        }
                    }
                    msg.set_verdict(verdict);
                    msg
                });
            }
        }
    }
}

type Slot = (u32, u16);
fn slot(mark: u32, port: u16) -> Slot {
    if mark & 0x01000000 == 0 {
        (mark | 0x01000000, 0)
    } else {
        (mark, port)
    }
}

async fn watch(
    flows: SourceFlows,
    socket: netlink_sys::TokioSocket,
    grpc: nullnet_grpc_lib::NullnetGrpcInterface,
    pending: super::egress_listener::PendingDsts,
    ns: Arc<EndpointNamespace>,
    container: String,
    owners: Arc<Owners>,
) -> io::Result<()> {
    use crate::conntrack::{self, Change, Transition};
    use netlink_sys::AsyncSocketExt;
    let mut repair = tokio::time::interval(conntrack::RECONCILE_INTERVAL);
    loop {
        let mut changes: Vec<Change<Slot>> = Vec::new();
        tokio::select! {
            event = socket.recv_from_full() => {
                match event {
                    Ok((bytes, _)) => conntrack::visit_batch(&bytes, |kind, body| {
                        let Some((mark, flow)) = conntrack::marked_flow(body) else { return };
                        let slot = slot(mark, flow.dst_port);
                        if !owners.contains_key(&slot) { return; }
                        let mut flows = flows.lock().unwrap();
                        match kind {
                            0 => changes.push(flows.insert(slot, flow)),
                            2 => changes.push(flows.remove(&flow)),
                            _ => {}
                        }
                    }),
                    Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => repair.reset_immediately(),
                    Err(error) => return Err(error),
                }
            }
            _ = repair.tick() => {
                let Ok(snapshot) = crate::commands::marked_flows(ns.clone()).await else { continue };
                let mut live = HashMap::<_, Vec<_>>::new();
                for (mark, flow) in snapshot {
                    let owner = slot(mark, flow.dst_port);
                    if owners.contains_key(&owner) {
                        live.entry(owner).or_default().push(flow);
                    }
                }
                let mut flows = flows.lock().unwrap();
                for &owner in owners.keys() {
                    let was = flows.is_active(&owner);
                    let mut change = flows.reconcile(owner, live.remove(&owner).unwrap_or_default());
                    if !was && flows.is_active(&owner) {
                        change.owner = Some(Transition::Active(owner));
                    }
                    changes.push(change);
                }
            }
        }
        for change in changes {
            let Some(owner) = change.owner_key else {
                continue;
            };
            let service = &owners[&owner];
            if owner.1 == 0 {
                super::egress_listener::mark_dst_liveness(
                    &pending,
                    &key(&container, service),
                    &change.dsts,
                );
            }
            if let Some(transition) = change.owner {
                let active = matches!(transition, Transition::Active(_));
                if owner.1 == 0 {
                    conntrack::report_liveness(&grpc, key(&container, service), active).await;
                } else {
                    conntrack::report_backend_liveness(
                        &grpc,
                        service.clone(),
                        container.clone(),
                        owner.1,
                        active,
                    )
                    .await;
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, time::Duration};

    const MARK: u32 = 0x2d000001;

    fn binding(inventory: &mut Inventory, pid: u32, name: &str) -> SourceBinding {
        let task = inventory
            .snapshot(&HashMap::new())
            .unwrap()
            .into_iter()
            .find(|p| p.pid == pid)
            .unwrap();
        SourceBinding {
            pid: task.pid,
            start_boottime_ns: task.start_boottime_ns,
            exec_id: task.exec_id,
            cgroup_id: task.cgroup_id,
            container: None,
            service_name: name.into(),
        }
    }

    #[tokio::test]
    #[ignore = "requires root and a fresh network namespace"]
    async fn source_queue_rebinds_while_helper_is_running() {
        let ns = EndpointNamespace::root().await.unwrap();
        let queue = bind(&ns, QUEUE).unwrap();
        let mut helper = tokio::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        drop(queue);
        let replacement = bind(&ns, QUEUE);
        assert!(helper.try_wait().unwrap().is_none());
        helper.wait().await.unwrap();
        replacement.unwrap();
    }

    async fn fixture() -> (Inventory, Arc<EndpointNamespace>, AsyncFd<Queue>) {
        let mut inventory = Inventory::load().unwrap();
        let source = binding(&mut inventory, std::process::id(), "app");
        inventory
            .publish(vec![source], &HashMap::from([("app".to_owned(), MARK)]))
            .unwrap();
        let ns = EndpointNamespace::root().await.unwrap();
        let queue = bind(&ns, QUEUE).unwrap();
        (inventory, ns, queue)
    }

    fn pin(inventory: &mut Inventory, scripts: &mut [&mut String]) {
        for (name, path) in [("source_matches", MATCH), ("source_known", KNOWN)] {
            let pin = format!("{path}-test-{}", std::process::id());
            inventory
                .pin_matcher(name, std::path::Path::new(&pin))
                .unwrap();
            for script in scripts.iter_mut() {
                **script = script.replace(path, &pin);
            }
        }
    }

    fn unpin() {
        for path in [MATCH, KNOWN] {
            std::fs::remove_file(format!("{path}-test-{}", std::process::id())).unwrap();
        }
    }

    async fn next_packet(queue: &mut AsyncFd<Queue>, mark: u32) -> Message {
        let mut ready = tokio::time::timeout(Duration::from_secs(2), queue.readable_mut())
            .await
            .unwrap()
            .unwrap();
        let msg = ready.get_inner_mut().recv().unwrap();
        ready.clear_ready();
        assert_eq!(msg.get_nfmark(), mark);
        msg
    }

    #[tokio::test]
    #[ignore = "requires BPF tracing, bpffs and an isolated network namespace"]
    async fn missing_container_preserves_host_classification() {
        let (mut inventory, ns, mut queue) = fixture().await;
        let source = binding(&mut inventory, std::process::id(), "app");
        let failures = BTreeMap::from([("missing".into(), io::Error::other("no namespace"))]);
        let marks = HashMap::from([("app".to_owned(), MARK)]);
        assert!(publish_ready(&mut inventory, vec![source], &marks, failures).is_err());
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let owners = Owners::from([((MARK, addr.port()), "app".into())]);
        let mut script = rules(&owners, &Targets::new(), true, false);
        pin(&mut inventory, &mut [&mut script]);
        let result = restore(&ns, &script).await;
        unpin();
        result.unwrap();
        hooks(&ns, true).await.unwrap();
        socket.send_to(b"test", addr).unwrap();
        let mut msg = next_packet(&mut queue, MARK).await;
        msg.set_verdict(Verdict::Drop);
        queue.get_mut().verdict(msg).unwrap();
        cleanup(&ns).await.unwrap();
    }

    async fn host_scope() -> Scope {
        let ns = EndpointNamespace::root().await.unwrap();
        let target = Target {
            id: 42,
            ip: Ipv4Addr::LOCALHOST,
            local_output: true,
        };
        let owners = Arc::new(Owners::from([((MARK, 0), "app".into())]));
        Scope {
            flows: Arc::new(std::sync::Mutex::new(crate::conntrack::OpenFlows::new())),
            ns,
            host: true,
            egress: true,
            owners,
            targets: Targets::from([((MARK, 0), target)]),
            task: tokio::spawn(std::future::pending()),
            events: tokio::spawn(std::future::pending()),
        }
    }

    #[tokio::test]
    #[ignore = "requires setns"]
    async fn source_queue_rebinds_after_failed_replacement() {
        let mut scope = host_scope().await;
        let owners = scope.owners.clone();
        let target = scope.targets[&(MARK, 0)];
        // Discard the first attempt as a failed bind or restore would.
        drop(scope.prepare_replacement(&owners).await.unwrap());
        assert!(scope.task.is_finished() && scope.events.is_finished());
        assert!(
            scope
                .prepare_replacement(&owners)
                .await
                .unwrap()
                .get(&(MARK, 0))
                == Some(&target)
        );
    }

    #[tokio::test]
    #[ignore = "requires an isolated network namespace and private empty bpffs"]
    async fn process_policy_retries_failed_removal() {
        let routes = Routes::default();
        let scope = host_scope().await;
        let target = scope.targets[&(MARK, 0)];
        let entry = Arc::new(Mutex::new(Some(scope)));
        routes.0.lock().await.insert(String::new(), entry.clone());
        let key = key("", "app");
        // Missing matcher pins make the first iptables-restore fail.
        assert!(routes.remove(&key, target.id).await.is_err());
        let mut inventory = Inventory::load().unwrap();
        inventory
            .pin_matcher("source_matches", MATCH.as_ref())
            .unwrap();
        inventory
            .pin_matcher("source_known", KNOWN.as_ref())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), routes.retry_remove(&key, target.id))
            .await
            .unwrap();

        let state = TriggersState::default();
        state.claim(&key, 0, Ipv4Addr::LOCALHOST);
        let next = Target { id: 43, ..target };
        assert!(routes.install(&state, "", "app", 0, next).await.unwrap());
        routes.remove(&key, target.id).await.unwrap();
        let mut guard = entry.lock().await;
        let scope = guard.as_mut().unwrap();
        assert_eq!(scope.targets[&(MARK, 0)].id, next.id);
        scope.stop().await;
    }

    #[tokio::test]
    #[ignore = "requires private netns with 198.18.255.241 on loopback and bpffs"]
    async fn process_policy_blocks_pre_discovery_host_flow() {
        let (mut inventory, ns, mut queue) = fixture().await;
        inventory.replace_sources(vec![]).unwrap();
        let owners = Owners::from([((MARK, 0), "app".into())]);
        let mut script = rules(&owners, &Targets::new(), true, true);
        pin(&mut inventory, &mut [&mut script]);
        restore(&ns, &script).await.unwrap();
        unpin();
        hooks(&ns, true).await.unwrap();

        let peer = UdpSocket::bind("198.18.255.241:0").unwrap();
        let dest = peer.local_addr().unwrap();
        let sender = UdpSocket::bind("0.0.0.0:0").unwrap();
        for socket in [&peer, &sender] {
            socket
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
        }
        let mut buf = [0; 32];
        sender.send_to(b"before", dest).unwrap();
        let (_, addr) = peer.recv_from(&mut buf).unwrap();
        peer.send_to(b"reply", addr).unwrap();
        sender.recv(&mut buf).unwrap();
        sender.send_to(b"unmanaged", dest).unwrap();
        assert_eq!(peer.recv(&mut buf).unwrap(), 9);

        let app = binding(&mut inventory, std::process::id(), "app");
        inventory
            .publish(vec![app], &HashMap::from([("app".to_owned(), MARK)]))
            .unwrap();
        let _ = sender.send_to(b"after", dest);
        assert_eq!(
            peer.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let fresh = UdpSocket::bind("0.0.0.0:0").unwrap();
        fresh.send_to(b"fresh", dest).unwrap();
        let mut msg = next_packet(&mut queue, MARK).await;
        assert!(msg.get_payload().ends_with(b"fresh"));
        msg.set_verdict(Verdict::Drop);
        queue.get_mut().verdict(msg).unwrap();
        cleanup(&ns).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a fresh network namespace, root, bpffs and loopback up"]
    async fn output_checks_socket_before_and_after_dnat() {
        let (mut inventory, ns, mut queue) = fixture().await;
        let mark = MARK;
        let receiver = UdpSocket::bind("127.0.0.2:0").unwrap();
        let port = receiver.local_addr().unwrap().port();
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let peer = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), port)).unwrap();
        let owners = Owners::from([
            ((mark, port), "app".into()),
            ((mark + 1, port), "worker".into()),
        ]);
        let targets = Targets::from([
            (
                (mark, port),
                Target {
                    id: 1,
                    ip: target,
                    local_output: false,
                },
            ),
            (
                (mark + 1, port),
                Target {
                    id: 2,
                    ip: Ipv4Addr::new(127, 0, 0, 3),
                    local_output: false,
                },
            ),
        ]);
        let mut script = rules(&owners, &targets, true, false);
        pin(&mut inventory, &mut [&mut script]);
        let result = restore(&ns, &script).await;
        unpin();
        result.unwrap();
        hooks(&ns, true).await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let destination = (Ipv4Addr::LOCALHOST, port);
        sender.send_to(b"first", destination).unwrap();
        let mut msg = next_packet(&mut queue, mark).await;
        msg.set_verdict(Verdict::Accept);
        queue.get_mut().verdict(msg).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut buf = [0; 32];
        assert_eq!(receiver.recv(&mut buf).unwrap(), 5);
        sender.send_to(b"again", destination).unwrap();
        assert_eq!(receiver.recv(&mut buf).unwrap(), 5);
        use std::{
            io::{BufRead, BufReader, Write},
            process::{Command, Stdio},
        };
        let mut child=Command::new("python3").args(["-u","-c",&format!(
            "import socket; s=socket.socket(2,2); print('ready'); input(); s.sendto(b'worker',('127.0.0.1',{port}))"
        )]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "ready");
        let parent = binding(&mut inventory, std::process::id(), "app");
        let worker = binding(&mut inventory, child.id(), "worker");
        inventory
            .publish(
                vec![parent, worker],
                &HashMap::from([("app".into(), mark), ("worker".into(), mark + 1)]),
            )
            .unwrap();
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let mut msg = next_packet(&mut queue, mark + 1).await;
        msg.set_verdict(Verdict::Accept);
        queue.get_mut().verdict(msg).unwrap();
        assert!(child.wait().unwrap().success());
        peer.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert_eq!(peer.recv(&mut buf).unwrap(), 6);
        inventory.replace_sources(vec![]).unwrap();
        let _ = sender.send_to(b"revoked", destination);
        assert!(receiver.recv(&mut buf).is_err());
        cleanup(&ns).await.unwrap();
    }
    #[tokio::test]
    #[ignore = "requires a private network namespace with 198.18.255.241 on loopback and bpffs"]
    async fn gateway_host_egress_checks_socket_and_revocation() {
        let local = UdpSocket::bind("198.18.255.241:0").unwrap();
        exercise_egress(Some(local)).await;
    }

    #[tokio::test]
    #[ignore = "requires isolated veth gateway fixture with br_101_c"]
    async fn output_egress_uses_service_route() {
        exercise_egress(None).await;
    }

    async fn exercise_egress(local: Option<UdpSocket>) {
        let (mut inventory, ns, mut queue) = fixture().await;
        let owners = Owners::from([((MARK, 0), "app".into())]);
        let gateway = Target {
            id: 101,
            ip: Ipv4Addr::new(10, 0, 3, 42),
            local_output: local.is_some(),
        };
        let mut script = rules(&owners, &Targets::new(), true, true);
        let targets = Targets::from([((MARK, 0), gateway)]);
        let mut active = rules(&owners, &targets, true, true);
        pin(&mut inventory, &mut [&mut script, &mut active]);
        restore(&ns, &script).await.unwrap();
        hooks(&ns, true).await.unwrap();
        let sender = UdpSocket::bind("0.0.0.0:0").unwrap();
        let destination = match &local {
            Some(socket) => socket.local_addr().unwrap(),
            None => "198.51.100.10:11111".parse().unwrap(),
        };
        sender.send_to(b"first", destination).unwrap();
        let mut msg = next_packet(&mut queue, MARK).await;
        let mark = outgoing(MARK);
        if !gateway.local_output {
            egress_routes::process_route(&ns.handle, mark, Some(("br_101_c", gateway.ip)))
                .await
                .unwrap();
        }
        let result = restore(&ns, &active).await;
        unpin();
        result.unwrap();
        msg.set_nfmark(mark);
        msg.set_verdict(Verdict::Accept);
        queue.get_mut().verdict(msg).unwrap();
        let receiver = local.as_ref().unwrap_or(&sender);
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut buf = [0; 32];
        assert_eq!(receiver.recv(&mut buf).unwrap(), 5);
        sender.send_to(b"again", destination).unwrap();
        assert_eq!(receiver.recv(&mut buf).unwrap(), 5);
        let tracked = async || {
            crate::commands::marked_flows(ns.clone())
                .await
                .unwrap()
                .iter()
                .any(|(m, f)| *m == mark && f.dst_port == destination.port())
        };
        assert!(tracked().await);
        inventory.replace_sources(vec![]).unwrap();
        let _ = sender.send_to(b"revoked", destination);
        assert!(receiver.recv(&mut buf).is_err());
        if gateway.local_output {
            let other = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = other.local_addr().unwrap();
            other.send_to(b"unrelated", addr).unwrap();
            assert_eq!(other.recv(&mut buf).unwrap(), 9);
            crate::commands::clear_process_egress(ns.clone(), Some(mark + 1))
                .await
                .unwrap();
            assert!(tracked().await);
            crate::commands::clear_process_egress(ns.clone(), Some(mark))
                .await
                .unwrap();
            assert!(!tracked().await);
            assert!(
                crate::commands::dump_flows()
                    .await
                    .unwrap()
                    .iter()
                    .any(|f| f.src_ip.is_loopback() && f.src_port == addr.port())
            );
        } else {
            crate::commands::clear_process_egress(ns.clone(), None)
                .await
                .unwrap();
            assert!(!tracked().await);
            egress_routes::clear_process_routes(&ns.handle)
                .await
                .unwrap();
        }
        cleanup(&ns).await.unwrap();
    }
}
