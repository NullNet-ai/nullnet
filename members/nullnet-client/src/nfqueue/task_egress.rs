//! Hold a gateway-local task's first packet before its output route is final.
use super::egress_listener::{EgressCtx, task_verdict};
use super::{BridgeIpCache, parse::ipv4_flow};
use crate::commands::{egress::INTERNAL_RANGES, endpoint_namespace::EndpointNamespace};
use nfq::{Message, Queue, Verdict};
use std::{
    collections::{HashMap, HashSet},
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    sync::Arc,
};
use tokio::{
    io::unix::AsyncFd,
    process::Command,
    task::{JoinHandle, JoinSet},
};

const MARK: u32 = 0x4e6e0001;
const CONNECTION_BIT: &str = "0x40000000";
const QUEUE: u16 = 240;
const TABLE: &str = "51441";
const CHAIN: &str = "NN_TASK_EGRESS";

async fn command(ns: &EndpointNamespace, args: &[&str]) -> io::Result<std::process::Output> {
    let path = format!(
        "--net=/proc/{}/fd/{}",
        std::process::id(),
        ns.file.as_raw_fd()
    );
    Command::new("nsenter").arg(path).args(args).output().await
}

async fn checked(ns: &EndpointNamespace, args: &[&str]) -> io::Result<()> {
    let out = command(ns, args).await?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

async fn jump(
    ns: &EndpointNamespace,
    table: &str,
    parent: &str,
    rule: &[&str],
    add: bool,
) -> io::Result<()> {
    let args = |op| {
        let mut a = vec!["iptables", "-w", "-t", table, op, parent];
        a.extend_from_slice(rule);
        a
    };
    let status = command(ns, &args("-C")).await?.status.code();
    match (status, add) {
        (Some(1), true) => checked(ns, &args("-I")).await,
        (Some(0), false) => checked(ns, &args("-D")).await,
        (Some(1), false) | (Some(0), true) => Ok(()),
        _ => Err(io::Error::other(format!(
            "cannot inspect task {table}/{parent}"
        ))),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Admission {
    Owner(String, Vec<u16>),
    Ambiguous,
}

impl Admission {
    fn owner(&self) -> Option<&str> {
        match self {
            Self::Owner(name, _) => Some(name),
            Self::Ambiguous => None,
        }
    }
}

async fn hooks(ns: &EndpointNamespace, admission: Option<&Admission>) -> io::Result<()> {
    let add = admission.is_some();
    let mark = format!("{MARK:#x}");
    let nat = [
        "-m",
        "mark",
        "--mark",
        &mark,
        "-o",
        "ns_+",
        "-j",
        "MASQUERADE",
    ];
    // POSTROUTING sees the mark returned by an accepting queue verdict.
    let admitted = [
        "-m",
        "mark",
        "--mark",
        &mark,
        "-o",
        "ns_+",
        "-j",
        "CONNMARK",
        "--or-mark",
        CONNECTION_BIT,
    ];
    let output = ["-m", "conntrack", "--ctdir", "ORIGINAL", "-j", CHAIN];
    let exists = command(ns, &["iptables", "-w", "-t", "mangle", "-S", CHAIN])
        .await?
        .status
        .success();
    if !add && !exists {
        return Ok(());
    }
    // Only publish the OUTPUT jump after its queue, NAT and fail-closed route exist.
    if add {
        if !exists {
            checked(ns, &["iptables", "-w", "-t", "mangle", "-N", CHAIN]).await?;
        }
        let mut rules = format!("*mangle\n-F {CHAIN}\n");
        rules.push_str(&format!(
            "-A {CHAIN} -m connmark --mark {CONNECTION_BIT}/{CONNECTION_BIT} -j MARK --set-mark {mark}\n"
        ));
        for cidr in INTERNAL_RANGES {
            rules.push_str(&format!("-A {CHAIN} -d {cidr} -j RETURN\n"));
        }
        for protocol in ["tcp", "udp"] {
            if let Some(Admission::Owner(_, ports)) = admission {
                let path = ns.task_cgroup.as_ref().ok_or_else(|| {
                    io::Error::other("no attributable cgroup v2 path for task egress")
                })?;
                let owner = format!("-A {CHAIN} -p {protocol} -m cgroup --path {path}");
                for port in ports {
                    rules.push_str(&format!("{owner} --dport {port} -j RETURN\n"));
                }
                rules.push_str(&format!("{owner} -m conntrack --ctstate NEW -j NFQUEUE --queue-num {QUEUE}\n{owner} -j RETURN\n"));
            }
            rules.push_str(&format!("-A {CHAIN} -p {protocol} -j DROP\n"));
        }
        rules.push_str("COMMIT\n");
        let path = format!(
            "--net=/proc/{}/fd/{}",
            std::process::id(),
            ns.file.as_raw_fd()
        );
        let mut child = Command::new("nsenter")
            .args([&path, "iptables-restore", "--wait", "--noflush"])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        use tokio::io::AsyncWriteExt;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(rules.as_bytes())
            .await?;
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        checked(
            ns,
            &[
                "ip",
                "route",
                "replace",
                "unreachable",
                "default",
                "metric",
                "32767",
                "table",
                TABLE,
                "proto",
                "242",
            ],
        )
        .await?;
    }
    let mut rule = vec![
        "ip", "rule", "show", "pref", "1000", "fwmark", &mark, "table", TABLE, "protocol", "242",
    ];
    let installed = !command(ns, &rule).await?.stdout.is_empty();
    if add != installed {
        rule[2] = if add { "add" } else { "del" };
        checked(ns, &rule).await?;
    }
    if add {
        jump(ns, "mangle", "POSTROUTING", &admitted, true).await?;
        jump(ns, "nat", "POSTROUTING", &nat, true).await?;
        jump(ns, "mangle", "OUTPUT", &output, true).await
    } else {
        jump(ns, "mangle", "OUTPUT", &output, false).await?;
        jump(ns, "mangle", "POSTROUTING", &admitted, false).await?;
        jump(ns, "nat", "POSTROUTING", &nat, false).await?;
        checked(ns, &["iptables", "-w", "-t", "mangle", "-F", CHAIN]).await?;
        checked(ns, &["iptables", "-w", "-t", "mangle", "-X", CHAIN]).await?;
        checked(
            ns,
            &["ip", "route", "flush", "table", TABLE, "proto", "242"],
        )
        .await
    }
}

async fn block_namespace(ns: &EndpointNamespace) -> io::Result<()> {
    hooks(ns, Some(&Admission::Ambiguous)).await?;
    checked(
        ns,
        &[
            "ip", "route", "flush", "table", TABLE, "type", "unicast", "proto", "242",
        ],
    )
    .await
}

#[derive(Clone, Default)]
pub(crate) struct TaskRoutes {
    owners: Arc<tokio::sync::RwLock<HashMap<u64, (String, tokio::task::AbortHandle)>>>,
}

impl TaskRoutes {
    pub(crate) async fn install(
        &self,
        name: &str,
        ns: &EndpointNamespace,
        dev: &str,
        gateway: std::net::Ipv4Addr,
    ) -> io::Result<()> {
        let inode = ns.file.metadata()?.ino();
        let owners = self.owners.read().await;
        if !owners
            .get(&inode)
            .is_some_and(|(owner, listener)| owner == name && !listener.is_finished())
        {
            return Err(io::Error::other(
                "Task egress interception is not ready for this container",
            ));
        }
        route(ns, dev, gateway).await
    }
}

async fn route(ns: &EndpointNamespace, dev: &str, gateway: std::net::Ipv4Addr) -> io::Result<()> {
    checked(
        ns,
        &[
            "ip",
            "route",
            "replace",
            "default",
            "via",
            &gateway.to_string(),
            "dev",
            dev,
            "onlink",
            "table",
            TABLE,
            "proto",
            "242",
        ],
    )
    .await
}

struct Task {
    admission: Admission,
    ns: Arc<EndpointNamespace>,
    listener: Option<Listener>,
}

type Listener = JoinHandle<io::Result<()>>;

pub(crate) struct TaskQueues {
    listen: Box<dyn Fn(AsyncFd<Queue>, String) -> Listener + Send + Sync>,
    tasks: HashMap<u64, Task>,
    inspected: HashSet<u64>,
}

impl TaskQueues {
    pub(super) fn new(ctx: EgressCtx) -> Self {
        Self {
            listen: Box::new(move |q, owner| tokio::spawn(serve(q, ctx.clone(), owner))),
            tasks: HashMap::new(),
            inspected: HashSet::new(),
        }
    }

    pub(crate) async fn reconcile(
        &mut self,
        cache: &BridgeIpCache,
        names: &[String],
        triggers: &super::TriggerMap,
    ) -> io::Result<()> {
        let root = std::fs::metadata("/proc/self/ns/net")?.ino();
        let mut errors = Vec::new();
        let mut desired = HashMap::new();
        let mut unresolved = HashSet::new();
        for name in names {
            let ns = match cache.namespace(name).await {
                Ok(ns) => ns,
                Err(e) => {
                    unresolved.insert(name.as_str());
                    errors.push(format!("{name}: {e}"));
                    continue;
                }
            };
            let inode = ns.file.metadata()?.ino();
            if inode == root {
                continue;
            }
            let mut ports: Vec<_> = triggers
                .keys()
                .copied()
                .filter(|p| super::listener::owner_for(triggers, name, *p).is_some())
                .collect();
            ports.sort_unstable();
            desired
                .entry(inode)
                .and_modify(|(_, a)| *a = Admission::Ambiguous)
                .or_insert((ns, Admission::Owner(name.clone(), ports)));
        }
        // A missing discovery result does not revoke a registered namespace.
        if !unresolved.is_empty() {
            for (&inode, task) in &self.tasks {
                if task
                    .admission
                    .owner()
                    .is_none_or(|owner| unresolved.contains(owner))
                {
                    desired.insert(inode, (task.ns.clone(), Admission::Ambiguous));
                }
            }
        }
        let mut live = HashSet::new();
        for ns in cache.live_docker_namespaces() {
            let inode = ns.file.metadata()?.ino();
            if !live.insert(inode) {
                if let Some((_, admission)) = desired.get_mut(&inode) {
                    *admission = Admission::Ambiguous;
                }
                continue;
            }
            if inode != root
                && !desired.contains_key(&inode)
                && !self.tasks.contains_key(&inode)
                && !self.inspected.contains(&inode)
            {
                hooks(&ns, None).await?;
            }
            self.inspected.insert(inode);
        }
        self.inspected.retain(|inode| live.contains(inode));
        let retired: Vec<_> = self
            .tasks
            .keys()
            .filter(|id| !desired.contains_key(id))
            .copied()
            .collect();
        for inode in retired {
            cache.task_routes.owners.write().await.remove(&inode);
            hooks(&self.tasks[&inode].ns, None).await?;
            self.stop(inode).await;
        }
        for (inode, (ns, admission)) in desired {
            let ambiguous = admission == Admission::Ambiguous;
            if let Err(e) = self.apply(cache, inode, ns.clone(), admission).await {
                cache.task_routes.owners.write().await.remove(&inode);
                self.stop(inode).await;
                errors.push(format!("namespace {inode}: {e}"));
                // Leave no accepting listener after partial installation.
                match block_namespace(&ns).await {
                    Ok(()) => {
                        self.tasks.insert(
                            inode,
                            Task {
                                admission: Admission::Ambiguous,
                                ns,
                                listener: None,
                            },
                        );
                    }
                    Err(e) => {
                        self.inspected.remove(&inode);
                        errors.push(format!("block namespace {inode}: {e}"));
                    }
                }
            } else if ambiguous && unresolved.is_empty() {
                errors.push(format!(
                    "network namespace {inode} is shared; external TCP/UDP egress is blocked"
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(errors.join(", ")))
        }
    }

    async fn apply(
        &mut self,
        cache: &BridgeIpCache,
        inode: u64,
        ns: Arc<EndpointNamespace>,
        admission: Admission,
    ) -> io::Result<()> {
        if let Some(task) = self.tasks.get_mut(&inode)
            && !task.ns.exited()?
            && task.listener.as_ref().is_none_or(|l| !l.is_finished())
        {
            if task.admission == admission {
                return Ok(());
            }
            if task.admission.owner() == admission.owner() {
                hooks(&ns, Some(&admission)).await?;
                task.admission = admission;
                return Ok(());
            }
        }
        let revoke = match self.tasks.get(&inode) {
            Some(t) => t.admission.owner() != admission.owner() || t.ns.exited()?,
            None => false,
        };
        cache.task_routes.owners.write().await.remove(&inode);
        self.stop(inode).await;
        let listener = match &admission {
            Admission::Ambiguous => {
                block_namespace(&ns).await?;
                None
            }
            Admission::Owner(name, _) => {
                if revoke {
                    block_namespace(&ns).await?;
                }
                let queue = Task::bind(&ns)?;
                hooks(&ns, Some(&admission)).await?;
                let listener = (self.listen)(queue, name.clone());
                cache
                    .task_routes
                    .owners
                    .write()
                    .await
                    .insert(inode, (name.clone(), listener.abort_handle()));
                Some(listener)
            }
        };
        self.tasks.insert(
            inode,
            Task {
                admission,
                ns,
                listener,
            },
        );
        Ok(())
    }

    async fn stop(&mut self, inode: u64) {
        if let Some(task) = self.tasks.remove(&inode)
            && let Some(listener) = task.listener
        {
            listener.abort();
            let _ = listener.await;
        }
    }
}

impl Task {
    fn bind(ns: &EndpointNamespace) -> io::Result<AsyncFd<Queue>> {
        let file = ns.file.try_clone()?;
        let queue = std::thread::spawn(move || -> io::Result<Queue> {
            if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut q = Queue::open()?;
            q.bind(QUEUE)?;
            q.set_copy_range(QUEUE, 128)?;
            q.set_nonblocking(true);
            Ok(q)
        })
        .join()
        .map_err(|_| io::Error::other("task queue thread panicked"))??;
        // Queue owns this descriptor and never replaces it while registered.
        unsafe { AsyncFd::register(queue) }.map_err(io::Error::from)
    }
}

async fn serve(mut queue: AsyncFd<Queue>, ctx: EgressCtx, name: String) -> io::Result<()> {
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
                let ctx = ctx.clone();
                let name = name.clone();
                pending.spawn(async move {
                    let verdict = match ipv4_flow(msg.get_payload()) {
                        Some(flow) => task_verdict(&ctx, &name, flow).await,
                        None => Verdict::Drop,
                    };
                    if matches!(verdict, Verdict::Accept) { msg.set_nfmark(MARK); }
                    msg.set_verdict(verdict);
                    msg
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfqueue::{TriggerMap, TriggerOwner};

    async fn check_traffic(
        ns: &EndpointNamespace,
        addr: &str,
        owner: Option<&std::path::Path>,
        allowed: bool,
    ) {
        let probe = r#"import errno, os, socket, sys
if sys.argv[2]:
    with open(sys.argv[2] + '/cgroup.procs', 'w') as f:
        f.write(str(os.getpid()))
def reaches(kind, port):
    with socket.socket(type=kind) as server, socket.socket(type=kind) as client:
        for sock in (client, server):
            sock.settimeout(.3)
        address = (sys.argv[1], port)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(address)
        try:
            if kind == socket.SOCK_STREAM:
                server.listen(1)
                client.connect(address)
                with server.accept()[0] as peer:
                    client.sendall(b'ok')
                    return peer.recv(2) == b'ok'
            client.sendto(b'ok', address)
            return server.recv(2) == b'ok'
        except TimeoutError:
            return False
        except PermissionError as e:
            assert e.errno == errno.EPERM
            return False
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    for port in (18443, 18444):
        assert reaches(kind, port) == (sys.argv[3] == 'allow'), (kind, port)
"#;
        let result = command(
            ns,
            &[
                "python3",
                "-c",
                probe,
                addr,
                owner.and_then(|p| p.to_str()).unwrap_or(""),
                if allowed { "allow" } else { "deny" },
            ],
        )
        .await
        .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[tokio::test]
    #[ignore = "requires root, iptables and a private mount namespace"]
    async fn shared_task_namespace_blocks_external_egress_and_recovers() {
        let name = format!("nnq{}", std::process::id());
        assert!(
            Command::new("ip")
                .args(["netns", "add", &name])
                .status()
                .await
                .unwrap()
                .success()
        );
        let owner_cgroup = std::path::Path::new("/sys/fs/cgroup").join(&name);
        std::fs::create_dir(&owner_cgroup).unwrap();
        let process = Command::new("ip")
            .args(["netns", "exec", &name, "sleep", "180"])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = process.id().unwrap();
        std::fs::write(owner_cgroup.join("cgroup.procs"), pid.to_string()).unwrap();
        let path = format!("/run/netns/{name}");
        let ns = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if let Ok(ns) = EndpointNamespace::container(pid, path.clone(), None).await {
                    break ns;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let owner = Some(owner_cgroup.as_path());
        for args in [
            vec!["ip", "link", "set", "lo", "up"],
            vec!["ip", "addr", "add", "198.51.100.55/32", "dev", "lo"],
            vec!["ip", "link", "add", "test0", "type", "dummy"],
            vec!["ip", "link", "set", "test0", "up"],
        ] {
            checked(&ns, &args).await.unwrap();
        }
        let cache = BridgeIpCache::default();
        cache.test_namespace("owner".into(), ns.clone());
        cache.test_namespace("id-alias".into(), ns.clone());
        let mut queues = TaskQueues {
            listen: Box::new(|mut queue, owner| {
                tokio::spawn(async move {
                    assert_eq!(owner, "owner");
                    loop {
                        let mut ready = queue.readable_mut().await?;
                        if let Ok(result) = ready.try_io(|q| q.get_mut().recv()) {
                            let mut msg = result?;
                            msg.set_verdict(Verdict::Accept);
                            queue.get_mut().verdict(msg)?;
                        }
                    }
                })
            }),
            tasks: HashMap::new(),
            inspected: HashSet::new(),
        };
        let names = ["owner".into()];
        let triggers = TriggerMap::from([(
            18444,
            vec![TriggerOwner {
                service: "test".into(),
                containers: names.to_vec(),
            }],
        )]);
        let gw = "192.0.2.1".parse().unwrap();
        // The kernel accepts an unselected table and permits only one queue binding.
        route(&ns, "test0", gw).await.unwrap();
        assert!(
            command(&ns, &["ip", "rule", "show", "table", TABLE])
                .await
                .unwrap()
                .stdout
                .is_empty()
        );
        let q = Task::bind(&ns).unwrap();
        assert!(Task::bind(&ns).is_err());
        drop(q);
        assert!(
            cache
                .task_routes
                .install("owner", &ns, "test0", gw)
                .await
                .is_err()
        );
        queues.reconcile(&cache, &names, &triggers).await.unwrap();
        cache
            .task_routes
            .install("owner", &ns, "test0", gw)
            .await
            .unwrap();
        check_traffic(&ns, "198.51.100.55", owner, true).await;
        check_traffic(&ns, "198.51.100.55", None, false).await;
        // Discovery can temporarily omit a registered task while its pinned namespace is live.
        let missing = BridgeIpCache::default();
        assert!(queues.reconcile(&missing, &names, &triggers).await.is_err());
        check_traffic(&ns, "198.51.100.55", owner, false).await;
        queues.reconcile(&cache, &names, &triggers).await.unwrap();
        check_traffic(&ns, "198.51.100.55", owner, true).await;
        cache.test_namespace(
            "sidecar".into(),
            EndpointNamespace::named(&name).await.unwrap(),
        );
        assert!(
            queues
                .reconcile(&cache, &names, &triggers)
                .await
                .unwrap_err()
                .to_string()
                .contains("shared")
        );
        assert!(
            cache
                .task_routes
                .install("owner", &ns, "test0", gw)
                .await
                .is_err()
        );
        check_traffic(&ns, "198.51.100.55", owner, false).await;
        check_traffic(&ns, "127.0.0.1", None, true).await;
        cache.test_namespace("sidecar".into(), EndpointNamespace::root().await.unwrap());
        queues.reconcile(&cache, &names, &triggers).await.unwrap();
        cache
            .task_routes
            .install("owner", &ns, "test0", gw)
            .await
            .unwrap();
        check_traffic(&ns, "198.51.100.55", owner, true).await;
        queues.reconcile(&cache, &[], &triggers).await.unwrap();
        assert!(
            !command(&ns, &["iptables", "-t", "mangle", "-S", CHAIN])
                .await
                .unwrap()
                .status
                .success()
        );
        let mut process = process;
        process.kill().await.unwrap();
        std::fs::remove_dir(owner_cgroup).unwrap();
        assert!(
            Command::new("ip")
                .args(["netns", "del", &name])
                .status()
                .await
                .unwrap()
                .success()
        );
    }
}
