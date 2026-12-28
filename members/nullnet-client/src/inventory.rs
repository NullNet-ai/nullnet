use aya::{Btf, Ebpf, programs::Iter};
use nullnet_grpc_lib::nullnet_grpc::{ProcessInstance, SourceBinding};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

// Same layout as struct actor in process.bpf.c.
type Actor = [u64; 4];

pub(crate) struct Inventory {
    bpf: Ebpf,
    sources: HashMap<Actor, ([u64; 2], SourceBinding)>,
    sequence: u64,
}

impl Inventory {
    pub(crate) fn load() -> io::Result<Self> {
        let bpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/process.o"
        )))
        .map_err(io::Error::other)?;
        let mut inventory = Self {
            bpf,
            sources: HashMap::new(),
            sequence: 0,
        };
        let btf = Btf::from_sys_fs().map_err(io::Error::other)?;
        inventory
            .program()?
            .load("task", &btf)
            .map_err(io::Error::other)?;
        inventory.observe(&btf)?;
        Ok(inventory)
    }

    pub(crate) fn pin_matcher(&mut self, name: &str, path: &std::path::Path) -> io::Result<()> {
        let program: &mut aya::programs::SocketFilter = self
            .bpf
            .program_mut(name)
            .ok_or_else(|| io::Error::other("missing source matcher"))?
            .try_into()
            .map_err(io::Error::other)?;
        program.load().map_err(io::Error::other)?;
        program.pin(path).map_err(io::Error::other)
    }

    fn observe(&mut self, btf: &Btf) -> io::Result<()> {
        for (name, hook) in [
            ("dial_tcp", "tcp_v4_connect"),
            ("dial_udp", "ip4_datagram_connect"),
            ("send_udp", "udp_sendmsg"),
            ("send_tcp", "tcp_sendmsg"),
            ("local_output", "__ip_local_out"),
        ] {
            let program: &mut aya::programs::FEntry = self
                .bpf
                .program_mut(name)
                .ok_or_else(|| io::Error::other(format!("missing {name}")))?
                .try_into()
                .map_err(io::Error::other)?;
            program
                .load(hook, btf)
                .map_err(|e| io::Error::other(format!("load {hook}: {e}")))?;
            program
                .attach()
                .map_err(|e| io::Error::other(format!("attach {hook}: {e}")))?;
        }
        Ok(())
    }

    // Keep an unchanged source's token across refreshes.
    pub(crate) fn replace_sources(&mut self, sources: Vec<SourceBinding>) -> io::Result<()> {
        self.publish(sources, &HashMap::new())
    }

    pub(crate) fn publish(
        &mut self,
        sources: Vec<SourceBinding>,
        marks: &HashMap<String, u32>,
    ) -> io::Result<()> {
        let mut next = HashMap::with_capacity(sources.len());
        for source in sources {
            let key = [
                source.start_boottime_ns,
                source.cgroup_id,
                source.exec_id,
                u64::from(source.pid),
            ];
            let token = match self.sources.get(&key) {
                Some(([token, _], old)) if *old == source => *token,
                _ => {
                    self.sequence += 1;
                    self.sequence
                }
            };
            let mark = marks.get(&source.service_name).copied().unwrap_or_default();
            if next
                .insert(key, ([token, u64::from(mark)], source))
                .is_some()
            {
                return Err(io::Error::other("duplicate process source identity"));
            }
        }
        let mut map = aya::maps::HashMap::<_, Actor, [u64; 2]>::try_from(
            self.bpf
                .map_mut("sources")
                .ok_or_else(|| io::Error::other("missing source map"))?,
        )
        .map_err(io::Error::other)?;
        // Mirror each successful update, so revocation after a partial failure
        // removes exactly the entries that made it into the kernel.
        let retired: Vec<_> = self
            .sources
            .iter()
            .filter(|(key, old)| next.get(*key) != Some(*old))
            .map(|(key, _)| *key)
            .collect();
        for key in retired {
            map.remove(&key).map_err(io::Error::other)?;
            self.sources.remove(&key);
        }
        for (key, entry) in next {
            if let std::collections::hash_map::Entry::Vacant(slot) = self.sources.entry(key) {
                map.insert(&key, &entry.0, 0).map_err(io::Error::other)?;
                slot.insert(entry);
            }
        }
        Ok(())
    }

    fn resolve(&self, observation: [u64; 6]) -> Option<&SourceBinding> {
        let [start, cgroup, exec, pid, shared, token] = observation;
        let ([current, _], source) = self.sources.get(&[start, cgroup, exec, pid])?;
        (shared == 0 && token == *current).then_some(source)
    }

    pub(crate) fn check_kernel() -> io::Result<()> {
        let mut inventory = Self::load()?;
        let tasks = inventory.snapshot(&HashMap::new())?;
        let task = tasks
            .iter()
            .find(|t| t.pid == std::process::id())
            .ok_or_else(|| io::Error::other("process iterator missed the client"))?;
        let binding = self_binding(task);
        inventory.replace_sources(vec![binding.clone()])?;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.send_to(b"nullnet", socket.local_addr()?)?;
        let observed = inventory.ownership(&socket)?;
        if inventory.resolve(observed) != Some(&binding) {
            return Err(io::Error::other(
                "UDP output source does not match process inventory",
            ));
        }
        Ok(())
    }

    fn ownership(&self, fd: &impl std::os::fd::AsRawFd) -> io::Result<[u64; 6]> {
        let map = self
            .bpf
            .map("initiators")
            .ok_or_else(|| io::Error::other("missing socket storage"))?;
        let actors =
            aya::maps::SkStorage::<_, [u64; 6]>::try_from(map).map_err(io::Error::other)?;
        actors.get(fd, 0).map_err(io::Error::other)
    }

    fn program(&mut self) -> io::Result<&mut Iter> {
        self.bpf
            .program_mut("inventory")
            .ok_or_else(|| io::Error::other("missing process iterator"))?
            .try_into()
            .map_err(io::Error::other)
    }

    pub(crate) fn snapshot(
        &mut self,
        roots: &HashMap<u64, String>,
    ) -> io::Result<Vec<ProcessInstance>> {
        let program = self.program()?;
        let id = program.attach().map_err(io::Error::other)?;
        let file = program
            .take_link(id)
            .map_err(io::Error::other)?
            .into_file()
            .map_err(io::Error::other)?;
        decode(BufReader::new(file), roots)
    }
}

fn self_binding(task: &ProcessInstance) -> SourceBinding {
    SourceBinding {
        pid: task.pid,
        start_boottime_ns: task.start_boottime_ns,
        exec_id: task.exec_id,
        cgroup_id: task.cgroup_id,
        container: task.container.clone(),
        service_name: "kernel-check".into(),
    }
}

fn docker_id(name: &str) -> Option<&str> {
    let id = name
        .strip_prefix("docker-")
        .and_then(|s| s.strip_suffix(".scope"))
        .unwrap_or(name);
    (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

pub(crate) fn container_roots(
    cache: &crate::nfqueue::BridgeIpCache,
    ids: HashMap<String, String>,
) -> HashMap<u64, String> {
    ids.into_iter()
        .filter_map(|(id, name)| {
            let ns = cache.cached_namespace(&id)?;
            let path = Path::new("/sys/fs/cgroup").join(ns.task_cgroup.as_ref()?);
            // The init process may itself be in a child cgroup.
            let root = path.ancestors().find(|dir| {
                dir.file_name().and_then(|s| s.to_str()).and_then(docker_id) == Some(id.as_str())
            })?;
            let key = std::fs::metadata(root).ok()?.ino();
            ns.validate().ok()?;
            Some((key, name))
        })
        .collect()
}

fn decode(
    mut input: impl BufRead,
    roots: &HashMap<u64, String>,
) -> io::Result<Vec<ProcessInstance>> {
    let mut processes = Vec::new();
    let mut path = Vec::new();
    while !input.fill_buf()?.is_empty() {
        // The iterator writes the fixed header, NUL-terminated executable and candidates.
        let mut header = [0; 32];
        input.read_exact(&mut header)?;
        path.clear();
        input.read_until(0, &mut path)?;
        if path.pop() != Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "partial process record",
            ));
        }
        let count = u32::from_ne_bytes(header[28..32].try_into().unwrap());
        let mut container = None;
        let mut unknown = false;
        for _ in 0..count {
            let mut candidate = [0; 88];
            input.read_exact(&mut candidate)?;
            let id = u64::from_ne_bytes(candidate[..8].try_into().unwrap());
            if let Some(name) = roots.get(&id) {
                container = Some(name.clone());
            } else {
                let name = candidate[8..].split(|b| *b == 0).next().unwrap();
                unknown |= std::str::from_utf8(name).ok().and_then(docker_id).is_some();
            }
        }
        // Never publish an undiscovered Docker task as a host process.
        if unknown && container.is_none() {
            continue;
        }
        let Ok(path) = std::str::from_utf8(&path) else {
            continue;
        };
        processes.push(ProcessInstance {
            path: path.to_owned(),
            container,
            start_boottime_ns: u64::from_ne_bytes(header[..8].try_into().unwrap()),
            cgroup_id: u64::from_ne_bytes(header[8..16].try_into().unwrap()),
            exec_id: u64::from_ne_bytes(header[16..24].try_into().unwrap()),
            pid: u32::from_ne_bytes(header[24..28].try_into().unwrap()),
        });
    }
    Ok(processes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(pid: u32, candidates: &[(u64, &str)]) -> Vec<u8> {
        let mut bytes = vec![0; 32];
        bytes[8..16].copy_from_slice(&u64::from(pid).to_ne_bytes());
        bytes[24..28].copy_from_slice(&pid.to_ne_bytes());
        bytes[28..32].copy_from_slice(&(candidates.len() as u32).to_ne_bytes());
        bytes.extend_from_slice(b"/app/api\0");
        for (id, name) in candidates {
            bytes.extend_from_slice(&id.to_ne_bytes());
            let mut buf = [0; 80];
            buf[..name.len()].copy_from_slice(name.as_bytes());
            bytes.extend_from_slice(&buf);
        }
        bytes
    }

    #[test]
    fn only_known_cgroup_roots_identify_containers() {
        let id = "a".repeat(64);
        let scope = format!("docker-{id}.scope");
        let roots = HashMap::from([(40, "app.1".to_owned()), (50, "other".to_owned())]);
        let input = [
            record(1, &[]),
            record(2, &[(2, &"z".repeat(64))]),
            record(3, &[(3, &"d".repeat(77))]),
            record(4, &[(4, &"b".repeat(64)), (40, &scope)]),
            record(5, &[(50, &"b".repeat(64))]),
            record(6, &[(6, &id)]),
            record(7, &[(7, &scope)]),
            record(8, &[]),
        ]
        .concat();
        let got = decode(input.as_slice(), &roots).unwrap();
        assert_eq!(
            got.iter().map(|p| p.pid).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5, 8]
        );
        assert!(got[..3].iter().all(|p| p.container.is_none()));
        assert_eq!(got[3].container.as_deref(), Some("app.1"));
        assert_eq!(got[3].cgroup_id, 4);
        assert_eq!(got[4].container.as_deref(), Some("other"));
        assert!(decode(&input[..50], &roots).is_err());
    }

    #[test]
    #[ignore = "requires privileged kernel BTF and tracing"]
    fn socket_initiators_match_task_inventory() {
        use std::net::{TcpListener, TcpStream, UdpSocket};
        use std::os::fd::OwnedFd;
        use std::process::Command;

        let mut inventory = Inventory::load().unwrap();
        let tasks = inventory.snapshot(&HashMap::new()).unwrap();
        let me = tasks.iter().find(|p| p.pid == std::process::id()).unwrap();
        let binding = self_binding(me);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert_eq!(
            inventory.ownership(&stream).unwrap()[3..],
            [u64::from(me.pid), 0, 0]
        );
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.send_to(b"before discovery", udp.local_addr().unwrap())
            .unwrap();
        assert!(
            inventory
                .resolve(inventory.ownership(&udp).unwrap())
                .is_none()
        );
        inventory.replace_sources(vec![binding.clone()]).unwrap();
        std::io::Write::write_all(&mut &stream, b"after discovery").unwrap();
        udp.send_to(b"x", udp.local_addr().unwrap()).unwrap();
        let connected = UdpSocket::bind("127.0.0.1:0").unwrap();
        connected.connect(udp.local_addr().unwrap()).unwrap();
        connected.send(b"z").unwrap();
        let expected = [
            me.start_boottime_ns,
            me.cgroup_id,
            me.exec_id,
            u64::from(me.pid),
            0,
            1,
        ];
        assert_eq!(inventory.ownership(&stream).unwrap(), expected);
        std::thread::scope(|scope| {
            scope
                .spawn(|| connected.send(b"same process").unwrap())
                .join()
                .unwrap();
        });
        assert_eq!(inventory.ownership(&udp).unwrap(), expected);
        assert_eq!(inventory.ownership(&connected).unwrap(), expected);
        assert_eq!(inventory.resolve(expected), Some(&binding));
        inventory.replace_sources(Vec::new()).unwrap();
        assert!(inventory.resolve(expected).is_none());
        connected.send(b"withdrawn").unwrap();
        assert_eq!(inventory.ownership(&connected).unwrap()[5], 0);
        inventory.replace_sources(vec![binding.clone()]).unwrap();
        inventory.replace_sources(vec![binding.clone()]).unwrap();
        assert!(inventory.resolve(expected).is_none());
        connected.send(b"back").unwrap();
        assert_eq!(inventory.ownership(&connected).unwrap()[5], 2);
        let replacement = SourceBinding {
            service_name: "reassigned".into(),
            ..binding
        };
        inventory
            .replace_sources(vec![replacement.clone()])
            .unwrap();
        assert!(
            inventory
                .resolve(inventory.ownership(&connected).unwrap())
                .is_none()
        );
        connected.send(b"new owner").unwrap();
        assert_eq!(
            inventory.resolve(inventory.ownership(&connected).unwrap()),
            Some(&replacement)
        );
        for fd in [
            OwnedFd::from(connected.try_clone().unwrap()),
            OwnedFd::from(stream.try_clone().unwrap()),
        ] {
            assert!(
                Command::new("python3")
                    .args(["-c", "import socket; socket.socket(fileno=0).send(b'x')"])
                    .stdin(fd.try_clone().unwrap())
                    .status()
                    .unwrap()
                    .success()
            );
            assert_eq!(inventory.ownership(&fd).unwrap()[4], 1);
        }
        connected.send(b"y").unwrap();
        assert_eq!(inventory.ownership(&connected).unwrap()[4..], [1, 0]);
    }

    #[test]
    #[ignore = "requires privileged kernel BTF and tracing"]
    fn reexec_and_udp_tuple_reuse() {
        use std::{net::UdpSocket, os::fd::OwnedFd, process::Command};

        let mut inventory = Inventory::load().unwrap();
        let tasks = inventory.snapshot(&HashMap::new()).unwrap();
        let me = tasks.iter().find(|p| p.pid == std::process::id()).unwrap();
        inventory.replace_sources(vec![self_binding(me)]).unwrap();
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sink.local_addr().unwrap();
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap();
        probe.send_to(b"first", addr).unwrap();
        let first = inventory.ownership(&probe).unwrap();
        assert!(inventory.resolve(first).is_some());
        drop(probe);

        let next = UdpSocket::bind(port).unwrap();
        let script = format!(
            "import socket; socket.socket(fileno=0).sendto(b'second', ('127.0.0.1',{}))",
            addr.port()
        );
        let sender = Command::new("python3")
            .args(["-c", &script])
            .stdin(OwnedFd::from(next.try_clone().unwrap()))
            .spawn()
            .unwrap();
        let sender_pid = sender.id();
        assert!(sender.wait_with_output().unwrap().status.success());
        let next_owner = inventory.ownership(&next).unwrap();
        assert_eq!(next_owner[3..], [u64::from(sender_pid), 0, 0]);

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let exec = format!(
            "import os,socket; s=socket.socket(fileno=0); s.connect(('127.0.0.1',{})); os.execvp('python3',['python3','-c',\"import socket;socket.socket(fileno=0).send(b'x')\"])",
            addr.port()
        );
        let child = Command::new("python3")
            .args(["-c", &exec])
            .stdin(OwnedFd::from(socket.try_clone().unwrap()))
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(child.wait_with_output().unwrap().status.success());
        assert_eq!(
            inventory.ownership(&socket).unwrap()[3..],
            [u64::from(pid), 1, 0]
        );
    }

    #[test]
    #[ignore = "requires privileged kernel BTF and BPF task iterators"]
    fn current_process_is_visible() {
        Inventory::check_kernel().unwrap();
        let mut inventory = Inventory::load().unwrap();
        let tasks = inventory.snapshot(&HashMap::new()).unwrap();
        let me = tasks.iter().find(|p| p.pid == std::process::id()).unwrap();
        assert_eq!(me.path, std::env::current_exe().unwrap().to_str().unwrap());
        assert_ne!(me.start_boottime_ns, 0);
        assert_ne!(me.cgroup_id, 0);
    }
}
