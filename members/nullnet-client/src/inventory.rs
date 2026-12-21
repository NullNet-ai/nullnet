use aya::{Btf, Ebpf, programs::Iter};
use nullnet_grpc_lib::nullnet_grpc::ProcessInstance;
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader};

pub(crate) struct Inventory(Ebpf);

impl Inventory {
    pub(crate) fn load() -> io::Result<Self> {
        let bpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/process.o"
        )))
        .map_err(io::Error::other)?;
        let mut inventory = Self(bpf);
        let btf = Btf::from_sys_fs().map_err(io::Error::other)?;
        inventory
            .program()?
            .load("task", &btf)
            .map_err(io::Error::other)?;
        Ok(inventory)
    }

    fn program(&mut self) -> io::Result<&mut Iter> {
        self.0
            .program_mut("inventory")
            .ok_or_else(|| io::Error::other("missing process iterator"))?
            .try_into()
            .map_err(io::Error::other)
    }

    pub(crate) fn snapshot(
        &mut self,
        containers: &HashMap<String, String>,
    ) -> io::Result<Vec<ProcessInstance>> {
        let program = self.program()?;
        let id = program.attach().map_err(io::Error::other)?;
        let file = program
            .take_link(id)
            .map_err(io::Error::other)?
            .into_file()
            .map_err(io::Error::other)?;
        decode(BufReader::new(file), containers)
    }
}

fn decode(
    mut input: impl BufRead,
    containers: &HashMap<String, String>,
) -> io::Result<Vec<ProcessInstance>> {
    let mut processes = Vec::new();
    let mut path = Vec::new();
    while !input.fill_buf()?.is_empty() {
        let mut header = [0; 108];
        input.read_exact(&mut header)?;
        path.clear();
        input.read_until(0, &mut path)?;
        if path.pop() != Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "partial process record",
            ));
        }
        let Ok(path) = std::str::from_utf8(&path) else {
            continue;
        };
        let scope = header[28..].split(|b| *b == 0).next().unwrap();
        let container = if scope.is_empty() {
            None
        } else {
            let Ok(scope) = std::str::from_utf8(scope) else {
                continue;
            };
            let id = scope
                .strip_prefix("docker-")
                .and_then(|id| id.strip_suffix(".scope"))
                .unwrap_or(scope);
            let Some(name) = containers.get(id) else {
                continue;
            };
            Some(name.clone())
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

    fn record(pid: u32, scope: &str) -> Vec<u8> {
        let mut bytes = vec![0; 108];
        bytes[24..28].copy_from_slice(&pid.to_ne_bytes());
        bytes[28..28 + scope.len()].copy_from_slice(scope.as_bytes());
        bytes.extend_from_slice(b"/app/api\0");
        bytes
    }

    #[test]
    fn unknown_docker_tasks_are_never_host_processes() {
        let id = "a".repeat(64);
        let tasks = HashMap::from([(id.clone(), "app.1".to_owned())]);
        let input = [
            record(1, ""),
            record(2, &format!("docker-{id}.scope")),
            record(3, &"b".repeat(64)),
            record(4, &id),
        ]
        .concat();
        let got = decode(input.as_slice(), &tasks).unwrap();
        assert_eq!(got.len(), 3);
        assert!(got[0].container.is_none());
        assert_eq!(got[1].container.as_deref(), Some("app.1"));
        assert_eq!(got[2].pid, 4);
        assert!(decode(&input[..109], &tasks).is_err());
    }

    #[test]
    #[ignore = "requires privileged kernel BTF and BPF task iterators"]
    fn current_process_is_visible() {
        let mut inventory = Inventory::load().unwrap();
        let tasks = inventory.snapshot(&HashMap::new()).unwrap();
        let me = tasks.iter().find(|p| p.pid == std::process::id()).unwrap();
        assert_eq!(me.path, std::env::current_exe().unwrap().to_str().unwrap());
        assert_ne!(me.start_boottime_ns, 0);
        assert_ne!(me.cgroup_id, 0);
    }
}
