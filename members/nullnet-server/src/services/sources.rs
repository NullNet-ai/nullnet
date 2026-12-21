use super::input::{MatchEntry, MatchIndex};
use nullnet_grpc_lib::nullnet_grpc::{ServiceReport, SourceBinding};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

type Selector<'a> = (Option<&'a str>, Option<&'a str>);

impl MatchEntry {
    fn selector(&self) -> Selector<'_> {
        (
            self.docker_container.as_deref(),
            self.process_path.as_deref(),
        )
    }
}

pub(crate) fn check_selectors<'a>(
    entries: impl IntoIterator<Item = &'a MatchEntry>,
) -> Result<(), String> {
    let mut seen = HashMap::new();
    for entry in entries {
        let key = (entry.selector(), entry.host_ip);
        if let Some(other) = seen.insert(key, &entry.name) {
            return Err(format!(
                "services '{other}' and '{}' have indistinguishable source selectors",
                entry.name
            ));
        }
    }
    Ok(())
}

pub(crate) type Endpoints = HashMap<String, Vec<(String, Option<u16>, Option<String>)>>;

#[derive(Default)]
pub(crate) struct Discovery {
    pub endpoints: Endpoints,
    pub sources: Vec<SourceBinding>,
    pub process_containers: Vec<String>,
}

pub(crate) fn process_containers(index: &MatchIndex, node: IpAddr) -> HashSet<&str> {
    index
        .values()
        .flatten()
        .filter(|e| e.host_ip.is_none_or(|ip| node == IpAddr::V4(ip)))
        .filter_map(|e| e.process_path.as_ref().and(e.docker_container.as_deref()))
        .collect()
}

pub(crate) fn discover(index: &MatchIndex, node: IpAddr, report: &ServiceReport) -> Discovery {
    let mut by_selector = HashMap::new();
    for (stack, entries) in index {
        for entry in entries {
            if entry.host_ip.is_some_and(|ip| node != IpAddr::V4(ip)) {
                continue;
            }
            let owner = by_selector
                .entry(entry.selector())
                .or_insert((stack, entry));
            if entry.host_ip.is_some() {
                *owner = (stack, entry);
            }
        }
    }

    let mut discovery = Discovery::default();
    let scoped = process_containers(index, node);
    let mut endpoints = HashSet::new();
    let mut register = |key: Selector<'_>, container: Option<&str>| {
        let &(stack, entry) = by_selector.get(&key)?;
        if endpoints.insert((&entry.name, container.map(String::from))) {
            discovery.endpoints.entry(stack.clone()).or_default().push((
                entry.name.clone(),
                entry.port,
                container.map(String::from),
            ));
        }
        Some(entry)
    };

    let mut containers = HashMap::new();
    for c in &report.containers {
        if scoped.contains(c.match_key.as_str()) {
            discovery.process_containers.push(c.real_name.clone());
        }
        containers.insert(c.real_name.as_str(), c.match_key.as_str());
        register((Some(&c.match_key), None), Some(&c.real_name));
    }
    for p in &report.processes {
        let container = p.container.as_deref();
        let key = match container {
            Some(name) => {
                let Some(&key) = containers.get(name) else {
                    continue;
                };
                Some(key)
            }
            None => None,
        };
        // One endpoint can serve several workers. Each has a distinct source lifetime.
        let owner = register((key, Some(&p.path)), container);
        let Some(entry) = owner.or_else(|| register((key, None), container)) else {
            continue;
        };
        discovery.sources.push(SourceBinding {
            service_name: entry.name.clone(),
            pid: p.pid,
            start_boottime_ns: p.start_boottime_ns,
            cgroup_id: p.cgroup_id,
            exec_id: p.exec_id,
            container: p.container.clone(),
        });
    }
    discovery
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::input::validate_stack_toml;
    use nullnet_grpc_lib::nullnet_grpc::{Container, ProcessInstance};

    fn task(pid: u32, path: &str, container: Option<&str>) -> ProcessInstance {
        ProcessInstance {
            path: path.into(),
            pid,
            container: container.map(String::from),
            cgroup_id: 10,
            exec_id: 1,
            start_boottime_ns: u64::from(pid) * 100,
        }
    }

    #[test]
    fn processes_have_distinct_sources_but_share_delivery_endpoints() {
        let (_, entries, _) = validate_stack_toml(
            r#"
[[services]]
name = "default"
docker_container = "app"
host_ip = "192.0.2.1"
[[services]]
name = "api"
docker_container = "app"
process_path = "/api"
host_ip = "192.0.2.1"
[[services]]
name = "host"
process_path = "/api"
host_ip = "192.0.2.1"
"#,
        )
        .unwrap();
        let index = MatchIndex::from([("stack".into(), entries)]);
        let report = ServiceReport {
            containers: vec![Container {
                match_key: "app".into(),
                real_name: "app.1".into(),
                ..Default::default()
            }],
            processes: vec![
                task(11, "/api", Some("app.1")),
                task(12, "/api", Some("app.1")),
                task(13, "/other", Some("app.1")),
                task(14, "/api", None),
                task(15, "/api", Some("retired")),
            ],
            conflicting_cidrs: vec![],
        };
        let local = discover(&index, "192.0.2.1".parse().unwrap(), &report);
        assert_eq!(local.process_containers, ["app.1"]);
        assert_eq!(local.endpoints["stack"].len(), 3);
        let actual: Vec<_> = local
            .sources
            .iter()
            .map(|s| (s.pid, s.service_name.as_str()))
            .collect();
        assert_eq!(
            actual,
            [(11, "api"), (12, "api"), (13, "default"), (14, "host")]
        );
        let remote = discover(&index, "192.0.2.2".parse().unwrap(), &report);
        assert!(remote.process_containers.is_empty());
        assert!(remote.sources.is_empty() && remote.endpoints.is_empty());
    }

    #[test]
    fn port_does_not_disambiguate_initiators() {
        assert!(
            validate_stack_toml(
                r#"
[[services]]
name = "api"
docker_container = "app"
process_path = "/api"
port = 80
[[services]]
name = "worker"
docker_container = "app"
process_path = "/api"
port = 81
"#
            )
            .is_err()
        );
    }
}
