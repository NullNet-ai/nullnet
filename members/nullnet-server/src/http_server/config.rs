//! Shared helpers for the two structured config editors
//! (`service_config.rs`/`routes.rs`) — no routes of its own. `/api/config`
//! (raw TOML text) was retired when storage moved to normalized tables
//! (issue #140 step 3): both editing paths are already structured JSON, and
//! a text view over rows would need its own serialize/parse adapter for no
//! real benefit.

use super::AppState;
use crate::events::Event as ServerEvent;
use crate::services::changes::{ServiceChange, apply_changes};
use crate::services::input::{
    RouteMap, ServicesToml, StackMap, apply_config_update, detect_name_conflicts,
    detect_port_conflicts, detect_route_conflicts,
};
use crate::services::service_info::ServiceInfo;
use crate::services::sources::process_containers;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nullnet_liberror::Error;
use serde::Serialize;

/// A stack name must be a single bare identifier — matches the charset the
/// UI enforces (`[A-Za-z0-9_-]+`) and what the legacy `services/<stack>.toml`
/// filenames required.
pub(super) fn valid_stack_name(stack: &str) -> bool {
    !stack.is_empty()
        && stack
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Cross-stack `(protocol, listen_port)` conflict pre-check, shared by every
/// save path that can introduce one: look for a conflict `stack` is party to
/// in `candidate` (the live set with `stack`'s new services already swapped
/// in) and format it for the UI.
pub(super) fn port_conflict_message(candidate: &StackMap, stack: &str) -> Option<String> {
    detect_port_conflicts(candidate)
        .into_iter()
        .find(|c| c.stack_a == stack || c.stack_b == stack)
        .map(|c| {
            let (other_stack, other_service) = if c.stack_a == stack {
                (c.stack_b, c.service_b)
            } else {
                (c.stack_a, c.service_a)
            };
            format!(
                "listen_port {} ({:?}) already used by service '{other_service}' in stack '{other_stack}'",
                c.listen_port, c.protocol
            )
        })
}

/// Same idea as [`port_conflict_message`], for this stack's `[[route]]`
/// `(host, path)` pairs — including its own explicit routes clashing with
/// each other.
pub(super) fn route_conflict_message(candidate: &RouteMap, stack: &str) -> Option<String> {
    detect_route_conflicts(candidate)
        .into_iter()
        .find(|c| c.stack_a == stack || c.stack_b == stack)
        .map(|c| {
            let other_stack = if c.stack_a == stack {
                c.stack_b
            } else {
                c.stack_a
            };
            format!(
                "route '{} {}' already claimed by stack '{other_stack}'",
                c.host, c.path
            )
        })
}

/// Same idea as [`port_conflict_message`], for service names: they're global
/// too, because every name-based lookup (proxy upstream, backend trigger,
/// ingress policy) carries no stack. Backend names count too — see
/// [`detect_name_conflicts`].
pub(super) fn name_conflict_message(candidate: &StackMap, stack: &str) -> Option<String> {
    detect_name_conflicts(candidate)
        .into_iter()
        .find(|c| c.stack_a == stack || c.stack_b == stack)
        .map(|c| {
            let other_stack = if c.stack_a == stack {
                c.stack_b
            } else {
                c.stack_a
            };
            format!(
                "service name '{}' already used in stack '{other_stack}'",
                c.service
            )
        })
}

#[derive(Serialize)]
pub(super) struct SaveResult {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub(super) fn saved_ok() -> Response {
    axum::Json(SaveResult {
        ok: true,
        error: None,
    })
    .into_response()
}

pub(super) fn rejected(status: StatusCode, error: impl Into<String>) -> Response {
    (
        status,
        axum::Json(SaveResult {
            ok: false,
            error: Some(error.into()),
        }),
    )
        .into_response()
}

/// Re-read every stack from the DB and apply it live — the in-process,
/// synchronous equivalent of what the removed `services.toml` file watcher
/// did on a debounced reload. Reloading the full authoritative DB state
/// (rather than patching the one changed stack into an in-memory snapshot
/// taken before the write) is deliberate: it's what keeps a concurrent save
/// to a *different* stack from being clobbered by a stale snapshot, the same
/// way the old watcher's full-directory reload self-healed concurrent file
/// writes. Conflicts are rechecked here too — a save's own pre-write check
/// only rules out conflicts against the snapshot it read; this is the
/// authoritative backstop, exactly like the watcher's reload branch.
pub(super) async fn reload_and_apply(state: &AppState) -> Result<(), Error> {
    let (loaded_services, loaded_index, loaded_routes) = ServicesToml::load(&state.db).await?;
    let conflicts = detect_port_conflicts(&loaded_services);
    let route_conflicts = detect_route_conflicts(&loaded_routes);
    let name_conflicts = detect_name_conflicts(&loaded_services);
    if conflicts.is_empty() && route_conflicts.is_empty() && name_conflicts.is_empty() {
        apply_loaded(state, loaded_services, loaded_index, loaded_routes).await;
    } else {
        for c in conflicts {
            state
                .orchestrator
                .events
                .emit(ServerEvent::port_mapping_conflict(
                    c.stack_a,
                    c.service_a,
                    c.stack_b,
                    c.service_b,
                    format!("{:?}", c.protocol),
                    c.listen_port,
                ))
                .await;
        }
        for c in route_conflicts {
            state
                .orchestrator
                .events
                .emit(ServerEvent::route_conflict(
                    c.stack_a, c.stack_b, c.host, c.path,
                ))
                .await;
        }
        for c in name_conflicts {
            state
                .orchestrator
                .events
                .emit(ServerEvent::service_name_conflict(
                    c.stack_a, c.stack_b, c.service,
                ))
                .await;
        }
    }
    Ok(())
}

/// Apply a prevalidated snapshot after its durable state has been saved.
pub(super) async fn apply_loaded(
    state: &AppState,
    loaded_services: StackMap,
    loaded_index: crate::services::input::MatchIndex,
    loaded_routes: RouteMap,
) {
    let mut index = state.match_index.write().await;
    {
        let mut services_mut = state.services.write().await;
        apply_config_update(&mut services_mut, loaded_services, &state.orchestrator).await;
        let mut scopes = std::collections::HashMap::new();
        for (stack, entries) in &loaded_index {
            let stack_map = services_mut.get_mut(stack).unwrap();
            let mut changes = Vec::new();
            for entry in entries {
                let Some(ServiceInfo::Registered(reg)) = stack_map.get_mut(&entry.name) else {
                    continue;
                };
                reg.set_replica_port(entry.port);
                let old = index
                    .get(stack)
                    .and_then(|v| v.iter().find(|e| e.name == entry.name));
                for replica in reg.replicas() {
                    let ip = replica.ip();
                    let replaced = entry
                        .host_ip
                        .is_some_and(|pin| ip != std::net::IpAddr::V4(pin))
                        || old.is_some_and(|e| {
                            e.process_path != entry.process_path
                                || e.docker_container != entry.docker_container
                        });
                    // The same container default can acquire or lose a process-specific sibling.
                    let changed = entry.process_path.is_none()
                        && entry.docker_container.as_deref().is_some_and(|key| {
                            let (before, after) = scopes.entry(ip).or_insert_with(|| {
                                (
                                    process_containers(&index, ip),
                                    process_containers(&loaded_index, ip),
                                )
                            });
                            before.contains(key) != after.contains(key)
                        });
                    if replaced || changed {
                        let name = entry.name.clone();
                        let docker_container = replica.docker_container().map(str::to_string);
                        state
                            .orchestrator
                            .teardown_source_egress(&name, ip, docker_container.as_deref())
                            .await;
                        changes.push(if replaced {
                            ServiceChange::ReplicaRemoved {
                                name,
                                ip,
                                docker_container,
                            }
                        } else {
                            ServiceChange::SourceModeChanged {
                                name,
                                ip,
                                docker_container,
                            }
                        });
                    }
                }
            }
            apply_changes(changes, stack_map, None, &state.orchestrator, stack).await;
        }
    }

    *index = loaded_index;
    drop(index);
    *state.routes.write().await = loaded_routes;
    state.config_changed.notify_one();
    state.port_mappings_changed.notify_one();
    state.http_routes_changed.notify_one();
}
