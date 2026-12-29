use super::AppState;
use super::auth::{AuthContext, require_scope};
use super::config::{
    name_conflict_message, port_conflict_message, rejected, reload_and_apply,
    route_conflict_message, saved_ok, valid_stack_name,
};
use crate::auth::Scope;
use crate::services::input::{
    ServiceToml, ServicesToml, route_entries_to_inserts, services_to_inserts, stack_services,
    validate_stack_toml,
};
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

/// `ServiceToml` already is the wire format we want (see its doc comment) —
/// this just wraps the list the same way `RoutesResponseJson` wraps routes.
#[derive(Serialize)]
struct ServiceConfigResponse {
    services: Vec<ServiceToml>,
    observation_active: bool,
}

#[derive(Deserialize)]
pub(super) struct ServiceConfigRequest {
    services: Vec<ServiceToml>,
}

/// GET a stack's declared services, structured — the widget-config UI's
/// read side, backed by the normalized `services` and `service_triggers` tables.
pub(super) async fn service_config_handler(
    Extension(ctx): Extension<AuthContext>,
    Path(stack): Path<String>,
    State(state): State<AppState>,
) -> Response {
    if let Err(resp) = require_scope(&ctx, Scope::ConfigRead) {
        return resp;
    }
    if !valid_stack_name(&stack) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match ServicesToml::stack_services_from_db(&state.db, &stack).await {
        Ok(Some(services)) => match state.db.observations().active(&stack).await {
            Ok(active) => axum::Json(ServiceConfigResponse {
                services,
                observation_active: active.is_some(),
            })
            .into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        },
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            eprintln!("failed to load service config for '{stack}': {e:?}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// POST the stack's full service list (whole-list replace, like the route
/// editor). Validated against this stack's current routes (a service
/// delete/rename can't silently orphan a route — see
/// `ServicesToml::validate_new_services`), then the same cross-stack
/// port/route conflict pre-check `routes.rs` uses, persisted via
/// `StackRepository::put_services`, and applied live via
/// `config::reload_and_apply`. Creating a stack is a POST to a name with no
/// existing row yet — `put_services` creates the `stacks` row too.
pub(super) async fn save_handler(
    Extension(ctx): Extension<AuthContext>,
    Path(stack): Path<String>,
    State(state): State<AppState>,
    axum::Json(body): axum::Json<ServiceConfigRequest>,
) -> Response {
    if let Err(resp) = require_scope(&ctx, Scope::ConfigWrite) {
        return resp;
    }
    if !valid_stack_name(&stack) {
        return rejected(StatusCode::BAD_REQUEST, "invalid stack name");
    }

    let _config_guard = state.config_lock.lock().await;
    if let Err(response) = super::observation::require_inactive(&state, &stack).await {
        return response;
    }

    // 1. Syntax + semantic validation, against this stack's current routes.
    //    Validated against a clone: `validate_new_services` consumes its
    //    input (it builds a `ServiceInfo` map out of it), but the original
    //    `ServiceToml` list is what gets persisted in step 3.
    let (parsed, match_entries, parsed_routes) =
        match ServicesToml::validate_new_services(&state.db, &stack, body.services.clone()).await {
            Ok(p) => p,
            Err(e) => return rejected(StatusCode::UNPROCESSABLE_ENTITY, e.to_str().to_string()),
        };

    // 2. Cross-stack port/name/route conflicts — same pre-check the route editor uses.
    if let Err(message) = check_sources(&state, &stack, &match_entries).await {
        return rejected(StatusCode::UNPROCESSABLE_ENTITY, message);
    }
    let mut candidate = state.services.read().await.clone();
    candidate.insert(stack.clone(), parsed);
    if let Some(msg) = port_conflict_message(&candidate, &stack) {
        return rejected(StatusCode::UNPROCESSABLE_ENTITY, msg);
    }
    if let Some(msg) = name_conflict_message(&candidate, &stack) {
        return rejected(StatusCode::UNPROCESSABLE_ENTITY, msg);
    }
    let mut candidate_routes = state.routes.read().await.clone();
    candidate_routes.insert(stack.clone(), parsed_routes);
    if let Some(msg) = route_conflict_message(&candidate_routes, &stack) {
        return rejected(StatusCode::UNPROCESSABLE_ENTITY, msg);
    }

    // 3. Valid → persist and apply live.
    let service_inserts = services_to_inserts(&body.services);
    if state
        .db
        .stacks()
        .put_services(&stack, &service_inserts)
        .await
        .is_err()
    {
        return rejected(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to write configuration",
        );
    }
    if let Err(e) = reload_and_apply(&state).await {
        eprintln!("failed to reload config after saving services for '{stack}': {e:?}");
    }

    saved_ok()
}

/// DELETE a stack. Tears its services down immediately and drops it from
/// every live map via `config::reload_and_apply` — moved here (from the
/// retired raw-TOML `config.rs`) since stack lifecycle now lives alongside
/// the services editor.
pub(super) async fn delete_handler(
    Extension(ctx): Extension<AuthContext>,
    Path(stack): Path<String>,
    State(state): State<AppState>,
) -> Response {
    if let Err(resp) = require_scope(&ctx, Scope::ConfigWrite) {
        return resp;
    }
    if !valid_stack_name(&stack) {
        return rejected(StatusCode::BAD_REQUEST, "invalid stack name");
    }

    let _config_guard = state.config_lock.lock().await;
    if let Err(response) = super::observation::require_inactive(&state, &stack).await {
        return response;
    }

    match state.db.stacks().exists(&stack).await {
        Ok(true) => {}
        Ok(false) => return rejected(StatusCode::NOT_FOUND, "stack not found"),
        Err(_) => {
            return rejected(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to delete configuration",
            );
        }
    }
    if state.db.stacks().delete(&stack).await.is_err() {
        return rejected(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to delete configuration",
        );
    }

    if let Err(e) = reload_and_apply(&state).await {
        eprintln!("failed to reload config after deleting '{stack}': {e:?}");
    }

    saved_ok()
}

/// GET the stack's config reconstructed as raw TOML text — the Config
/// page's "Export" button, a manual backup/version-history path alongside
/// the DB (issue #163 review feedback), and the format `import_handler`
/// reads back.
pub(super) async fn export_handler(
    Extension(ctx): Extension<AuthContext>,
    Path(stack): Path<String>,
    State(state): State<AppState>,
) -> Response {
    if let Err(resp) = require_scope(&ctx, Scope::ConfigRead) {
        return resp;
    }
    if !valid_stack_name(&stack) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match ServicesToml::export_toml(&state.db, &stack).await {
        Ok(Some(text)) => {
            let mut resp = text.into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/toml"),
            );
            // `stack` is already `valid_stack_name`-checked (bare
            // identifier chars only), so it's always a valid header value.
            resp.headers_mut().insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&format!("attachment; filename=\"{stack}.toml\""))
                    .expect("valid_stack_name chars are all valid header-value chars"),
            );
            resp
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            eprintln!("failed to export config for '{stack}': {e:?}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// POST raw TOML text (the format `export_handler` produces) as a
/// whole-stack replace of both services and routes — validated the same
/// way the widget-editor `save_handler` validates its JSON (this stack's
/// own routes against its own services, then the cross-stack port/route
/// conflict pre-check), persisted, and applied live. Lets an operator
/// restore a stack from an exported/hand-edited backup instead of
/// rebuilding it widget by widget.
pub(super) async fn import_handler(
    Extension(ctx): Extension<AuthContext>,
    Path(stack): Path<String>,
    State(state): State<AppState>,
    body: String,
) -> Response {
    if let Err(resp) = require_scope(&ctx, Scope::ConfigWrite) {
        return resp;
    }
    if !valid_stack_name(&stack) {
        return rejected(StatusCode::BAD_REQUEST, "invalid stack name");
    }

    let _config_guard = state.config_lock.lock().await;
    if let Err(response) = super::observation::require_inactive(&state, &stack).await {
        return response;
    }

    // 1. Syntax + semantic validation, against this TOML's own routes.
    let (parsed, match_entries, parsed_routes) = match validate_stack_toml(&body) {
        Ok(p) => p,
        Err(e) => return rejected(StatusCode::UNPROCESSABLE_ENTITY, e),
    };

    // 2. Cross-stack port/name/route conflicts — same pre-check the widget editor uses.
    if let Err(message) = check_sources(&state, &stack, &match_entries).await {
        return rejected(StatusCode::UNPROCESSABLE_ENTITY, message);
    }
    let mut candidate = state.services.read().await.clone();
    candidate.insert(stack.clone(), parsed);
    if let Some(msg) = port_conflict_message(&candidate, &stack) {
        return rejected(StatusCode::UNPROCESSABLE_ENTITY, msg);
    }
    if let Some(msg) = name_conflict_message(&candidate, &stack) {
        return rejected(StatusCode::UNPROCESSABLE_ENTITY, msg);
    }
    let mut candidate_routes = state.routes.read().await.clone();
    candidate_routes.insert(stack.clone(), parsed_routes.clone());
    if let Some(msg) = route_conflict_message(&candidate_routes, &stack) {
        return rejected(StatusCode::UNPROCESSABLE_ENTITY, msg);
    }

    // 3. Valid → persist and apply live. `validate_stack_toml` above already
    //    confirmed `body` parses and is semantically valid; this re-parse
    //    is only to get the exact-as-declared `[[services]]` shape to
    //    persist (see `stack_services`'s doc comment).
    let services =
        stack_services(&body).expect("body already validated by validate_stack_toml above");
    let service_inserts = services_to_inserts(&services);
    let route_inserts = route_entries_to_inserts(&parsed_routes);
    if state
        .db
        .stacks()
        .put_configuration(&stack, Some(&service_inserts), Some(&route_inserts))
        .await
        .is_err()
    {
        return rejected(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to write configuration",
        );
    }
    if let Err(e) = reload_and_apply(&state).await {
        eprintln!("failed to reload config after importing TOML for '{stack}': {e:?}");
    }

    saved_ok()
}

async fn check_sources(
    state: &AppState,
    stack: &str,
    entries: &[crate::services::input::MatchEntry],
) -> Result<(), String> {
    let index = state.match_index.read().await;
    let others = index
        .iter()
        .filter(|(name, _)| name.as_str() != stack)
        .flat_map(|(_, entries)| entries);
    crate::services::sources::check_selectors(others.chain(entries))
}
