use crate::congestion::CongestionController;
use crate::db::Db;
use crate::events::EventStore;
use crate::orchestrator::Orchestrator;
use crate::services::input::{MatchIndex, RouteMap, StackMap};
use crate::sessions::SessionStore;
use axum::Router;
use axum::routing::{delete, get, patch, post};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{Notify, RwLock};

mod auth;
mod certificates;
mod config;
mod email_alert_settings;
mod events;
mod events_stream;
mod graph;
mod health;
mod nodes;
mod observation;
mod routes;
mod service_config;
mod services;
mod sessions;
mod stacks;
mod static_files;
mod tls;

pub(crate) const HTTP_PORT: u16 = 8080;

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) config_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) services: Arc<RwLock<StackMap>>,
    /// Explicit `[[route]]` entries, partitioned by stack name — read for
    /// cross-stack `(host, path)` conflict checks on config/route saves. See
    /// docs/http-path-routing-design.md.
    pub(crate) routes: Arc<RwLock<RouteMap>>,
    /// Host-match index, rebuilt alongside `services`. The config/route save
    /// handlers merge their stack's freshly-validated entries into this
    /// directly — see `nullnet_grpc_impl::NullnetGrpcImpl`'s field docs.
    pub(crate) match_index: Arc<RwLock<MatchIndex>>,
    pub(crate) orchestrator: Orchestrator,
    pub(crate) congestion: Arc<CongestionController>,
    pub(crate) events: EventStore,
    /// Persisted ingress/egress session history behind the Sessions page.
    pub(crate) sessions: SessionStore,
    pub(crate) db: Db,
    /// Notified by the config/route save/delete handlers after a successful
    /// DB write — the in-process replacement for what the removed
    /// `services.toml` file watcher used to trigger. See
    /// `nullnet_grpc_impl::NullnetGrpcImpl`'s field docs for what each wakes.
    pub(crate) config_changed: Arc<Notify>,
    pub(crate) port_mappings_changed: Arc<Notify>,
    pub(crate) http_routes_changed: Arc<Notify>,
}

pub async fn serve(
    state: AppState,
    certificates: tokio::sync::watch::Receiver<nullnet_grpc_lib::nullnet_grpc::CertBundle>,
) {
    let config = tls::configure(certificates, state.events.clone()).await;
    // Guarded by `auth::require_auth`: every route here needs a valid
    // access-token cookie. Individual handlers additionally check their own
    // required scope (see `http_server::auth::require_scope`).
    let protected = Router::new()
        .route("/api/stacks", get(stacks::stacks_handler))
        .route("/api/services/{stack}", get(services::services_handler))
        .route("/api/nodes/{stack}", get(nodes::nodes_handler))
        .route(
            "/api/routes/{stack}",
            get(routes::routes_handler).post(routes::save_handler),
        )
        .route(
            "/api/service-config/{stack}",
            get(service_config::service_config_handler)
                .post(service_config::save_handler)
                .delete(service_config::delete_handler),
        )
        .route(
            "/api/service-config/{stack}/export",
            get(service_config::export_handler),
        )
        .route(
            "/api/service-config/{stack}/import",
            post(service_config::import_handler),
        )
        .route("/api/observation/{stack}", get(observation::list_handler))
        .route(
            "/api/observation/{stack}/start",
            post(observation::start_handler),
        )
        .route(
            "/api/observation/{stack}/{id}/stop",
            post(observation::stop_handler),
        )
        .route(
            "/api/observation/{stack}/{id}/apply",
            post(observation::apply_handler),
        )
        .route("/api/graph/{stack}", get(graph::graph_handler))
        .route("/api/sessions/{stack}", get(sessions::list_handler))
        .route(
            "/api/sessions/{stack}/history",
            get(sessions::history_handler),
        )
        .route("/api/sessions/{stack}/count", get(sessions::count_handler))
        .route(
            "/api/sessions/{stack}/{id}",
            delete(sessions::teardown_handler),
        )
        .route("/api/certificates", get(certificates::list_handler))
        .route(
            "/api/certificates/request",
            post(certificates::request_handler),
        )
        .route(
            "/api/certificates/{domain}",
            delete(certificates::delete_handler),
        )
        .route(
            "/api/events/email-alerts",
            get(email_alert_settings::get)
                .put(email_alert_settings::save)
                .delete(email_alert_settings::disable),
        )
        .route("/api/events", get(events::events_handler))
        .route(
            "/api/events/stream",
            get(events_stream::events_stream_handler),
        )
        .route("/api/auth/logout", post(auth::logout_handler))
        .route("/api/auth/me", get(auth::me_handler))
        .route("/api/auth/mfa/setup", post(auth::setup_handler))
        .route("/api/auth/mfa/confirm", post(auth::confirm_handler))
        .route("/api/auth/mfa/disable", post(auth::disable_handler))
        .route(
            "/api/auth/users",
            get(auth::list_handler).post(auth::create_handler),
        )
        .route(
            "/api/auth/users/{id}",
            patch(auth::update_handler).delete(auth::delete_handler),
        )
        .route_layer(axum::middleware::from_fn(auth::require_auth));

    // No auth required — login/refresh have no session yet by definition,
    // health is a plain liveness check, and the SPA fallback must stay open
    // so the browser can load the login page itself.
    let public = Router::new()
        .route("/api/health", get(health::health))
        .route("/api/auth/login", post(auth::login_handler))
        .route("/api/auth/mfa/verify", post(auth::mfa_verify_handler))
        .route("/api/auth/refresh", post(auth::refresh_handler))
        .fallback(get(static_files::static_handler));

    let app = protected.merge(public).with_state(state);

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), HTTP_PORT);
    axum_server::bind_rustls(addr, config)
        .serve(app.into_make_service())
        .await
        .expect("HTTPS server error");
}
