macro_rules! routine_log {
    ($($arg:tt)*) => {{
        #[cfg(debug_assertions)]
        println!($($arg)*);
        #[cfg(not(debug_assertions))]
        if false {
            println!($($arg)*);
        }
    }};
}

mod auth;
mod cert;
mod cert_renewal;
mod certs;
mod congestion;
mod crypto;
mod db;
mod email_alerts;
mod env;
mod event_summary;
mod events;
mod geo;
mod graphviz;
mod grpc_tls;
mod http_server;
mod net;
mod net_id_pool;
mod nullnet_grpc_impl;
mod orchestrator;
mod retention;
mod services;
mod sessions;
#[cfg(test)]
mod tests;
mod timeout;

use crate::nullnet_grpc_impl::NullnetGrpcImpl;
use nullnet_grpc_lib::nullnet_grpc::nullnet_grpc_server::NullnetGrpcServer;
use nullnet_liberror::{Error, ErrorHandler, Location, location};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::{panic, process};
use tonic::transport::{Identity, Server, ServerTlsConfig};

/// Default path for the SQLite database; override with `DATABASE_URL`.
const DEFAULT_DATABASE_URL: &str = "/var/nullnet/data/nullnet.db";

#[inline(always)]
fn routine_diagnostics() -> bool {
    cfg!(debug_assertions)
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    let shutdown_signal = shutdown.clone();
    ctrlc::set_handler(move || shutdown_signal.notify_one()).handle_err(location!())?;
    // let _gag1: gag::Redirect<std::fs::File>;
    // let _gag2: gag::Redirect<std::fs::File>;
    // if let Some((gag1, gag2)) = redirect_stdout_stderr_to_file() {
    //     _gag1 = gag1;
    //     _gag2 = gag2;
    // } else {
    //     println!("Failed to redirect stdout and stderr to file, logs will be printed to console");
    // }

    let port = std::env::var("CONTROL_SERVICE_PORT")
        .unwrap_or_else(|_| "50051".to_string())
        .parse::<std::num::NonZeroU16>()
        .handle_err(location!())?;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port.get());

    // cert private keys are encrypted at rest with this key; fail fast if absent
    crypto::init_from_env()?;
    // JWT signing key + MFA-secret encryption key: same fail-fast pattern,
    // distinct keys/env vars so neither shares blast radius with the other
    // or with CERT_ENCRYPTION_KEY.
    auth::jwt::init_from_env()?;
    auth::mfa_crypto::init_from_env()?;

    // SQLite-backed storage for server data (stack configs, auth, events;
    // certs are still file-based): pending schema migrations run
    // automatically before anything else starts.
    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| DEFAULT_DATABASE_URL.to_string());
    let mut db = db::Db::open(&database_url).await?;
    // Create the first admin account if none exists yet. Defaults to
    // 'admin'/'admin' when the bootstrap env vars aren't set, so a fresh
    // deployment is never locked out of its own admin UI — but that's a
    // well-known credential pair, so warn loudly every time it's used.
    let bootstrap_username_env = std::env::var("ADMIN_BOOTSTRAP_USERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let bootstrap_password_env = std::env::var("ADMIN_BOOTSTRAP_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty());
    if bootstrap_username_env.is_none() || bootstrap_password_env.is_none() {
        eprintln!(
            "WARNING: ADMIN_BOOTSTRAP_USERNAME/ADMIN_BOOTSTRAP_PASSWORD not set — defaulting the \
             initial admin account to 'admin'/'admin'. Change this password immediately after \
             first login (this only affects a brand-new deployment with no existing users)."
        );
    }
    let bootstrap_username = bootstrap_username_env.unwrap_or_else(|| "admin".to_string());
    let bootstrap_password = bootstrap_password_env.unwrap_or_else(|| "admin".to_string());
    auth::bootstrap::ensure_admin_exists(&db, Some(&bootstrap_username), Some(&bootstrap_password))
        .await?;

    // The firewall allowlist is now global (single point of decision). An empty
    // ingress-TCP list means every client's host firewall drops ALL inbound TCP —
    // including SSH — on startup, so warn loudly rather than silently lock out the
    // fleet on the next client restart.
    if env::INGRESS_ALLOW_TCP_PORTS.is_empty() {
        eprintln!(
            "WARNING: INGRESS_ALLOW_TCP_PORTS is empty — every client firewall will drop all \
             inbound TCP (including SSH/22). Set it in the server .env before starting clients."
        );
    }

    // Server-only TLS: encrypts the channel (WatchCertificates streams
    // customer private keys) but doesn't yet authenticate clients — mTLS is
    // a separate, still-open follow-up for that.
    let (cert_pem, key_pem) = grpc_tls::load_or_generate().await?;
    let tls_config = ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, key_pem));
    let mut server = Server::builder()
        .tls_config(tls_config)
        .handle_err(location!())?;

    email_alerts::start(&mut db, &database_url)
        .await
        .handle_err(location!())?;
    let nullnet = init_nullnet(db.clone()).await?;
    let certificates = nullnet.certificates();
    let app_state = http_server::AppState {
        config_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        services: nullnet.services().clone(),
        routes: nullnet.routes().clone(),
        match_index: nullnet.match_index().clone(),
        congestion: nullnet.congestion().clone(),
        events: nullnet.orchestrator().events.clone(),
        sessions: nullnet.orchestrator().sessions.clone(),
        orchestrator: nullnet.orchestrator().clone(),
        db,
        config_changed: nullnet.config_changed().clone(),
        port_mappings_changed: nullnet.port_mappings_changed().clone(),
        http_routes_changed: nullnet.http_routes_changed().clone(),
    };

    // auto-renew ACME certs nearing expiry (those with stored DNS credentials)
    cert_renewal::start(
        app_state.events.clone(),
        cert_renewal::RenewalConfig::from_env(),
    );
    // prune persisted events + ended sessions past their retention windows (issue #151)
    retention::start(app_state.db.clone(), retention::RetentionConfig::from_env());

    let events = app_state.events.clone();
    let sessions = app_state.sessions.clone();
    let result = tokio::select! {
        result = server
            .add_service(
                NullnetGrpcServer::new(nullnet)
                    .max_decoding_message_size(50 * 1024 * 1024),
            )
            .serve(addr) => {
            result.handle_err(location!())
        }
        () = http_server::serve(app_state, certificates) => Ok(()),
        () = shutdown.notified() => Ok(()),
    };
    sessions.shutdown().await;
    events.shutdown().await;
    result?;

    Ok(())
}

async fn init_nullnet(db: db::Db) -> Result<NullnetGrpcImpl, Error> {
    if cfg!(not(debug_assertions)) {
        // custom panic hook to correctly clean up the server, even in case a secondary thread fails
        let orig_hook = panic::take_hook();
        panic::set_hook(Box::new(move |panic_info| {
            // invoke the default handler and exit the process
            orig_hook(panic_info);
            process::exit(1);
        }));
    }

    NullnetGrpcImpl::new(db).await
}

// fn redirect_stdout_stderr_to_file()
// -> Option<(gag::Redirect<std::fs::File>, gag::Redirect<std::fs::File>)> {
//     let dir = "/var/log/nullnet";
//     std::fs::create_dir_all(dir).handle_err(location!()).ok()?;
//     let timestamp = chrono::Utc::now().format("%Y-%m-%d_%H-%M-%S");
//     let file_path = format!("{dir}/grpc_{timestamp}.txt");
//     if let Ok(logs_file) = std::fs::OpenOptions::new()
//         .create(true)
//         .append(true)
//         .open(&file_path)
//     {
//         println!("Writing logs to '{file_path}'");
//         return Some((
//             gag::Redirect::stdout(logs_file.try_clone().ok()?).ok()?,
//             gag::Redirect::stderr(logs_file).ok()?,
//         ));
//     }
//     None
// }
