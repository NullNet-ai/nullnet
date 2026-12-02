use crate::nullnet_proxy::{ConnectionGuard, NullnetProxy, UpstreamError};
use crate::port_mappings::MappingEntry;
use nullnet_grpc_lib::nullnet_grpc::{
    AgentEvent, AgentUdpListenerBindFailed, AgentUdpUpstreamConnectFailed,
    AgentUpstreamLookupFailed, ProxyRequest, agent_event::Event as AgentEventKind,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const SWEEP_INTERVAL: Duration = Duration::from_secs(10);
const MAX_DATAGRAM: usize = 65536;

/// A live client↔upstream relay, keyed by the client's `(ip, port)`. UDP has
/// no connection-close signal, so unlike TCP, sessions are only ever reaped
/// by the idle-timeout sweep below — which is therefore what "close" means for
/// the server's open-connection count.
struct Session {
    /// Connected to the upstream — `send`/`recv` address themselves.
    upstream: Arc<UdpSocket>,
    /// Pumps upstream replies back to the client via the shared listening
    /// socket. Aborted when the session is swept.
    relay_handle: JoinHandle<()>,
    last_active: Instant,
    /// Reports the close when this session leaves the map, whichever path
    /// removes it. Note `idle_timeout_secs == 0` means no session is ever
    /// swept, so the edge stays pinned for as long as the proxy runs — the
    /// intended reading of "this service has no idle timeout".
    _close: ConnectionGuard,
}

/// Bind a UDP listener on `listen_port` and relay datagrams to the service
/// named in `mapping`. The first datagram from a given client address
/// resolves an upstream via the same `Proxy` RPC the TCP/HTTP paths use;
/// subsequent datagrams from that address reuse the session until it goes
/// idle for `mapping.idle_timeout_secs` (0 disables the timeout, same as
/// everywhere else in the config).
pub(crate) async fn run(
    proxy: NullnetProxy,
    listen_port: u16,
    mapping: watch::Receiver<MappingEntry>,
) {
    let socket = match UdpSocket::bind(("0.0.0.0", listen_port)).await {
        Ok(s) => s,
        Err(e) => {
            let service_name = mapping.borrow().service_name.clone();
            eprintln!("[udp/{listen_port}] bind failed: {e}");
            let _ = proxy
                .server
                .report_event(AgentEvent {
                    event: Some(AgentEventKind::UdpListenerBindFailed(
                        AgentUdpListenerBindFailed {
                            listen_port: u32::from(listen_port),
                            service_name,
                            error_message: e.to_string(),
                        },
                    )),
                })
                .await;
            return;
        }
    };
    let socket = Arc::new(socket);
    routine_log!("[udp/{listen_port}] listening");
    let mut sessions: HashMap<SocketAddr, Session> = HashMap::new();
    let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
    let mut buf = vec![0u8; MAX_DATAGRAM];

    loop {
        tokio::select! {
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok((n, src)) => {
                        handle_datagram(&proxy, &socket, &mapping, &mut sessions, src, &buf[..n]).await;
                    }
                    Err(e) => eprintln!("[udp/{listen_port}] recv error: {e}"),
                }
            }
            _ = sweep.tick() => {
                sweep_idle(&mut sessions, mapping.borrow().idle_timeout_secs);
            }
        }
    }
}

async fn handle_datagram(
    proxy: &NullnetProxy,
    listen_socket: &Arc<UdpSocket>,
    mapping: &watch::Receiver<MappingEntry>,
    sessions: &mut HashMap<SocketAddr, Session>,
    src: SocketAddr,
    data: &[u8],
) {
    if let Some(session) = sessions.get_mut(&src) {
        session.last_active = Instant::now();
        if let Err(e) = session.upstream.send(data).await {
            eprintln!("[udp] send to upstream failed: {e}");
        }
        return;
    }

    let entry = mapping.borrow().clone();
    let proxy_req = ProxyRequest {
        client_ip: src.ip().to_string(),
        service_name: entry.service_name.clone(),
        ..Default::default()
    };
    // Ingress country policy: an explicit deny drops the datagram (no session).
    // A check error is logged and allowed through.
    match proxy
        .server
        .check_ingress(entry.service_name.clone(), src.ip().to_string())
        .await
    {
        Ok(false) => {
            routine_log!(
                "[udp] ingress policy denied {src} -> '{}'",
                entry.service_name
            );
            return;
        }
        Ok(true) => {}
        Err(e) => eprintln!(
            "[udp] ingress check failed for '{}': {e}",
            entry.service_name
        ),
    }
    let upstream_addr = match proxy.get_or_add_upstream(proxy_req).await {
        Ok(u) => {
            routine_log!(
                "[udp] new session from {src} → '{}' resolved upstream {u}",
                entry.service_name
            );
            u
        }
        // A name no stack declares — a probe or a stale alias. Logged, not
        // evented: only a name that is ours failing to resolve is an error.
        Err(UpstreamError::UnknownService) => {
            routine_log!(
                "[udp] ignoring request for unknown service '{}' (client {src})",
                entry.service_name
            );
            return;
        }
        Err(UpstreamError::Reported(reason)) => {
            eprintln!(
                "[udp] upstream lookup failed for '{}' (client {src}): {reason}",
                entry.service_name
            );
            return;
        }
        Err(UpstreamError::Failed(error_message)) => {
            eprintln!(
                "[udp] upstream lookup failed for '{}' (client {src}): {error_message}",
                entry.service_name
            );
            let _ = proxy
                .server
                .report_event(AgentEvent {
                    event: Some(AgentEventKind::UpstreamLookupFailed(
                        AgentUpstreamLookupFailed {
                            service_name: entry.service_name,
                            client_ip: src.ip().to_string(),
                            error_message,
                        },
                    )),
                })
                .await;
            return;
        }
    };

    // Armed the instant the server has counted this session. The two early
    // returns below drop it and report the close; otherwise it moves into the
    // `Session` and lives until the sweep removes it.
    let close_guard = ConnectionGuard::new(
        proxy.server.clone(),
        entry.service_name.clone(),
        src.ip().to_string(),
    );

    let socket = async {
        let socket = UdpSocket::bind(("0.0.0.0", 0))
            .await
            .map_err(|e| format!("bind: {e}"))?;
        socket
            .connect(upstream_addr)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        Ok::<_, String>(socket)
    }
    .await;
    let upstream_socket = match socket {
        Ok(socket) => socket,
        Err(error_message) => {
            eprintln!("[udp] upstream {upstream_addr} failed (client {src}): {error_message}");
            let _ = proxy
                .server
                .report_event(AgentEvent {
                    event: Some(AgentEventKind::UdpUpstreamConnectFailed(
                        AgentUdpUpstreamConnectFailed {
                            service_name: entry.service_name,
                            client_ip: src.ip().to_string(),
                            error_message,
                        },
                    )),
                })
                .await;
            return;
        }
    };
    let upstream_socket = Arc::new(upstream_socket);

    let relay_socket = listen_socket.clone();
    let relay_upstream = upstream_socket.clone();
    let relay_handle = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        while let Ok(n) = relay_upstream.recv(&mut buf).await {
            if relay_socket.send_to(&buf[..n], src).await.is_err() {
                break;
            }
        }
    });

    if let Err(e) = upstream_socket.send(data).await {
        eprintln!("[udp] initial send to upstream {upstream_addr} failed (client {src}): {e}");
    }

    sessions.insert(
        src,
        Session {
            upstream: upstream_socket,
            relay_handle,
            last_active: Instant::now(),
            _close: close_guard,
        },
    );
}

/// `idle_timeout_secs == 0` disables the timeout, same convention as the
/// server's per-service `timeout` everywhere else.
fn sweep_idle(sessions: &mut HashMap<SocketAddr, Session>, idle_timeout_secs: u64) {
    if idle_timeout_secs == 0 {
        return;
    }
    let timeout = Duration::from_secs(idle_timeout_secs);
    let now = Instant::now();
    let expired: Vec<SocketAddr> = sessions
        .iter()
        .filter(|(_, s)| now.duration_since(s.last_active) >= timeout)
        .map(|(addr, _)| *addr)
        .collect();
    for addr in expired {
        if let Some(session) = sessions.remove(&addr) {
            session.relay_handle.abort();
            routine_log!("[udp] session from {addr} swept (idle > {idle_timeout_secs}s)");
        }
    }
}
