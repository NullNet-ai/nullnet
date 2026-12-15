use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;

#[derive(Clone, Default, Debug)]
pub(super) struct Clients {
    /// Mapping from service client to client info.
    clients: HashMap<Client, ClientInfo>,
    proxy_expiry: ProxyExpiry,
    dedicated_proxy_count: usize,
    network_users: HashMap<u32, usize>,
    group_carriers: HashMap<IpAddr, BTreeMap<u64, usize>>,
}

#[derive(Clone, Default, Debug)]
struct ProxyExpiry {
    idle: BTreeSet<(Instant, Client)>,
    connected: BTreeSet<Client>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProxyActivity {
    Idle(Instant),
    Connected,
}

impl ProxyActivity {
    fn of(client: &Client, info: &ClientInfo) -> Option<Self> {
        if client.is_proxy().is_none() || info.is_pending() {
            return None;
        }
        Some(if info.open_connections.is_empty() {
            Self::Idle(info.latest)
        } else {
            Self::Connected
        })
    }
}

impl ProxyExpiry {
    fn update(&mut self, client: &Client, old: Option<ProxyActivity>, new: Option<ProxyActivity>) {
        if old == new {
            return;
        }
        match old {
            Some(ProxyActivity::Idle(t)) => {
                self.idle.remove(&(t, client.clone()));
            }
            Some(ProxyActivity::Connected) => {
                self.connected.remove(client);
            }
            None => (),
        }
        match new {
            Some(ProxyActivity::Idle(t)) => {
                self.idle.insert((t, client.clone()));
            }
            Some(ProxyActivity::Connected) => {
                self.connected.insert(client.clone());
            }
            None => (),
        }
    }
}

impl Clients {
    pub(super) fn add_client(&mut self, client: Client, mut client_info: ClientInfo) {
        // Preserve counts accumulated on an existing entry so promoting a
        // reservation to a live entry doesn't reset them and cause a premature
        // teardown. Open connections matter as much as holds: dropping them
        // would strand a live connection's close, underflowing to zero and
        // reaping under it.
        let waiters = match self.clients.get(&client) {
            Some(existing) => {
                client_info.set_holds(existing.active_holds());
                client_info
                    .open_connections
                    .clone_from(&existing.open_connections);
                existing.pending.clone()
            }
            None => None,
        };
        self.remove_client(&client);
        if let Some(proxy) = client.is_proxy() {
            self.dedicated_proxy_count += usize::from(!client_info.policy());
            if let Some(carrier) = client_info.group_carrier() {
                *self
                    .group_carriers
                    .entry(proxy)
                    .or_default()
                    .entry(carrier)
                    .or_default() += 1;
            }
        }
        *self.network_users.entry(client_info.net_id()).or_default() += 1;
        self.proxy_expiry
            .update(&client, None, ProxyActivity::of(&client, &client_info));
        self.clients.insert(client, client_info);
        // The edge is live now: release anything blocked on the reservation.
        if let Some(notify) = waiters {
            notify.notify_waiters();
        }
    }

    /// Drop a reservation that never became an edge, waking whoever waits on
    /// it so they rebuild instead of blocking for the full window. Only
    /// removes a *reserved* entry: a promoted one belongs to whoever holds its
    /// refcount, not to the task that reserved it.
    pub(super) fn remove_pending_client(&mut self, client: &Client) -> bool {
        let Some(notify) = self.clients.get(client).and_then(|ci| ci.pending.clone()) else {
            return false;
        };
        self.remove_client(client);
        notify.notify_waiters();
        true
    }

    pub(super) fn remove_client(&mut self, client: &Client) -> Option<ClientInfo> {
        let info = self.clients.remove(client)?;
        self.proxy_expiry
            .update(client, ProxyActivity::of(client, &info), None);
        let users = self.network_users.get_mut(&info.net_id()).unwrap();
        *users -= 1;
        if *users == 0 {
            self.network_users.remove(&info.net_id());
        }
        if client.is_proxy().is_some() && !info.policy() {
            self.dedicated_proxy_count -= 1;
        }
        if let Some((proxy, carrier)) = client.is_proxy().zip(info.group_carrier()) {
            self.remove_group_carrier(proxy, carrier);
        }
        Some(info)
    }

    fn remove_group_carrier(&mut self, proxy: IpAddr, carrier: u64) {
        let carriers = self
            .group_carriers
            .get_mut(&proxy)
            .expect("group carrier proxy is indexed");
        let users = carriers
            .get_mut(&carrier)
            .expect("group carrier is indexed");
        *users -= 1;
        if *users == 0 {
            carriers.remove(&carrier);
        }
        if carriers.is_empty() {
            self.group_carriers.remove(&proxy);
        }
    }

    pub(super) fn dedicated_proxy_count(&self) -> usize {
        self.dedicated_proxy_count
    }

    pub(super) fn uses_network(&self, id: u32) -> bool {
        self.network_users.contains_key(&id)
    }

    pub(super) fn group_carriers(&self, proxy: IpAddr) -> Option<&BTreeMap<u64, usize>> {
        self.group_carriers.get(&proxy)
    }

    /// The live overlay IP for `client`, or `None` while the edge is only
    /// reserved. A reservation names no network yet, so answering with one
    /// hands out an upstream for a tunnel that does not exist.
    pub(super) fn is_client_setup(&self, client: &Client) -> Option<(Ipv4Addr, u64)> {
        self.clients
            .get(client)
            .filter(|ci| ci.pending.is_none())
            .map(|ci| (ci.server_net, ci.pool_generation))
    }

    /// The handle to wait on when another task is already building this edge.
    pub(super) fn pending_notify(&self, client: &Client) -> Option<Arc<Notify>> {
        self.clients.get(client).and_then(|ci| ci.pending.clone())
    }

    pub(super) fn clients(&self) -> &HashMap<Client, ClientInfo> {
        &self.clients
    }

    pub(super) fn release_hold(&mut self, client: &Client) -> Option<bool> {
        let info = self.clients.get_mut(client)?;
        // A reservation's hold belongs to the task building the edge.
        if info.is_pending() {
            return Some(false);
        }
        info.remove_holds(1);
        Some(info.active_holds() == 0)
    }

    pub(super) fn update_activity(
        &mut self,
        client: &Client,
        update: impl FnOnce(&mut ClientInfo),
    ) -> bool {
        let Some(info) = self.clients.get_mut(client) else {
            return false;
        };
        let old = ProxyActivity::of(client, info);
        update(info);
        self.proxy_expiry
            .update(client, old, ProxyActivity::of(client, info));
        true
    }

    // A disconnected proxy stream can release a pin without a close notification.
    fn orphaned_proxies(&self) -> impl Iterator<Item = &Client> {
        self.proxy_expiry
            .connected
            .iter()
            .filter(|client| self.clients[*client].open_connections() == 0)
    }

    pub(super) fn expired_proxies(
        &self,
        now: Instant,
        timeout: Duration,
    ) -> impl Iterator<Item = &Client> {
        self.proxy_expiry
            .idle
            .iter()
            .take_while(move |(t, _)| !timeout.is_zero() && now.duration_since(*t) >= timeout)
            .map(|(_, client)| client)
            .chain(self.orphaned_proxies())
    }

    pub(super) fn nearest_proxy_expiry(&self, now: Instant, timeout: Duration) -> Option<Duration> {
        self.proxy_expiry
            .idle
            .first()
            .map(|(t, _)| *t)
            .into_iter()
            .chain(self.orphaned_proxies().map(|c| self.clients[c].latest))
            .min()
            .map(|t| timeout.saturating_sub(now.duration_since(t)))
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub(crate) struct Client {
    name: String,
    proxy: Option<IpAddr>,
    /// Source replica identity for service-to-service edges.
    /// A VXLAN connects two specific replicas, so A(a1)→B(b1) and A(a2)→B(b1)
    /// are distinct connections that need separate entries.
    replica: Option<(IpAddr, Option<String>)>,
}

impl Client {
    pub(crate) fn new(name: String, proxy: Option<IpAddr>) -> Self {
        Self {
            name,
            proxy,
            replica: None,
        }
    }

    /// Create a service-to-service client identified by its source replica.
    pub(crate) fn new_service(
        name: String,
        replica_ip: IpAddr,
        replica_docker: Option<String>,
    ) -> Self {
        Self {
            name,
            proxy: None,
            replica: Some((replica_ip, replica_docker)),
        }
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn display_name(&self) -> String {
        if let Some(proxy) = self.proxy {
            format!("{} (via {})", self.name, proxy)
        } else {
            self.name.clone()
        }
    }

    pub(crate) fn is_proxy(&self) -> Option<IpAddr> {
        self.proxy
    }

    /// The source replica identity for service-to-service clients.
    pub(crate) fn replica_identity(&self) -> Option<(IpAddr, Option<&str>)> {
        self.replica
            .as_ref()
            .map(|(ip, docker)| (*ip, docker.as_deref()))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ClientInfo {
    /// Real IP of the client node (used for teardown).
    client_ip: IpAddr,
    client_net: Ipv4Addr,
    server_net: Ipv4Addr,
    net_id: u32,
    pool_generation: u64,
    time_ms: u128,
    active_holds: usize,
    /// Front connections currently open through the proxy for this client.
    /// The idle grace only starts once this reaches zero, so an edge is never
    /// reaped under a live connection (long download, WebSocket, UDP session).
    open_connections: Vec<(std::sync::Weak<()>, usize)>,
    latest: Instant,
    created_at: SystemTime,
    docker_container: Option<String>,
    policy: bool,
    group_carrier: Option<u64>,
    /// Set while the edge is reserved but not yet built. Everything that walks
    /// the graph — teardown, intactness, idle reaping — has to treat a
    /// reservation as *not an edge*, or it decrements a refcount it never
    /// contributed and collects a slot whose owner is still using it. Doubles
    /// as the wake-up for tasks waiting on this edge to resolve.
    pending: Option<Arc<Notify>>,
}

impl ClientInfo {
    pub(crate) fn new(
        client_ip: IpAddr,
        client_net: Ipv4Addr,
        server_net: Ipv4Addr,
        net_id: u32,
        time_ms: u128,
        docker_container: Option<String>,
    ) -> Self {
        Self {
            client_ip,
            client_net,
            server_net,
            net_id,
            pool_generation: uuid::Uuid::new_v4().as_u128() as u64,
            time_ms,
            active_holds: 0,
            open_connections: Vec::new(),
            latest: Instant::now(),
            created_at: SystemTime::now(),
            docker_container,
            policy: false,
            group_carrier: None,
            pending: None,
        }
    }

    /// Reserve the slot for an edge that is about to be built. The refcount is
    /// taken here, not on promotion: between the two the task holds no lock,
    /// and a slot sitting at zero is one any teardown walk would collect.
    pub(crate) fn reservation(client_ip: IpAddr, policy: bool) -> Self {
        Self {
            client_ip,
            client_net: Ipv4Addr::UNSPECIFIED,
            server_net: Ipv4Addr::UNSPECIFIED,
            net_id: 0,
            pool_generation: 0,
            time_ms: 0,
            active_holds: 1,
            open_connections: Vec::new(),
            latest: Instant::now(),
            created_at: SystemTime::now(),
            docker_container: None,
            policy,
            group_carrier: None,
            pending: Some(Arc::new(Notify::new())),
        }
    }

    pub(crate) fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(crate) fn set_policy(&mut self) {
        self.policy = true;
    }

    pub(crate) fn policy(&self) -> bool {
        self.policy
    }

    pub(crate) fn set_group_carrier(&mut self, carrier: u64) {
        self.group_carrier = Some(carrier);
    }

    pub(crate) fn group_carrier(&self) -> Option<u64> {
        self.group_carrier
    }

    pub(crate) fn client_ip(&self) -> IpAddr {
        self.client_ip
    }

    pub(crate) fn docker_container(&self) -> Option<&String> {
        self.docker_container.as_ref()
    }

    pub(crate) fn client_net(&self) -> Ipv4Addr {
        self.client_net
    }

    pub(crate) fn server_net(&self) -> Ipv4Addr {
        self.server_net
    }

    pub(crate) fn net_id(&self) -> u32 {
        self.net_id
    }

    pub(crate) fn time_ms(&self) -> u128 {
        self.time_ms
    }

    pub(super) fn add_hold(&mut self) {
        self.active_holds += 1;
        self.set_latest_now();
    }

    pub(super) fn set_latest_now(&mut self) {
        self.latest = Instant::now();
    }

    pub(super) fn remove_holds(&mut self, num_holds: usize) {
        self.active_holds = self.active_holds.saturating_sub(num_holds);
    }

    pub(super) fn set_holds(&mut self, num_holds: usize) {
        self.active_holds = num_holds;
    }

    pub(crate) fn active_holds(&self) -> usize {
        self.active_holds
    }

    // A proxy cannot send closes after it exits. Only its live control stream pins the edge.
    pub(super) fn open_connection(&mut self, owner: &std::sync::Weak<()>) {
        self.open_connections
            .retain(|(stream, _)| stream.strong_count() != 0);
        if let Some((_, count)) = self
            .open_connections
            .iter_mut()
            .find(|(stream, _)| stream.ptr_eq(owner))
        {
            *count += 1;
        } else {
            self.open_connections.push((owner.clone(), 1));
        }
        self.set_latest_now();
    }

    pub(super) fn close_connection(&mut self, owner: &std::sync::Weak<()>) {
        if let Some(index) = self
            .open_connections
            .iter()
            .position(|(stream, _)| stream.ptr_eq(owner))
        {
            self.open_connections[index].1 -= 1;
            if self.open_connections[index].1 == 0 {
                self.open_connections.swap_remove(index);
            }
            // A clean close on a live stream starts a fresh grace period.
            if owner.strong_count() != 0 {
                self.open_connections
                    .retain(|(stream, _)| stream.strong_count() != 0);
            }
            self.set_latest_now();
        }
    }

    pub(crate) fn open_connections(&self) -> usize {
        self.open_connections
            .iter()
            .filter(|(stream, _)| stream.strong_count() != 0)
            .map(|(_, count)| count)
            .sum()
    }

    pub(super) fn latest(&self) -> Instant {
        self.latest
    }

    pub(super) fn idle_expired(&self, now: Instant, timeout: std::time::Duration) -> bool {
        !self.is_pending()
            && self.open_connections() == 0
            && (!self.open_connections.is_empty()
                || (!timeout.is_zero() && now.duration_since(self.latest()) >= timeout))
    }

    pub(crate) fn created_at(&self) -> SystemTime {
        self.created_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reservation(ip: IpAddr, carrier: u64) -> ClientInfo {
        let mut info = ClientInfo::reservation(ip, true);
        info.set_group_carrier(carrier);
        info
    }

    fn edge() -> ClientInfo {
        ClientInfo::new(
            IpAddr::from(Ipv4Addr::new(192, 0, 2, 1)),
            Ipv4Addr::new(10, 0, 0, 3),
            Ipv4Addr::new(10, 0, 0, 1),
            1,
            1,
            None,
        )
    }

    #[test]
    fn expiry_index_matches_live_state_through_proxy_lifecycle() {
        let proxy = IpAddr::from(Ipv4Addr::LOCALHOST);
        let first = Client::new("first".into(), Some(proxy));
        let second = Client::new("second".into(), Some(proxy));
        let mut clients = Clients::default();
        let check = |clients: &Clients| {
            let now = Instant::now() + Duration::from_secs(2);
            for timeout in [
                Duration::ZERO,
                Duration::from_secs(1),
                Duration::from_secs(60),
            ] {
                let proxies = clients
                    .clients
                    .iter()
                    .filter(|(c, _)| c.is_proxy().is_some());
                let expected: BTreeSet<_> = proxies
                    .clone()
                    .filter(|(_, ci)| ci.idle_expired(now, timeout))
                    .map(|(c, _)| c)
                    .collect();
                assert_eq!(
                    clients
                        .expired_proxies(now, timeout)
                        .collect::<Vec<_>>()
                        .len(),
                    expected.len()
                );
                assert_eq!(
                    clients
                        .expired_proxies(now, timeout)
                        .collect::<BTreeSet<_>>(),
                    expected
                );
                let nearest = proxies
                    .filter(|(_, ci)| !ci.is_pending() && ci.open_connections() == 0)
                    .map(|(_, ci)| timeout.saturating_sub(now.duration_since(ci.latest)))
                    .min();
                assert_eq!(clients.nearest_proxy_expiry(now, timeout), nearest);
            }
        };
        let info = edge();
        clients.add_client(Client::new("service".into(), None), info.clone());
        clients.add_client(first.clone(), reservation(proxy, 7));
        check(&clients);
        clients.add_client(first.clone(), info.clone());
        clients.add_client(second.clone(), info);
        check(&clients);
        clients.update_activity(&second, ClientInfo::add_hold);
        let old = Arc::new(());
        let live = Arc::new(());
        clients.update_activity(&first, |ci| ci.open_connection(&Arc::downgrade(&old)));
        clients.update_activity(&first, |ci| ci.open_connection(&Arc::downgrade(&live)));
        drop(old);
        check(&clients);
        clients.update_activity(&first, |ci| ci.close_connection(&Arc::downgrade(&live)));
        check(&clients);
        clients.update_activity(&first, |ci| ci.open_connection(&Arc::downgrade(&live)));
        clients.add_client(first.clone(), edge());
        drop(live);
        check(&clients);
        clients.remove_client(&first);
        clients.remove_client(&second);
        check(&clients);
    }

    #[test]
    fn fresh_edges_get_distinct_pool_generations() {
        assert_ne!(edge().pool_generation, edge().pool_generation);
    }

    #[test]
    fn group_carrier_index_tracks_reservations_promotions_and_removals() {
        let proxy = IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
        let client_ip = IpAddr::from(Ipv4Addr::new(198, 18, 0, 1));
        let first = Client::new("first".into(), Some(proxy));
        let second = Client::new("second".into(), Some(proxy));
        let third = Client::new("third".into(), Some(proxy));
        let mut clients = Clients::default();

        clients.add_client(first.clone(), reservation(client_ip, 7));
        assert_eq!(clients.group_carriers(proxy).unwrap()[&7], 1);

        let mut promoted = ClientInfo::new(
            client_ip,
            Ipv4Addr::new(10, 0, 0, 3),
            Ipv4Addr::new(10, 0, 0, 1),
            1,
            1,
            None,
        );
        promoted.set_group_carrier(7);
        clients.add_client(first.clone(), promoted);
        assert_eq!(clients.group_carriers(proxy).unwrap()[&7], 1);

        clients.add_client(second.clone(), reservation(client_ip, 7));
        clients.add_client(third.clone(), reservation(client_ip, 9));
        assert_eq!(clients.group_carriers(proxy).unwrap()[&7], 2);
        assert_eq!(clients.group_carriers(proxy).unwrap()[&9], 1);

        assert!(clients.remove_pending_client(&second));
        assert_eq!(clients.group_carriers(proxy).unwrap()[&7], 1);
        clients.remove_client(&first).unwrap();
        assert!(!clients.group_carriers(proxy).unwrap().contains_key(&7));
        clients.remove_client(&third).unwrap();
        assert!(clients.group_carriers(proxy).is_none());
    }
}

#[cfg(test)]
mod proxy_stream_tests {
    use super::*;

    #[test]
    fn last_live_close_preserves_idle_grace_after_another_proxy_disconnects() {
        let ip = Ipv4Addr::LOCALHOST;
        let mut client = ClientInfo::new(ip.into(), ip, ip, 7, 0, None);
        let old = Arc::new(());
        let live = Arc::new(());
        client.open_connection(&Arc::downgrade(&old));
        client.open_connection(&Arc::downgrade(&live));
        drop(old);
        client.close_connection(&Arc::downgrade(&live));
        assert!(!client.idle_expired(Instant::now(), std::time::Duration::from_secs(60)));
        assert!(!client.idle_expired(Instant::now(), std::time::Duration::ZERO));
    }

    #[test]
    fn disconnected_stream_releases_only_its_own_open_connections() {
        let ip = Ipv4Addr::LOCALHOST;
        let mut client = ClientInfo::new(ip.into(), ip, ip, 7, 0, None);
        let first = Arc::new(());
        let second = Arc::new(());
        let old = Arc::downgrade(&first);
        let live = Arc::downgrade(&second);
        client.open_connection(&old);
        client.open_connection(&live);
        drop(first);
        assert!(!client.idle_expired(Instant::now(), std::time::Duration::ZERO));
        assert_eq!(client.open_connections(), 1);
        client.close_connection(&old);
        assert_eq!(client.open_connections(), 1);
        drop(second);
        assert_eq!(client.open_connections(), 0);
        assert!(client.idle_expired(Instant::now(), std::time::Duration::ZERO));
    }
}
