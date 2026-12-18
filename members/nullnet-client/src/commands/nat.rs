//! One socket owns the NAT table. Closing it also removes the maps after a crash.
use libloading::Library;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io;
use std::net::Ipv4Addr;
use std::sync::OnceLock;
use tokio::sync::{mpsc, oneshot};

// Follow the existing iptables NAT hooks so Docker keeps first choice.
const SETUP: &str = r#"
create table ip nullnet_nat { flags owner; }
add map ip nullnet_nat backend { type ipv4_addr . inet_service : ipv4_addr; }
add map ip nullnet_nat fallback { type inet_service : ipv4_addr; }
add map ip nullnet_nat outbound { type ipv4_addr . ifname : ipv4_addr; }
add set ip nullnet_nat gateways { type ipv4_addr; }
add chain ip nullnet_nat pre { type nat hook prerouting priority -99; }
add rule ip nullnet_nat pre meta l4proto { tcp, udp } dnat to ip saddr . th dport map @backend
add rule ip nullnet_nat pre meta l4proto { tcp, udp } dnat to th dport map @fallback
add chain ip nullnet_nat post { type nat hook postrouting priority 101; }
add rule ip nullnet_nat post snat to ip saddr . oifname map @outbound
add rule ip nullnet_nat post ip saddr & 255.255.255.248 @gateways masquerade
"#;

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Backend(Ipv4Addr, u16),
    Outbound(Ipv4Addr, String),
}

impl Key {
    fn element(&self) -> (&'static str, String) {
        match self {
            Self::Backend(ip, port) if ip.is_unspecified() => ("fallback", port.to_string()),
            Self::Backend(ip, port) => ("backend", format!("{ip} . {port}")),
            Self::Outbound(ip, bridge) => ("outbound", format!(r#"{ip} . "{bridge}""#)),
        }
    }
}

enum Change {
    Translation(Key, Ipv4Addr),
    Gateway(Ipv4Addr),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Applied,
    Stale,
}

struct Update {
    change: Change,
    add: bool,
    reply: oneshot::Sender<io::Result<Outcome>>,
}

static WORKER: OnceLock<mpsc::Sender<Update>> = OnceLock::new();

pub(super) async fn init() -> io::Result<()> {
    let (tx, mut rx) = mpsc::channel::<Update>(32);
    let (ready, started) = oneshot::channel();
    std::thread::Builder::new()
        .name("nullnet-nat".into())
        .spawn(move || {
            let mut nft = match Nft::open() {
                Ok(nft) => nft,
                Err(e) => {
                    let _ = ready.send(Err(e));
                    return;
                }
            };
            let _ = ready.send(Ok(()));
            while let Some(update) = rx.blocking_recv() {
                let result = match update.change {
                    Change::Translation(key, target) => nft.update(key, target, update.add),
                    Change::Gateway(subnet) => {
                        nft.gateway(subnet, update.add).map(|()| Outcome::Applied)
                    }
                };
                let _ = update.reply.send(result);
            }
        })?;
    started.await.map_err(io::Error::other)??;
    WORKER
        .set(tx)
        .map_err(|_| io::Error::other("NAT already initialized"))
}

async fn update(change: Change, add: bool) -> io::Result<Outcome> {
    let (reply, result) = oneshot::channel();
    WORKER
        .get()
        .ok_or_else(|| io::Error::other("NAT not initialized"))?
        .send(Update { change, add, reply })
        .await
        .map_err(|_| io::Error::other("NAT worker stopped"))?;
    result.await.map_err(io::Error::other)?
}

pub(super) async fn dnat(
    source: Ipv4Addr,
    port: u16,
    target: Ipv4Addr,
    add: bool,
) -> io::Result<Outcome> {
    update(Change::Translation(Key::Backend(source, port), target), add).await
}

pub(super) async fn snat(
    source: Ipv4Addr,
    bridge: &str,
    target: Ipv4Addr,
    add: bool,
) -> io::Result<()> {
    if !bridge
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(io::Error::other("invalid SNAT bridge name"));
    }
    let key = Key::Outbound(source, bridge.to_owned());
    update(Change::Translation(key, target), add)
        .await
        .map(|_| ())
}

// The set lookup masks off exactly the three host bits of an edge subnet.
pub(crate) async fn gateway(network: ipnetwork::Ipv4Network, add: bool) -> io::Result<()> {
    if network.prefix() != 29 {
        return Err(io::Error::other("expected a /29 gateway network"));
    }
    update(Change::Gateway(network.network()), add)
        .await
        .map(|_| ())
}

pub(crate) fn check_kernel() -> io::Result<()> {
    // The preflight can run alongside an active client.
    std::thread::spawn(|| {
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut nft = Nft::open()?;
        let target = Ipv4Addr::new(192, 0, 2, 1);
        for add in [true, false] {
            nft.update(Key::Backend(Ipv4Addr::UNSPECIFIED, 80), target, add)?;
            nft.gateway(Ipv4Addr::new(192, 0, 2, 0), add)?;
        }
        super::nfqueue::check_segmentation()
    })
    .join()
    .expect("Netfilter preflight panicked")
}

type Ctx = *mut c_void;
struct Nft {
    owners: HashMap<Key, Ipv4Addr>,
    ctx: Ctx,
    run: unsafe extern "C" fn(Ctx, *const c_char) -> c_int,
    error: unsafe extern "C" fn(Ctx) -> *const c_char,
    free: unsafe extern "C" fn(Ctx),
    _lib: Library,
}

impl Nft {
    fn open() -> io::Result<Self> {
        // Load the target host's libnftables ABI. Only this thread uses the context.
        let mut nft = unsafe {
            let lib = Library::new("libnftables.so.1").map_err(io::Error::other)?;
            let new = *lib
                .get::<unsafe extern "C" fn(u32) -> Ctx>(b"nft_ctx_new")
                .map_err(io::Error::other)?;
            let buffer = *lib
                .get::<unsafe extern "C" fn(Ctx) -> c_int>(b"nft_ctx_buffer_error")
                .map_err(io::Error::other)?;
            let nft = Self {
                owners: HashMap::new(),
                run: *lib
                    .get(b"nft_run_cmd_from_buffer")
                    .map_err(io::Error::other)?,
                error: *lib
                    .get(b"nft_ctx_get_error_buffer")
                    .map_err(io::Error::other)?,
                free: *lib.get(b"nft_ctx_free").map_err(io::Error::other)?,
                ctx: new(0),
                _lib: lib,
            };
            if nft.ctx.is_null() || buffer(nft.ctx) != 0 {
                return Err(io::Error::other("cannot initialize libnftables"));
            }
            nft
        };
        nft.execute(SETUP)?;
        Ok(nft)
    }

    fn execute(&mut self, command: &str) -> io::Result<()> {
        let text = CString::new(command)?;
        unsafe {
            if (self.run)(self.ctx, text.as_ptr()) == 0 {
                return Ok(());
            }
            let error = (self.error)(self.ctx);
            if error.is_null() {
                return Err(io::Error::other("nftables transaction failed"));
            }
            Err(io::Error::other(
                CStr::from_ptr(error).to_string_lossy().trim().to_owned(),
            ))
        }
    }

    fn gateway(&mut self, subnet: Ipv4Addr, add: bool) -> io::Result<()> {
        let op = if add { "add" } else { "destroy" };
        self.execute(&format!(
            "{op} element ip nullnet_nat gateways {{ {subnet} }}"
        ))
    }

    fn update(&mut self, key: Key, target: Ipv4Addr, add: bool) -> io::Result<Outcome> {
        let (map, element) = key.element();
        if add {
            self.execute(&format!(
                "add element ip nullnet_nat {map} {{ {element} : {target} }}"
            ))?;
            self.owners.insert(key, target);
        } else if self.owners.get(&key) == Some(&target) {
            // nft deletes by key alone. A late teardown must not erase a replacement.
            self.execute(&format!(
                "destroy element ip nullnet_nat {map} {{ {element} }}"
            ))?;
            self.owners.remove(&key);
        } else {
            return Ok(Outcome::Stale);
        }
        Ok(Outcome::Applied)
    }
}

impl Drop for Nft {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe { (self.free)(self.ctx) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires root, libnftables and network namespaces"]
    fn map_updates_are_scoped_and_cleanup_survives_restart() {
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let source = Ipv4Addr::new(172, 17, 0, 4);
        let a = Ipv4Addr::new(10, 0, 3, 42);
        let b = Ipv4Addr::new(10, 0, 3, 50);
        let mut nft = Nft::open().unwrap();
        for key in [
            Key::Backend(source, 8932),
            Key::Backend(Ipv4Addr::UNSPECIFIED, 8932),
            Key::Outbound(source, "br_101_c".into()),
        ] {
            let (map, element) = key.element();
            let get = format!("get element ip nullnet_nat {map} {{ {element} }}");
            nft.update(key.clone(), a, true).unwrap();
            nft.update(key.clone(), a, true).unwrap();
            assert!(nft.update(key.clone(), b, true).is_err());
            nft.update(key.clone(), a, false).unwrap();
            nft.update(key.clone(), b, true).unwrap();
            assert_eq!(nft.update(key.clone(), a, false).unwrap(), Outcome::Stale);
            nft.execute(&get).unwrap();
            nft.update(key.clone(), b, false).unwrap();
            nft.update(key, b, false).unwrap();
            assert!(nft.execute(&get).is_err());
        }
        let first = Ipv4Addr::new(10, 0, 3, 40);
        let adjacent = Ipv4Addr::new(10, 0, 3, 48);
        nft.gateway(adjacent, true).unwrap();
        for add in [true, true, false, false] {
            nft.gateway(first, add).unwrap();
        }
        assert!(
            nft.execute("get element ip nullnet_nat gateways { 10.0.3.40 }")
                .is_err()
        );
        nft.execute("get element ip nullnet_nat gateways { 10.0.3.48 }")
            .unwrap();
        drop(nft);
        Nft::open().unwrap();
    }
}
