//! Private XFRM routing domain for multiplexed ingress. Its file descriptor owns its lifetime.
use super::native_netlink::{NativeSocket, blocking};
use super::policy::types::{GROUP, XFRM_IF_ID};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

pub(crate) fn supported() -> bool {
    // Advertise the new wire format on kernel series with the upstream XFRM receive fix.
    std::fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|s| fixed_kernel(&s))
}

fn fixed_kernel(release: &str) -> bool {
    let mut parts = release.trim().split(['.', '-', '+']);
    let mut number = || parts.next().and_then(|part| part.parse::<u32>().ok());
    match (number(), number(), number()) {
        (Some(6), Some(12), Some(patch)) => patch >= 112,
        (Some(6), Some(18), Some(patch)) => patch >= 54,
        (Some(7), Some(1), Some(patch)) => patch >= 5,
        (Some(7), Some(minor), _) => minor >= 2 && !release.contains("-rc"),
        (Some(major), Some(_), _) => major > 7,
        _ => false,
    }
}

pub(super) struct CryptoNamespace {
    file: File,
    sockets: Mutex<Vec<NativeSocket>>,
    pub clear: u32,
    pub cipher: u32,
}

impl CryptoNamespace {
    pub async fn create(client: bool) -> io::Result<Arc<Self>> {
        blocking(move || {
            std::thread::spawn(move || Self::configure(client))
                .join()
                .map_err(|_| io::Error::other("XFRM namespace worker panicked"))?
        })
        .await
    }

    fn configure(client: bool) -> io::Result<Arc<Self>> {
        let host = std::process::id();
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let file = File::open("/proc/thread-self/ns/net")?;
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
        for scope in ["all", "default"] {
            std::fs::write(format!("/proc/sys/net/ipv4/conf/{scope}/rp_filter"), "0")?;
            std::fs::write(
                format!("/proc/sys/net/ipv4/conf/{scope}/send_redirects"),
                "0",
            )?;
        }
        // Only ciphertext arriving through the cipher veth has a local route.
        // Plaintext enters XFRM and authenticated output returns through the clear veth.
        let prefix = |role: bool| std::net::Ipv4Addr::from(super::policy::types::esp_prefix(role));
        let local = prefix(client);
        let remote = prefix(!client);
        // A single on-link next hop keeps the XFRM device from caching a neighbor per edge.
        let batch = format!("\
link add plain address 02:00:00:01:00:02 type veth peer name nnp_plain%d address 02:00:00:01:00:01 group {GROUP} netns {host}
link add cipher address 02:00:00:02:00:02 type veth peer name nnp_esp%d address 02:00:00:02:00:01 group {GROUP} netns {host}
link set lo up
link set plain up
link set cipher up
link add crypto type xfrm dev cipher if_id {XFRM_IF_ID}
link set crypto mtu 1300 up
addr add 169.254.89.2/30 dev plain
addr add 169.254.89.6/30 dev cipher
neigh add 169.254.89.1 lladdr 02:00:00:01:00:01 nud permanent dev plain
neigh add 169.254.89.5 lladdr 02:00:00:02:00:01 nud permanent dev cipher
route add local {local}/11 dev lo table local
route add {remote}/11 via 169.254.89.5 dev cipher
route add 10.0.0.0/8 via 169.254.89.5 dev crypto onlink
route add 10.0.0.0/8 via 169.254.89.1 dev plain onlink table 102
rule add priority 102 iif crypto lookup 102
");
        let mut child = Command::new("ip")
            .args(["-batch", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let write = child.stdin.take().unwrap().write_all(batch.as_bytes());
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        write?;
        let peer = |name| -> io::Result<u32> {
            let output = Command::new("ip")
                .args(["-j", "link", "show", "dev", name])
                .output()?;
            let links: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)?;
            links
                .first()
                .and_then(|link| link["link_index"].as_u64())
                .and_then(|i| i.try_into().ok())
                .ok_or_else(|| io::Error::other(format!("missing peer ifindex for {name}")))
        };
        Ok(Arc::new(Self {
            file,
            clear: peer("plain")?,
            cipher: peer("cipher")?,
            sockets: Mutex::default(),
        }))
    }

    pub fn request<T>(&self, op: impl FnOnce(&mut NativeSocket) -> io::Result<T>) -> io::Result<T> {
        let cached = self.sockets.lock().unwrap().pop();
        let mut socket = match cached {
            Some(socket) => socket,
            None => {
                let root = File::open("/proc/thread-self/ns/net")?;
                if unsafe { libc::setns(self.file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                let socket = NativeSocket::new(libc::NETLINK_XFRM as _);
                if unsafe { libc::setns(root.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    std::process::abort();
                }
                socket?
            }
        };
        let result = op(&mut socket)?;
        self.sockets.lock().unwrap().push(socket);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn advertises_fixed_kernels_only() {
        for version in ["6.12.95+deb13-amd64", "6.18.53", "7.0.4", "unknown"] {
            assert!(!fixed_kernel(version), "{version}");
        }
        for version in ["6.12.113+deb13-amd64", "6.18.54", "7.1.5", "7.2.0"] {
            assert!(fixed_kernel(version), "{version}");
        }
    }
}
