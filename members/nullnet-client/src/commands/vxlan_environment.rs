//! Reconcile the host-wide guard for group carrier VXLANs.
use nullnet_grpc_lib::{
    NullnetGrpcInterface,
    nullnet_grpc::{AgentEvent, AgentVxlanEnvironmentFailed, agent_event::Event},
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::process::Command;

static READY: AtomicBool = AtomicBool::new(false);

pub(super) fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

async fn iptables(args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("iptables")
        .args(["-w", "2"])
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|error| error.to_string())
}

async fn checked(args: &[&str]) -> Result<(), String> {
    let output = iptables(args).await?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

const GUARD: &[&str] = &[
    "-p",
    "udp",
    "--dport",
    "4791",
    "-m",
    "u32",
    "!",
    "--u32",
    "0>>22&0x3c@8&0x08000000=0x08000000 && 0>>22&0x3c@26&0xffff=0x88b5",
    "-m",
    "comment",
    "--comment",
    "nullnet-edge-ciphertext",
    "-j",
    "DROP",
];

async fn present(chain: &str, rule: &[&str]) -> Result<bool, String> {
    Ok(iptables(&[&["-C", chain][..], rule].concat())
        .await?
        .status
        .success())
}

async fn ensure(chain: &str, rule: &[&str]) -> Result<bool, String> {
    if present(chain, rule).await? {
        return Ok(false);
    }
    checked(&[&["-I", chain, "1"][..], rule].concat()).await?;
    Ok(true)
}

async fn reconcile() -> Result<bool, String> {
    let incoming = ensure("INPUT", GUARD).await?;
    let outgoing = ensure("OUTPUT", GUARD).await?;
    Ok(incoming || outgoing)
}

async fn initialize() -> Result<(), String> {
    reconcile().await?;
    for chain in ["INPUT", "OUTPUT"] {
        let listing = iptables(&["-S", chain]).await?;
        if !listing.status.success() {
            return Err(String::from_utf8_lossy(&listing.stderr).into_owned());
        }
        for line in String::from_utf8_lossy(&listing.stdout).lines() {
            let rule = line
                .split_whitespace()
                .map(|s| s.trim_matches('"'))
                .collect::<Vec<_>>();
            if rule.starts_with(&["-A", chain])
                && rule.windows(2).any(|p| {
                    p[0] == "--comment"
                        && matches!(
                            p[1],
                            "nullnet-policy-ciphertext" | "nullnet-policy-xfrm-route"
                        )
                })
            {
                checked(&[&["-D"][..], &rule[1..]].concat()).await?;
            }
        }
    }
    READY.store(true, Ordering::Release);
    Ok(())
}

pub(crate) async fn start(grpc: NullnetGrpcInterface) -> Result<(), String> {
    initialize().await?;
    tokio::spawn(async move {
        let mut failed = false;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            match reconcile().await {
                Ok(changed) => {
                    READY.store(true, Ordering::Release);
                    if changed || failed {
                        eprintln!("Shared VXLAN plaintext guards restored");
                    }
                    failed = false;
                }
                Err(error) => {
                    READY.store(false, Ordering::Release);
                    if !failed {
                        let _ = grpc
                            .report_event(AgentEvent {
                                event: Some(Event::VxlanEnvironmentFailed(
                                    AgentVxlanEnvironmentFailed {
                                        error_message: error,
                                    },
                                )),
                            })
                            .await;
                    }
                    failed = true;
                }
            }
        }
    });
    Ok(())
}

#[cfg(test)]
pub(super) async fn initialize_test() -> Result<(), String> {
    initialize().await
}
