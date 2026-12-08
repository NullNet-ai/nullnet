//! Reconcile the host-wide guard for group carrier VXLANs.
use nullnet_grpc_lib::{
    NullnetGrpcInterface,
    nullnet_grpc::{AgentEvent, AgentVxlanEnvironmentFailed, agent_event::Event},
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::process::Command;

static READY: AtomicBool = AtomicBool::new(false);

static INNER_ESP: AtomicBool = AtomicBool::new(false);

// Each offset starts at UDP after the variable-length outer IPv4 header.
// Match VXLAN/VNI, inner Ethernet/IPv4, unfragmented ESP, tunnel addresses and SPI.
// XFRM validates the authentication tag before delivering any plaintext.
const ESP_ENVELOPE: &str = concat!(
    "0>>22&0x3c@8&0x08000000=0x08000000 && 0>>22&0x3c@12&0xffffff00=0x100:0xffffff00",
    " && 0>>22&0x3c@28&0xffffff00=0x08004500 && 0>>22&0x3c@36&0x3fff00ff=50",
    " && 0>>22&0x3c@42&0xffc00000=0x64400000 && 0>>22&0x3c@46&0xffc00000=0x64400000",
    " && 0>>22&0x3c@50&0xffc00000=0x4e400000",
);

pub(crate) fn inner_esp() -> bool {
    INNER_ESP.load(Ordering::Acquire)
}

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

fn guard(direction: &str, inner: bool) -> Vec<&str> {
    let mut rule = vec![
        "-p", "udp", "--dport", "4791", "-m", "policy", "--dir", direction, "--pol", "none",
    ];
    if inner {
        rule.extend(["-m", "u32", "!", "--u32", ESP_ENVELOPE]);
    }
    rule.extend([
        "-m",
        "comment",
        "--comment",
        "nullnet-policy-ciphertext",
        "-j",
        "DROP",
    ]);
    rule
}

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

async fn reconcile(inner: bool) -> Result<bool, String> {
    let mut changed = false;
    for (chain, direction) in [("INPUT", "in"), ("OUTPUT", "out")] {
        changed |= ensure(chain, &guard(direction, inner)).await?;
        if inner {
            let legacy = guard(direction, false);
            if present(chain, &legacy).await? {
                checked(&[&["-D", chain][..], &legacy].concat()).await?;
                changed = true;
            }
        }
    }
    let routed = [
        "-p",
        "udp",
        "--dport",
        "4791",
        "-m",
        "mark",
        "--mark",
        "0x80000000/0x80000000",
        "-m",
        "comment",
        "--comment",
        "nullnet-policy-xfrm-route",
        "-j",
        "ACCEPT",
    ];
    let present = iptables(&[&["-C", "OUTPUT"][..], &routed].concat())
        .await?
        .status
        .success();
    if present {
        checked(&[&["-D", "OUTPUT"][..], &routed].concat()).await?;
        changed = true;
    }
    Ok(changed)
}

async fn initialize() -> Result<(), String> {
    let mut inner = false;
    if super::inner_xfrm::supported() {
        match reconcile(true).await {
            Ok(_) => inner = true,
            Err(error) => {
                eprintln!("Using legacy VXLAN encryption: cannot install inner ESP guard · {error}")
            }
        }
    }
    if !inner {
        reconcile(false).await?;
    }
    INNER_ESP.store(inner, Ordering::Release);
    READY.store(true, Ordering::Release);
    Ok(())
}

pub(crate) async fn start(grpc: NullnetGrpcInterface) -> Result<(), String> {
    initialize().await?;
    tokio::spawn(async move {
        let mut failed = false;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            match reconcile(inner_esp()).await {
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
