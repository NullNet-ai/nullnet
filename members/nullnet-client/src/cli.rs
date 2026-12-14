use clap::Parser;

/// Nullnet VXLAN client
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Verify the embedded crypto classifiers and policy shard maps, then exit.
    #[arg(long, conflicts_with = "device_event_bypass_only")]
    pub check_kernel: bool,

    /// Run only device-event filter reconciliation for diagnostics.
    #[arg(long)]
    pub device_event_bypass_only: bool,
}
