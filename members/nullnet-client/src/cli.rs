use clap::Parser;

/// Nullnet VXLAN client
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Run only device-event filter reconciliation for diagnostics.
    #[arg(long)]
    pub device_event_bypass_only: bool,
}
