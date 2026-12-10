//! Load detached packet programs for the edge crypto experiment. No interface is attached.
use aya::{Ebpf, programs::SchedClassifier};
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    let [object, directory] = args.as_slice() else {
        return Err("expected object path and empty bpffs directory".into());
    };
    let mut bpf = Ebpf::load_file(object)?;
    for name in ["TX", "RX", "TX_BINDINGS", "RX_BINDINGS"] {
        bpf.map(name)
            .ok_or("missing edge map")?
            .pin(directory.join(name))?;
    }
    for name in [
        "edge_seal",
        "edge_open",
        "nullnet_policy_out",
        "nullnet_policy_in",
        "policy_encrypt",
        "policy_decrypt",
        "policy_deliver",
    ] {
        let program: &mut SchedClassifier = bpf
            .program_mut(name)
            .ok_or("missing classifier")?
            .try_into()?;
        program.load()?;
        program.pin(directory.join(name))?;
    }
    Ok(())
}
