use std::{path::Path, process::Command};

use anyhow::{Context as _, bail};
use clap::Parser;

use crate::build_ebpf::{Architecture, Options as BuildOptions, build_ebpf};

#[derive(Debug, Parser)]
pub struct Options {
    /// Set the endianness of the BPF target
    #[clap(default_value = "bpfel-unknown-none", long)]
    pub bpf_target: Architecture,
    /// Build and run the release target
    #[clap(long)]
    pub release: bool,
}

/// Set the NULLNET_BIN_PATH env var based on build option
fn set_ebpf_build_base_dir(target: Architecture, build_type: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../target/{target}/{build_type}/nullnet"))
        .to_path_buf();
    unsafe {
        std::env::set_var("NULLNET_BIN_PATH", &path);
    }
}

/// Build the project
fn build_project(opts: &Options) -> Result<(), anyhow::Error> {
    let mut args = vec!["build", "-p", "nullnet-client"];
    if opts.release {
        args.push("--release");
        set_ebpf_build_base_dir(opts.bpf_target, "release");
    } else {
        set_ebpf_build_base_dir(opts.bpf_target, "debug");
    }

    let status = Command::new("cargo")
        .args(&args)
        .status()
        .context("spawning cargo for userspace build")?;
    if !status.success() {
        bail!("userspace build failed (exit {status})");
    }
    Ok(())
}

/// Build our ebpf program and the project
pub fn build(opts: Options) -> Result<(), anyhow::Error> {
    // build our ebpf program followed by our application
    build_ebpf(BuildOptions {
        target: opts.bpf_target,
        release: opts.release,
    })
    .context("Error while building eBPF program")?;
    build_project(&opts).context("Error while building userspace application")?;
    Ok(())
}

/// Run linter on the project with NULLNET_BIN_DIR env var set
pub fn lint() -> Result<(), anyhow::Error> {
    set_ebpf_build_base_dir(Architecture::BpfEl, "debug");
    let status = Command::new("cargo")
        .args([
            "clippy",
            "-p",
            "nullnet-client",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ])
        .status()
        .context("spawning cargo clippy")?;
    if !status.success() {
        bail!("clippy reported errors (exit {status})");
    }
    let status = Command::new("cargo")
        .current_dir("ebpf")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args([
            "clippy",
            "--target=bpfel-unknown-none",
            "-Z",
            "build-std=core",
            "--",
            "-D",
            "warnings",
        ])
        .status()
        .context("spawning cargo clippy for eBPF")?;
    if !status.success() {
        bail!("eBPF clippy reported errors (exit {status})");
    }
    Ok(())
}
