use std::{path::PathBuf, process::Command};

use anyhow::{Context as _, bail};
use clap::Parser;

#[derive(Debug, Copy, Clone)]
pub enum Architecture {
    BpfEl,
    BpfEb,
}

impl std::str::FromStr for Architecture {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "bpfel-unknown-none" => Architecture::BpfEl,
            "bpfeb-unknown-none" => Architecture::BpfEb,
            _ => return Err("invalid target".to_owned()),
        })
    }
}

impl std::fmt::Display for Architecture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Architecture::BpfEl => "bpfel-unknown-none",
            Architecture::BpfEb => "bpfeb-unknown-none",
        })
    }
}

#[derive(Debug, Parser)]
pub struct Options {
    /// Set the endianness of the BPF target
    #[clap(default_value = "bpfel-unknown-none", long)]
    pub target: Architecture,
    /// Build the release target
    #[clap(long)]
    pub release: bool,
}

pub fn build_ebpf(opts: Options) -> Result<(), anyhow::Error> {
    let dir = PathBuf::from("ebpf");
    let target = format!("--target={}", opts.target);
    let mut args = vec![
        "build",
        "--bin",
        "nullnet",
        target.as_str(),
        "-Z",
        "build-std=core",
    ];
    if opts.release {
        args.push("--release")
    }

    let status = Command::new("cargo")
        .current_dir(&dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(&args)
        .status()
        .context("spawning cargo for eBPF build")?;
    if !status.success() {
        bail!("eBPF build failed (exit {status})");
    }
    // Crypto maps carry kernel-visible spin locks and must retain their BTF.
    let status = Command::new("cargo")
        .current_dir(dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env("CARGO_PROFILE_RELEASE_DEBUG", "2")
        .args([
            "rustc",
            target.as_str(),
            "-Z",
            "build-std=core",
            "--release",
            "--bin",
            "edge_crypto",
            "--",
            "-C",
            "link-arg=--btf",
        ])
        .status()
        .context("building mandatory eBPF edge crypto")?;
    if !status.success() {
        bail!("eBPF edge crypto build failed (exit {status})");
    }
    let base = PathBuf::from("target").join(opts.target.to_string());
    let profile = if opts.release { "release" } else { "debug" };
    std::fs::copy(
        base.join("release/edge_crypto"),
        base.join(profile).join("nullnet-edge-crypto"),
    )
    .context("installing mandatory eBPF edge crypto build artifact")?;
    Ok(())
}
