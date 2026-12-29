use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/process.bpf.c");
    println!("cargo:rerun-if-env-changed=BPF_CLANG");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("process.o");
    let target = match env::var("CARGO_CFG_TARGET_ENDIAN").unwrap().as_str() {
        "big" => "bpfeb",
        _ => "bpfel",
    };
    let status = Command::new(env::var_os("BPF_CLANG").unwrap_or_else(|| "clang".into()))
        .args([
            "-target",
            target,
            "-O2",
            "-g",
            "-Wall",
            "-Werror",
            "-c",
            "src/process.bpf.c",
            "-o",
        ])
        .arg(out)
        .status()
        .expect("install clang with BPF support or set BPF_CLANG");
    assert!(
        status.success(),
        "process inventory eBPF compilation failed"
    );
}
