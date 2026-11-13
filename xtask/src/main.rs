use std::{
    env,
    ffi::OsString,
    fs,
    io::{BufRead as _, BufReader},
    path::PathBuf,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, anyhow};
use cargo_metadata::{Artifact, CompilerMessage, Message, Target};
use object::{Object, ObjectSymbol};

/// Verify that required tools are installed before attempting the eBPF build.
fn check_prerequisites() -> Result<()> {
    // Check that bpf-linker is installed
    let bpf_linker_status = Command::new("bpf-linker")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    match bpf_linker_status {
        Ok(status) if status.success() => {}
        _ => {
            return Err(anyhow!(
                "bpf-linker is not installed or not found in PATH.\n\
                 Install it with:\n\
                 \n\
                 cargo install bpf-linker\n\
                 \n\
                 For more information, see: https://github.com/aya-rs/bpf-linker"
            ));
        }
    }

    // Check that the nightly toolchain is available
    let nightly_status = Command::new("rustup")
        .args(["run", "nightly", "rustc", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    match nightly_status {
        Ok(status) if status.success() => {}
        _ => {
            return Err(anyhow!(
                "Rust nightly toolchain is not installed.\n\
                 Install it with:\n\
                 \n\
                 rustup toolchain install nightly\n\
                 \n\
                 The nightly toolchain is required for building eBPF programs with -Z build-std."
            ));
        }
    }

    Ok(())
}

fn build_ebpf() -> Result<()> {
    check_prerequisites()?;

    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or(anyhow!("failed to find workspace root"))?
        .to_path_buf();

    let out_dir = workspace_root.join("target").join("ebpf");
    fs::create_dir_all(&out_dir)?;

    let target = if cfg!(target_endian = "big") {
        "bpfeb-unknown-none"
    } else {
        "bpfel-unknown-none"
    };

    // Map the host architecture to the BPF target arch cfg value.
    let bpf_target_arch = match env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "powerpc64" => "powerpc64",
        "s390x" => "s390x",
        other => {
            return Err(anyhow!(
                "unsupported host architecture for eBPF target: {other}"
            ));
        }
    };

    let ebpf_crate = "dotwall-ebpf";
    let target_dir = workspace_root.join("target").join("ebpf-build");

    let mut cmd = Command::new("rustup");
    cmd.args([
        "run",
        "nightly",
        "cargo",
        "build",
        "--package",
        ebpf_crate,
        "-Z",
        "build-std=core",
        "--bins",
        "--message-format=json",
        "--release",
        "--target",
        target,
        "--target-dir",
        target_dir.to_str().ok_or(anyhow!("invalid target dir"))?,
    ]);

    // Set CARGO_ENCODED_RUSTFLAGS for the eBPF build. Note that `-Clink-arg=--btf` is
    // passed to `bpf-linker` (not lld/mold) which is the dedicated linker for
    // `bpfel-unknown-none` targets. It instructs bpf-linker to emit BTF debug info.
    {
        const SEPARATOR: &str = "\x1f";
        let arch_cfg = format!("--cfg=bpf_target_arch=\"{bpf_target_arch}\"");
        let mut rustflags = OsString::new();
        for s in [
            arch_cfg.as_str(),
            SEPARATOR,
            "-Cdebuginfo=2",
            SEPARATOR,
            "-Clink-arg=--btf",
        ] {
            rustflags.push(s);
        }
        cmd.env("CARGO_ENCODED_RUSTFLAGS", rustflags);
    }

    // Remove RUSTUP_TOOLCHAIN so eBPF crate's rust-toolchain.toml is honored if present
    cmd.env_remove("RUSTUP_TOOLCHAIN");

    println!("Building eBPF programs...");
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {cmd:?}"))?;

    let stderr = child.stderr.take().expect("stderr");
    let stderr = BufReader::new(stderr);
    let stderr = std::thread::spawn(move || {
        for line in stderr.lines() {
            let line = line.expect("read line");
            eprintln!("  {line}");
        }
    });

    let stdout = child.stdout.take().expect("stdout");
    let stdout = BufReader::new(stdout);
    let mut executables = Vec::new();
    for message in Message::parse_stream(stdout) {
        match message.expect("valid JSON") {
            Message::CompilerArtifact(Artifact {
                executable: Some(executable),
                target: Target { name, .. },
                ..
            }) => {
                executables.push((name, executable.into_std_path_buf()));
            }
            Message::CompilerMessage(CompilerMessage { message, .. }) => {
                for line in message.rendered.unwrap_or_default().split('\n') {
                    if !line.is_empty() {
                        eprintln!("  {line}");
                    }
                }
            }
            _ => {}
        }
    }

    let status = child
        .wait()
        .with_context(|| format!("failed to wait for {cmd:?}"))?;
    if !status.success() {
        return Err(anyhow!("{cmd:?} failed: {status:?}"));
    }

    stderr.join().map_err(std::panic::resume_unwind)?;

    for (name, binary) in &executables {
        let bytes = fs::read(binary)?;
        let object =
            object::File::parse(bytes.as_slice()).context("eBPF artifact is not valid ELF")?;

        let unresolved: Vec<_> = object
            .symbols()
            .filter(|symbol| symbol.is_undefined())
            .filter_map(|symbol| symbol.name().ok())
            .filter(|name| name.starts_with("shim_") || name.starts_with("bpf_"))
            .collect();
        if !unresolved.is_empty() {
            return Err(anyhow!(
                "eBPF artifact contains unlinked functions {unresolved:?}; C shims must be linked as bitcode"
            ));
        }

        let dst = out_dir.join(format!("{name}.bpf.o"));
        fs::copy(binary, &dst).with_context(|| format!("failed to copy {binary:?} to {dst:?}"))?;

        println!("  {name} -> {}", dst.display());
    }

    println!("eBPF build complete. Artifacts in {}", out_dir.display());

    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let command = args.get(1).map(|s| s.as_str());

    let result = match command {
        Some("build-ebpf") => build_ebpf(),
        _ => {
            eprintln!("Usage: cargo xtask <command>");
            eprintln!("Commands:");
            eprintln!("  build-ebpf    Build eBPF programs");
            Ok(())
        }
    };

    if let Err(e) = result {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}
