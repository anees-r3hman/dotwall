use std::path::Path;

fn generate_bindings(shim_file: &Path) {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR must be set");
    let out_file = Path::new(&out_dir).join("gen.rs");

    // Find libbpf headers
    let libbpf_include = find_libbpf_include();

    let mut builder = bindgen::builder()
        .header(shim_file.to_string_lossy())
        .use_core()
        .allowlist_function("shim_.*")
        .clang_arg("-target")
        .clang_arg("bpf")
        .layout_tests(false)
        .size_t_is_usize(false)
        .disable_header_comment();

    if let Some(path) = &libbpf_include {
        builder = builder.clang_arg(format!("-I{path}"));
    }

    let bindings = builder
        .generate()
        .expect("failed to generate bindings from shim.c");

    std::fs::create_dir_all(&out_dir).expect("failed to create output directory");

    bindings
        .write_to_file(out_file)
        .expect("failed to write gen.rs");
}

/// Locate libbpf include path for bindgen.
///
/// Search order:
/// 1. `LIBBPF_INCLUDE` environment variable (explicit override)
/// 2. `pkg-config --cflags libbpf` (standard on most distributions)
/// 3. Scan `/nix/store` for a path containing "libbpf" (NixOS fallback)
fn find_libbpf_include() -> Option<String> {
    // 1. Environment variable override
    if let Ok(path) = std::env::var("LIBBPF_INCLUDE") {
        if Path::new(&path).exists() {
            return Some(path);
        }
        eprintln!("warning: LIBBPF_INCLUDE={path} set but does not exist, ignoring");
    }

    // 2. pkg-config (most standard)
    if let Ok(output) = std::process::Command::new("pkg-config")
        .args(["--cflags", "libbpf"])
        .output()
    {
        if output.status.success() {
            let flags = String::from_utf8_lossy(&output.stdout);
            for flag in flags.split_whitespace() {
                if let Some(path) = flag.strip_prefix("-I") {
                    return Some(path.to_string());
                }
            }
        }
    }

    // 3. Nix store fallback
    if let Ok(nix_store) = std::fs::read_dir("/nix/store") {
        for entry in nix_store.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.contains("libbpf") {
                let include = entry.path().join("include");
                if include.exists() {
                    return Some(include.to_string_lossy().to_string());
                }
            }
        }
    }

    eprintln!(
        "warning: libbpf headers not found. Set LIBBPF_INCLUDE or install libbpf-dev."
    );
    None
}

fn main() {
    let shim_dir = Path::new("src/co_re/c");
    let shim_file = shim_dir.join("shim.c");
    let types_file = shim_dir.join("types.h");

    generate_bindings(&shim_file);

    println!("cargo:rerun-if-changed={}", shim_file.display());
    println!("cargo:rerun-if-changed={}", types_file.display());
}
