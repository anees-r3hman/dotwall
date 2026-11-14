use object::{Object, ObjectSymbol};

#[test]
fn available_ebpf_artifact_has_no_unlinked_shims() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/ebpf/dotwall-ebpf.bpf.o");
    let Ok(bytes) = std::fs::read(&path) else {
        eprintln!("eBPF artifact absent; run cargo xtask build-ebpf to enable the link check");
        return;
    };
    let object = object::File::parse(bytes.as_slice()).unwrap();
    assert!(object.section_by_name(".BTF").is_some());
    let unresolved: Vec<_> = object
        .symbols()
        .filter(|symbol| symbol.is_undefined())
        .filter_map(|symbol| symbol.name().ok())
        .filter(|name| name.starts_with("shim_") || name.starts_with("bpf_"))
        .collect();
    assert!(
        unresolved.is_empty(),
        "unlinked kernel/CO-RE functions {unresolved:?}; rebuild the eBPF object with the C shim bitcode"
    );
}
