use object::{Object, ObjectSection, ObjectSymbol};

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

#[test]
fn available_ebpf_artifact_uses_synchronous_traversal_callbacks() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/ebpf/dotwall-ebpf.bpf.o");
    let Ok(bytes) = std::fs::read(&path) else {
        eprintln!("eBPF artifact absent; run cargo xtask build-ebpf to enable the callback check");
        return;
    };
    let object = object::File::parse(bytes.as_slice()).unwrap();
    let btf = object.section_by_name(".BTF").unwrap().data().unwrap();
    assert!(object.section_by_name(".BTF.ext").is_some());

    for (name, loop_calls) in [
        ("classify", 1),
        ("walk_step", 2),
        ("prefix_step", 0),
        ("audit_step", 0),
    ] {
        let symbol = object
            .symbols()
            .find(|symbol| {
                symbol.kind() == object::SymbolKind::Text
                    && symbol.name().is_ok_and(|symbol| symbol.contains(name))
            })
            .unwrap_or_else(|| panic!("missing traversal function {name}"));
        // BTF uses the source-level function name, not Rust's mangled ELF
        // symbol. Match the whole NUL-delimited name rather than a source line.
        let btf_name = format!("\0{name}\0");
        assert!(
            btf.windows(btf_name.len())
                .any(|window| window == btf_name.as_bytes()),
            "missing BTF metadata for {name}"
        );
        let section = object
            .section_by_index(symbol.section_index().unwrap())
            .unwrap();
        let instructions = section
            .data_range(symbol.address(), symbol.size())
            .unwrap()
            .unwrap();
        let (instructions, remainder) = instructions.as_chunks::<8>();
        assert!(
            remainder.is_empty(),
            "invalid BPF instruction width in {name}"
        );
        let actual = instructions
            .iter()
            .filter(|instruction| {
                let immediate = instruction[4..8].try_into().unwrap();
                let helper = if object.is_little_endian() {
                    i32::from_le_bytes(immediate)
                } else {
                    i32::from_be_bytes(immediate)
                };
                // BPF_CALL with src_reg == 0 is a kernel helper call; helper
                // 181 is bpf_loop. Do not count ordinary BPF-to-BPF calls.
                instruction[0] == 0x85 && instruction[1] == 0 && helper == 181
            })
            .count();
        assert_eq!(actual, loop_calls, "unexpected bpf_loop calls in {name}");
    }
}
