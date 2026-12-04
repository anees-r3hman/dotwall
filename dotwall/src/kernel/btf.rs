//! Make the Btrfs module's split BTF available for Aya's CO-RE relocations.

use std::{fs, io::ErrorKind};

use anyhow::{Context, Result, ensure};
use aya::Btf;

const VMLINUX: &str = "/sys/kernel/btf/vmlinux";
const BTRFS_MODULE: &str = "/sys/kernel/btf/btrfs";
const BTF_MAGIC: u16 = 0xeb9f;
const HEADER_LEN: usize = 24;

pub(super) fn with_btrfs_module() -> Result<Option<Btf>> {
    let module = match fs::read(BTRFS_MODULE) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("failed to read Btrfs module BTF"),
    };
    let base = fs::read(VMLINUX).context("failed to read kernel BTF")?;
    let combined = combine(&base, &module).context("invalid kernel or Btrfs module BTF")?;
    let btf = Btf::parse(&combined, Default::default()).context("failed to parse combined BTF")?;
    Ok(Some(btf))
}

struct Sections<'a> {
    types: &'a [u8],
    strings: &'a [u8],
}

impl<'a> Sections<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        let header = bytes.get(..HEADER_LEN).context("truncated BTF header")?;
        ensure!(
            header[..2] == BTF_MAGIC.to_ne_bytes() && header[2..4] == [1, 0],
            "unsupported BTF header"
        );
        let field = |offset| u32::from_ne_bytes(header[offset..offset + 4].try_into().unwrap());
        let header_len = field(4) as usize;
        ensure!(header_len >= HEADER_LEN, "invalid BTF header length");
        let data = bytes.get(header_len..).context("truncated BTF header")?;
        let section = |offset: u32, len: u32| {
            data.get(offset as usize..)
                .and_then(|tail| tail.get(..len as usize))
                .context("truncated BTF section")
        };
        Ok(Self {
            types: section(field(8), field(12))?,
            strings: section(field(16), field(20))?,
        })
    }
}

fn combine(base: &[u8], split: &[u8]) -> Result<Vec<u8>> {
    let base = Sections::parse(base)?;
    let split = Sections::parse(split)?;
    let types_len = u32::try_from(base.types.len() + split.types.len())?;
    let strings_len = u32::try_from(base.strings.len() + split.strings.len())?;

    // Split BTF type IDs and string offsets already continue after those of
    // vmlinux. Concatenating each section preserves both without rewriting
    // references. Aya needs only these two sections for CO-RE field offsets.
    let mut combined = Vec::with_capacity(HEADER_LEN + types_len as usize + strings_len as usize);
    combined.extend(BTF_MAGIC.to_ne_bytes());
    combined.extend([1, 0]);
    for field in [HEADER_LEN as u32, 0, types_len, types_len, strings_len] {
        combined.extend(field.to_ne_bytes());
    }
    combined.extend(base.types);
    combined.extend(split.types);
    combined.extend(base.strings);
    combined.extend(split.strings);
    Ok(combined)
}
