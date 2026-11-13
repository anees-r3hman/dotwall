//! Validate the tracepoint layouts consumed by the eBPF programs.
//!
//! dotwall hard-codes field offsets into the `sched_process_exec`,
//! `sched_process_exit`, and `sched_process_fork` tracepoint records.  Check
//! them against the running kernel's tracefs format files before loading the
//! eBPF object, so a kernel with a different layout fails closed instead of
//! silently applying the wrong policy.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use dotwall_common::{
    EXEC_FILENAME_OFFSET, EXEC_FILENAME_SIZE, EXIT_GROUP_DEAD_OFFSET, EXIT_GROUP_DEAD_SIZE,
    FORK_CHILD_PID_OFFSET, FORK_CHILD_PID_SIZE,
};

/// Common tracefs mount points.  Prefer the modern location.
const TRACEFS_CANDIDATES: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FieldLayout {
    offset: usize,
    size: usize,
}

const EXPECTED_EXEC_FILENAME: FieldLayout = FieldLayout {
    offset: EXEC_FILENAME_OFFSET,
    size: EXEC_FILENAME_SIZE,
};
const EXPECTED_EXIT_GROUP_DEAD: FieldLayout = FieldLayout {
    offset: EXIT_GROUP_DEAD_OFFSET,
    size: EXIT_GROUP_DEAD_SIZE,
};
const EXPECTED_FORK_CHILD_PID: FieldLayout = FieldLayout {
    offset: FORK_CHILD_PID_OFFSET,
    size: FORK_CHILD_PID_SIZE,
};

/// Validate the sched tracepoint layouts used by `dotwall-ebpf`.
pub fn validate_kernel_layout() -> Result<()> {
    let tracefs = find_tracefs().context(
        "tracefs is not available; dotwall requires /sys/kernel/tracing or /sys/kernel/debug/tracing",
    )?;

    validate_field(
        &tracefs,
        "sched_process_exec",
        "filename",
        EXPECTED_EXEC_FILENAME,
    )?;

    validate_field(
        &tracefs,
        "sched_process_exit",
        "group_dead",
        EXPECTED_EXIT_GROUP_DEAD,
    )?;

    validate_field(
        &tracefs,
        "sched_process_fork",
        "child_pid",
        EXPECTED_FORK_CHILD_PID,
    )?;

    Ok(())
}

fn find_tracefs() -> Option<PathBuf> {
    TRACEFS_CANDIDATES.iter().map(PathBuf::from).find(|root| {
        root.join("events/sched/sched_process_exit/format")
            .is_file()
    })
}

fn validate_field(tracefs: &Path, event: &str, field: &str, expected: FieldLayout) -> Result<()> {
    let path = tracefs.join("events/sched").join(event).join("format");
    let format = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read tracepoint format {}", path.display()))?;
    let actual = parse_field_layout(&format, field)
        .with_context(|| format!("field `{field}` not found in {}", path.display()))?;

    if actual != expected {
        bail!(
            "unexpected `{field}` layout in sched:{event}: found offset {} size {}, \
             expected offset {} size {} (dotwall requires the Linux v6.16+ tracepoint layout)",
            actual.offset,
            actual.size,
            expected.offset,
            expected.size
        );
    }

    Ok(())
}

/// Find a field's byte offset and size in a tracefs `format` file.
fn parse_field_layout(format: &str, field: &str) -> Option<FieldLayout> {
    for line in format.lines() {
        let Some(spec) = line.trim().strip_prefix("field:") else {
            continue;
        };

        let mut parts = spec.split(';').map(str::trim);
        let declaration = parts.next()?;
        let name = declaration.split_whitespace().last()?;
        let name = name.split('[').next().unwrap_or(name);

        if name != field {
            continue;
        }

        let mut offset = None;
        let mut size = None;

        for part in parts {
            if let Some(value) = part.strip_prefix("offset:") {
                offset = value.parse().ok();
            } else if let Some(value) = part.strip_prefix("size:") {
                size = value.parse().ok();
            }
        }

        return offset
            .zip(size)
            .map(|(offset, size)| FieldLayout { offset, size });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXEC_FORMAT: &str = "\
field:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
field:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;
field:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;
field:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

field:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;
field:pid_t pid;\toffset:12;\tsize:4;\tsigned:1;
field:pid_t old_pid;\toffset:16;\tsize:4;\tsigned:1;
";

    const EXIT_FORMAT: &str = "\
field:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
field:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;
field:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;
field:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

field:char comm[16];\toffset:8;\tsize:16;\tsigned:1;
field:pid_t pid;\toffset:24;\tsize:4;\tsigned:1;
field:int prio;\toffset:28;\tsize:4;\tsigned:1;
field:bool group_dead;\toffset:32;\tsize:1;\tsigned:0;
";

    const FORK_FORMAT: &str = "\
field:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
field:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;
field:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;
field:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

field:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;
field:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;
field:__data_loc char[] child_comm;\toffset:16;\tsize:4;\tsigned:0;
field:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;
";

    #[test]
    fn parses_exec_filename() {
        assert_eq!(
            parse_field_layout(EXEC_FORMAT, "filename"),
            Some(EXPECTED_EXEC_FILENAME)
        );
    }

    #[test]
    fn parses_exit_group_dead() {
        assert_eq!(
            parse_field_layout(EXIT_FORMAT, "group_dead"),
            Some(EXPECTED_EXIT_GROUP_DEAD)
        );
    }

    #[test]
    fn parses_fork_child_pid() {
        assert_eq!(
            parse_field_layout(FORK_FORMAT, "child_pid"),
            Some(EXPECTED_FORK_CHILD_PID)
        );
    }

    #[test]
    fn parses_array_field_name() {
        assert_eq!(
            parse_field_layout(EXIT_FORMAT, "comm"),
            Some(FieldLayout {
                offset: 8,
                size: 16
            })
        );
    }

    #[test]
    fn old_exit_layout_has_no_group_dead() {
        let format = "\
field:char comm[16];\toffset:8;\tsize:16;\tsigned:1;
field:pid_t pid;\toffset:24;\tsize:4;\tsigned:1;
field:int prio;\toffset:28;\tsize:4;\tsigned:1;
";
        assert_eq!(parse_field_layout(format, "group_dead"), None);
    }

    #[test]
    fn old_fork_layout_has_different_child_pid_offset() {
        let format = "\
field:char parent_comm[16];\toffset:8;\tsize:16;\tsigned:1;
field:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;
field:char child_comm[16];\toffset:28;\tsize:16;\tsigned:1;
field:pid_t child_pid;\toffset:44;\tsize:4;\tsigned:1;
";
        assert_eq!(
            parse_field_layout(format, "child_pid"),
            Some(FieldLayout {
                offset: 44,
                size: 4
            })
        );
    }
}
