//! Protected inode aliases and immutable-anchor prefix rules.

use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use dotwall_common::{
    MAX_PATH_LEN, PATH_CONFIG, PATH_CREDENTIAL, PathAnchor, PathKey, PathRuleKey, RULE_ANCESTOR,
};

use crate::{
    config::Config,
    encoding::{path_bytes, string_bytes},
    identity::{FileId, file_id, path_key},
    policy::Snapshot,
};

pub const MAX_PATH_ENTRIES: usize = dotwall_common::MAX_INODES;

fn configured_patterns(config: &Config) -> [(&[String], u8); 2] {
    [
        (&config.config_paths, PATH_CONFIG),
        (&config.credential_paths, PATH_CREDENTIAL),
    ]
}

pub fn refresh_paths(result: &mut Snapshot, config: &Config) -> Result<()> {
    result.paths = resolve_paths(config)?;
    result.anchors.clear();
    result.rules.clear();

    for (patterns, class) in configured_patterns(config) {
        for pattern in patterns {
            for root in expand_roots(pattern)? {
                add_rule(result, &root, class)?;
                let canonical = canonicalize_missing(&root)?;
                if canonical != root {
                    add_rule(result, &canonical, class)?;
                }
            }
        }
    }

    Ok(())
}

/// Expand wildcard directory components, while retaining missing literal tails.
/// Thus /home/*/.ssh still produces rules before users create .ssh.
pub fn expand_roots(pattern: &str) -> Result<Vec<PathBuf>> {
    let mut paths = vec![PathBuf::from("/")];

    for component in Path::new(pattern).components() {
        let Component::Normal(part) = component else {
            if component == Component::RootDir {
                continue;
            }
            bail!("protected patterns must not contain . or .. components");
        };

        let part = part.to_str().context("path pattern must be UTF-8")?;
        if part.contains(['*', '?', '[']) {
            let mut expanded = Vec::new();

            for parent in paths {
                let pattern = format!(
                    "{}/{part}",
                    glob::Pattern::escape(
                        parent
                            .to_str()
                            .context("path must be UTF-8")?
                            .trim_end_matches('/')
                    )
                );

                for path in glob::glob(&pattern)? {
                    expanded.push(path?);
                }
            }

            paths = expanded;
        } else {
            paths = paths.into_iter().map(|parent| parent.join(part)).collect();
        }
    }

    Ok(paths)
}

fn canonicalize_missing(path: &Path) -> Result<PathBuf> {
    let mut ancestor = path.to_path_buf();
    let mut tail = Vec::new();

    loop {
        match fs::canonicalize(&ancestor) {
            Ok(mut root) => {
                for part in tail.into_iter().rev() {
                    root.push(part);
                }
                return Ok(root);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                tail.push(
                    ancestor
                        .file_name()
                        .context("cannot resolve path root")?
                        .to_os_string(),
                );
                ancestor.pop();
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// The anchor's parent must prevent replacement of its directory entry. The
/// anchor itself may be user-owned; this is not the interpreter-directory check.
fn immutable_anchor(root: &Path) -> Result<(PathKey, &Path)> {
    for anchor in root.ancestors().skip(1) {
        let Ok(metadata) = fs::metadata(anchor) else {
            continue;
        };

        if !metadata.is_dir() {
            continue;
        }

        let parent = anchor.parent().unwrap_or(anchor);
        let parent_meta = fs::metadata(parent)?;
        if parent_meta.uid() != 0 || parent_meta.mode() & 0o022 != 0 {
            continue;
        }

        return Ok((path_key(&metadata), anchor));
    }

    bail!("no immutable directory anchor for {}", root.display())
}

fn add_rule(snapshot: &mut Snapshot, root: &Path, class: u8) -> Result<()> {
    let (key, anchor) = immutable_anchor(root)?;
    let relative = root
        .strip_prefix(anchor)?
        .to_str()
        .context("rule must be UTF-8")?;

    if relative.len() >= MAX_PATH_LEN - 1 {
        bail!(
            "protected relative prefixes must be shorter than {} bytes",
            MAX_PATH_LEN - 1
        );
    }

    snapshot.anchors.insert(
        key,
        PathAnchor {
            path: path_bytes(&fs::canonicalize(anchor)?)?,
        },
    );

    let rule = PathRuleKey {
        anchor: key,
        path: string_bytes(relative)?,
    };

    snapshot
        .rules
        .entry(rule)
        .and_modify(|old| *old = merge_rule_class(*old, class))
        .or_insert(class);

    if class == PATH_CREDENTIAL {
        add_ancestor_rules(snapshot, key, relative)?;
    }

    if snapshot.rules.len() > dotwall_common::MAX_PATH_RULES {
        bail!("too many protected prefix rules");
    }

    Ok(())
}

fn merge_rule_class(old: u8, class: u8) -> u8 {
    (old & RULE_ANCESTOR)
        | if class == PATH_CREDENTIAL || old & 3 == PATH_CREDENTIAL {
            PATH_CREDENTIAL
        } else {
            class
        }
}

fn add_ancestor_rules(snapshot: &mut Snapshot, anchor: PathKey, relative: &str) -> Result<()> {
    let mut prefix = PathBuf::new();

    for component in Path::new(relative).components() {
        prefix.push(component.as_os_str());
        if prefix == Path::new(relative) {
            break;
        }

        let key = PathRuleKey {
            anchor,
            path: string_bytes(prefix.to_str().context("rule must be UTF-8")?)?,
        };

        snapshot
            .rules
            .entry(key)
            .and_modify(|class| *class |= RULE_ANCESTOR)
            .or_insert(RULE_ANCESTOR);
    }

    Ok(())
}

pub fn resolve_paths(config: &Config) -> Result<BTreeMap<FileId, u8>> {
    let mut entries = BTreeMap::new();
    for (patterns, class) in configured_patterns(config) {
        for pattern in patterns {
            for root in expand_roots(pattern)? {
                collect_inodes(&mut entries, root, class)?;
            }
        }
    }

    Ok(entries)
}

fn collect_inodes(entries: &mut BTreeMap<FileId, u8>, root: PathBuf, class: u8) -> Result<()> {
    let mut pending = vec![root];
    // Each root needs its own visited set: a later credential root must upgrade
    // inodes already encountered through a config root.
    let mut visited = HashSet::new();
    while let Some(path) = pending.pop() {
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
            }
        };

        if !metadata.is_file() && !metadata.is_dir() {
            continue;
        }

        let id = file_id(&metadata);
        if !visited.insert(id) {
            continue;
        }

        entries
            .entry(id)
            .and_modify(|kind| {
                if class == PATH_CREDENTIAL {
                    *kind = class;
                }
            })
            .or_insert(class);

        if entries.len() > MAX_PATH_ENTRIES {
            bail!("protected paths exceed the {MAX_PATH_ENTRIES}-inode alias table");
        }

        if metadata.is_dir() {
            let children = match fs::read_dir(&path) {
                Ok(children) => children,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| format!("cannot scan {}", path.display()));
                }
            };

            for child in children {
                pending.push(child?.path());
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn missing_literal_tails_get_rules_and_replacements_keep_anchor() {
        let dir = tempfile::tempdir().unwrap();
        // Keep this directory replaceable even when tests run under fakeroot.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
        let root = dir.path().join("absent/credentials");
        let config = Config {
            credential_paths: vec![root.to_str().unwrap().into()],
            config_paths: Vec::new(),
            interpreters: Vec::new(),
            ..Config::default()
        };
        assert_eq!(
            expand_roots(root.to_str().unwrap()).unwrap(),
            std::slice::from_ref(&root)
        );
        let before = crate::policy::snapshot(&config, Path::new("/bin/daemon")).unwrap();
        fs::create_dir_all(&root).unwrap();
        let after = crate::policy::snapshot(&config, Path::new("/bin/daemon")).unwrap();
        assert_eq!(before.rules, after.rules);
        assert!(
            before
                .rules
                .values()
                .any(|value| value & RULE_ANCESTOR != 0)
        );
    }

    #[test]
    fn symlink_cycles_and_credential_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("config/secrets");
        fs::create_dir_all(&secret).unwrap();
        let file = secret.join("key");
        fs::write(&file, "secret").unwrap();
        fs::hard_link(&file, dir.path().join("alias")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("config"), secret.join("cycle")).unwrap();
        let config = Config {
            config_paths: vec![dir.path().join("config").to_str().unwrap().into()],
            credential_paths: vec![secret.to_str().unwrap().into()],
            ..Config::default()
        };
        let paths = resolve_paths(&config).unwrap();
        assert_eq!(paths.len(), 3);
        assert_eq!(
            paths[&file_id(&fs::metadata(file).unwrap())],
            PATH_CREDENTIAL
        );
    }

    #[test]
    fn rule_class_merging_preserves_ancestor_bits_and_credential_precedence() {
        for old in [
            0,
            PATH_CONFIG,
            PATH_CREDENTIAL,
            RULE_ANCESTOR,
            RULE_ANCESTOR | PATH_CONFIG,
            RULE_ANCESTOR | PATH_CREDENTIAL,
        ] {
            assert_eq!(
                merge_rule_class(old, PATH_CREDENTIAL),
                (old & RULE_ANCESTOR) | PATH_CREDENTIAL
            );
            assert_eq!(
                merge_rule_class(old, PATH_CONFIG) & RULE_ANCESTOR,
                old & RULE_ANCESTOR
            );
        }
        assert_eq!(
            merge_rule_class(PATH_CREDENTIAL, PATH_CONFIG),
            PATH_CREDENTIAL
        );
    }
}
