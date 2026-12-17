//! Works out which files to scan.

use crate::baseline::local_separators;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Expands `paths` into files, named relative to the working directory.
///
/// Files named explicitly are always included. Directories contribute the files git
/// tracks, or everything under them if `all_files` is set.
///
/// Fails if git can't list a directory, as finding nothing would look like good news.
pub fn to_scan(paths: &[String], all_files: bool) -> Result<Vec<String>, String> {
    let mut out = BTreeSet::new();
    let cwd = std::env::current_dir().unwrap_or_default();
    for path in paths {
        let path = Path::new(path);
        if !path.is_dir() {
            out.extend(normalize(path, &cwd));
            continue;
        }
        if all_files {
            let mut files = Vec::new();
            walk(path, &mut files);
            out.extend(files.iter().filter_map(|f| normalize(f, &cwd)));
        } else {
            let files = tracked(path).map_err(|e| {
                format!("{}: {e}\nUse --all-files to scan without git.", path.display())
            })?;
            out.extend(files.iter().filter_map(|(f, kind)| match kind {
                // Checking each file on disk would take longer than scanning it.
                Kind::Regular => Some(display(f.strip_prefix(&cwd).unwrap_or(f))),
                Kind::Link => normalize(f, &cwd),
            }));
        }
    }
    Ok(out.into_iter().collect())
}

enum Kind {
    Regular,
    Link,
}

/// Files in git's index. They may have been deleted from disk since.
fn tracked(dir: &Path) -> Result<Vec<(PathBuf, Kind)>, String> {
    let output = Command::new("git").arg("-C").arg(dir).args(["ls-files", "-s", "-z"]).output();
    let output = output.map_err(|e| format!("unable to run git: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(output
        .stdout
        .split(|&b| b == 0)
        .filter_map(|entry| {
            // `<mode> <object> <stage>\t<path>`
            let tab = memchr::memchr(b'\t', entry)?;
            let kind = match entry.get(..6)? {
                b"120000" => Kind::Link,
                b"160000" => return None, // submodule
                _ => Kind::Regular,
            };
            match std::str::from_utf8(&entry[tab + 1..]) {
                Ok(name) => Some((dir.join(name), kind)),
                Err(_) => {
                    let name = String::from_utf8_lossy(&entry[tab + 1..]);
                    skip_unnameable(&dir.join(name.as_ref()));
                    None
                }
            }
        })
        .collect())
}

/// Baselines are JSON, which has no way to write such a name down.
fn skip_unnameable(path: &Path) {
    eprintln!("warning: skipping {}: its name isn't valid UTF-8", path.display());
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        match entry.file_type() {
            Ok(t) if t.is_dir() => walk(&entry.path(), out),
            Ok(_) if entry.file_name().to_str().is_none() => skip_unnameable(&entry.path()),
            Ok(_) => out.push(entry.path()),
            Err(_) => {}
        }
    }
}

/// `None` for anything that isn't a file, and for links leading out of the project.
fn normalize(path: &Path, cwd: &Path) -> Option<String> {
    let meta = path.symlink_metadata().ok()?;
    if meta.is_symlink() {
        let target = path.canonicalize().ok()?;
        let target = target.strip_prefix(cwd.canonicalize().ok()?).ok()?.to_path_buf();
        return target.is_file().then(|| display(&target));
    }
    if !meta.is_file() {
        return None;
    }
    Some(display(path.strip_prefix(cwd).unwrap_or(path)))
}

fn display(path: &Path) -> String {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(out.components().next_back(), Some(Component::Normal(_))) =>
            {
                out.pop();
            }
            c => out.push(c),
        }
    }
    let name = out.to_string_lossy();
    if cfg!(windows) {
        local_separators(&name)
    } else {
        // Elsewhere, a backslash is an ordinary character.
        name.into_owned()
    }
}
