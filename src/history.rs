//! Finds secrets in every version of every file that git remembers.

use crate::baseline::{local_separators, Secret};
use crate::scan::{Mode, Scanner};
use memchr::memchr;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// The commit that introduced something.
#[derive(Clone, Debug, PartialEq)]
pub struct Commit {
    pub id: String,
    /// As in `2026-01-31`.
    pub date: String,
    pub author: String,
}

pub struct Found {
    pub commit: Commit,
    pub secret: Secret,
}

/// A file as some commit left it.
struct Version {
    commit: usize,
    filename: String,
    blob: String,
}

/// Scans what is reachable from `revisions`, or from any branch or tag if there are none.
///
/// Each secret is reported once per file, at the oldest commit that has it. Also returns the
/// number of file versions looked at.
pub fn scan(scanner: &Scanner, revisions: &[String]) -> Result<(Vec<Found>, usize), String> {
    /// How many versions a `git cat-file` process serves. Starting one takes a while.
    const BATCH: usize = 512;
    if git(&["rev-parse", "--is-shallow-repository"])?.starts_with(b"true") {
        eprintln!(
            "warning: this is a shallow clone, so older commits are missing. \
             `git fetch --unshallow` gets them."
        );
    }
    let mut args = vec![
        "log",
        "--topo-order",
        "--reverse",
        "--raw",
        "-z",
        "--root",
        "--no-abbrev",
        "--no-renames",
        "--no-ext-diff",
        "--no-show-signature",
        "--diff-filter=d",
        // Merges count if their result differs from every parent.
        "-c",
        "--format=%x01%H %cs %an",
    ];
    if revisions.is_empty() {
        args.push("--all");
    }
    args.extend(revisions.iter().map(String::as_str));
    args.push("--");
    let (commits, mut versions) = parse_log(&git(&args)?);
    versions.retain(|v| !scanner.skips_file(&v.filename));

    let batches: Result<Vec<Vec<(usize, Secret)>>, String> =
        versions.par_chunks(BATCH).map(|batch| scan_batch(scanner, batch)).collect();
    let mut seen = HashSet::new();
    let found = batches?
        .into_iter()
        .flatten()
        .filter(|(_, s)| seen.insert((s.filename.clone(), s.secret_type.clone(), s.hash.clone())))
        .map(|(commit, secret)| Found { commit: commits[commit].clone(), secret })
        .collect();
    Ok((found, versions.len()))
}

fn git(args: &[&str]) -> Result<Vec<u8>, String> {
    let output =
        Command::new("git").args(args).output().map_err(|e| format!("unable to run git: {e}"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

/// Each version is listed once, however many commits have it.
fn parse_log(log: &[u8]) -> (Vec<Commit>, Vec<Version>) {
    let (mut commits, mut versions) = (Vec::new(), Vec::new());
    let mut seen: HashMap<String, HashSet<String>> = HashMap::new();
    let mut fields = log.split(|&b| b == 0);
    while let Some(field) = fields.next() {
        let field = field.strip_prefix(b"\n").unwrap_or(field);
        if let Some(header) = field.strip_prefix(b"\x01") {
            let header = String::from_utf8_lossy(header);
            let mut parts = header.splitn(3, ' ').map(String::from);
            let mut next = || parts.next().unwrap_or_default();
            commits.push(Commit { id: next(), date: next(), author: next() });
        } else if field.starts_with(b":") {
            // `:<old mode> <mode> <old blob> <blob> <status>`, with an extra colon, mode and
            // blob for every other parent of a merge.
            let Some(name) = fields.next() else { break };
            let parents = field.iter().take_while(|&&b| b == b':').count();
            let field = String::from_utf8_lossy(&field[parents..]);
            let parts: Vec<&str> = field.split(' ').collect();
            let (Some(mode), Some(blob)) = (parts.get(parents), parts.get(2 * parents + 1)) else {
                continue;
            };
            // Links and submodules have no content of their own.
            if !mode.starts_with("100") || commits.is_empty() {
                continue;
            }
            let name = String::from_utf8_lossy(name);
            let filename = if cfg!(windows) { local_separators(&name) } else { name.into_owned() };
            if seen.entry(blob.to_string()).or_default().insert(filename.clone()) {
                let commit = commits.len() - 1;
                versions.push(Version { commit, filename, blob: blob.to_string() });
            }
        }
    }
    (commits, versions)
}

fn scan_batch(scanner: &Scanner, batch: &[Version]) -> Result<Vec<(usize, Secret)>, String> {
    /// Few enough object names to fit in a pipe, so that git and this never wait for each other.
    const REQUESTS: usize = 32;
    let mut objects = Objects::open().map_err(|e| format!("unable to run git: {e}"))?;
    let mut found = Vec::new();
    for versions in batch.chunks(REQUESTS) {
        let failed = |e: std::io::Error| format!("unable to read from git: {e}");
        objects.request(versions).map_err(failed)?;
        for version in versions {
            let Some(content) = objects.read().map_err(failed)? else {
                eprintln!("warning: git is missing {} ({})", version.blob, version.filename);
                continue;
            };
            let secrets = scanner.scan_bytes(&version.filename, content, Mode::Normal);
            found.extend(secrets.into_iter().map(|s| (version.commit, s)));
        }
    }
    Ok(found)
}

/// A `git cat-file` process.
struct Objects {
    process: Child,
    requests: ChildStdin,
    replies: BufReader<ChildStdout>,
}

impl Objects {
    fn open() -> std::io::Result<Objects> {
        let mut process = Command::new("git")
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let requests = process.stdin.take().expect("stdin is piped");
        let replies = BufReader::new(process.stdout.take().expect("stdout is piped"));
        Ok(Objects { process, requests, replies })
    }

    fn request(&mut self, versions: &[Version]) -> std::io::Result<()> {
        let names: String = versions.iter().map(|v| format!("{}\n", v.blob)).collect();
        self.requests.write_all(names.as_bytes())
    }

    /// The next object that was asked for. `None` if git doesn't have it.
    fn read(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut header = Vec::new();
        self.replies.read_until(b'\n', &mut header)?;
        if memchr(b'\n', &header).is_none() {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        // `<name> <type> <size>` or `<name> missing`
        let header = String::from_utf8_lossy(&header);
        let Some(size) = header.trim_end().split(' ').nth(2).and_then(|s| s.parse().ok()) else {
            return Ok(None);
        };
        let mut content = vec![0; size];
        self.replies.read_exact(&mut content)?;
        self.replies.read_exact(&mut [0])?;
        Ok(Some(content))
    }
}

impl Drop for Objects {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_merges_and_odd_names() {
        let log = b"\x01c1 2026-01-01 A B\0\n:000000 100644 00 11 A\0:odd\nname\0\
            :000000 120000 00 22 A\0link\0\x01c2 2026-01-02 C\0\0\
            ::100644 100755 100644 11 11 33 MM\0a b\0:100644 100644 33 11 M\0:odd\nname\0";
        let (commits, versions) = parse_log(log);
        assert_eq!(commits[0].author, "A B");
        let versions: Vec<_> =
            versions.iter().map(|v| (v.commit, v.filename.as_str(), v.blob.as_str())).collect();
        assert_eq!(versions, [(0, ":odd\nname", "11"), (1, "a b", "33")]);
    }
}
