//! Runs the two binaries the way users do.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Repo(PathBuf);

impl Repo {
    fn new(name: &str) -> Repo {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Repo(dir);
        repo.git(&["init", "-q"]);
        repo.git(&["config", "core.autocrlf", "false"]);
        repo
    }

    fn git(&self, args: &[&str]) {
        assert!(Command::new("git").args(args).current_dir(&self.0).status().unwrap().success());
    }

    fn write(&self, file: &str, text: &str) {
        fs::write(self.0.join(file), text).unwrap();
    }

    fn read_json(&self, file: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(self.0.join(file)).unwrap()).unwrap()
    }

    fn scan(&self, args: &[&str]) -> Output {
        self.run("scan", args)
    }

    fn run(&self, command: &str, args: &[&str]) -> Output {
        let exe = env!("CARGO_BIN_EXE_rusty-detect");
        Command::new(exe).arg(command).args(args).current_dir(&self.0).output().unwrap()
    }

    fn hook(&self, args: &[&str]) -> Output {
        let exe = env!("CARGO_BIN_EXE_rusty-detect-hook");
        Command::new(exe).args(args).current_dir(&self.0).output().unwrap()
    }

    fn audit(&self, args: &[&str], input: &str) -> String {
        let mut process = Command::new(env!("CARGO_BIN_EXE_rusty-detect"))
            .arg("audit")
            .args(args)
            .current_dir(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        process.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let output = process.wait_with_output().unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }

    /// A repository with one known secret, at line 1 of `a.py`.
    fn with_baseline(name: &str) -> Repo {
        let repo = Repo::new(name);
        repo.write("a.py", "password = 'hunter2'\n");
        repo.git(&["add", "."]);
        repo.write("base.json", &String::from_utf8(repo.scan(&[]).stdout).unwrap());
        repo.git(&["add", "."]);
        repo
    }
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn scans_tracked_files_only() {
    let repo = Repo::new("tracked");
    repo.write("é.py", "password = 'hunter2'\n");
    repo.git(&["add", "."]);
    repo.write("untracked.py", "password = 'hunter2'\n");

    let found = json(&repo.scan(&[]));
    assert_eq!(found["results"].as_object().unwrap().len(), 1);
    assert_eq!(found["results"]["é.py"][0]["type"], "Secret Keyword");
    assert_eq!(found["results"]["é.py"][0]["line_number"], 1);

    let found = json(&repo.scan(&["--all-files"]));
    assert!(found["results"]["untracked.py"].is_array());
}

#[test]
fn deleted_files_are_skipped() {
    let repo = Repo::with_baseline("deleted");
    fs::remove_file(repo.0.join("a.py")).unwrap();
    let out = repo.scan(&["a.py", "."]);
    assert!(out.status.success() && out.stderr.is_empty());
}

#[test]
fn files_in_the_windows_encoding() {
    let repo = Repo::new("cp1252");
    fs::write(repo.0.join("a.py"), b"# caf\xe9\npassword = 'hunter2'\n").unwrap();
    fs::write(repo.0.join("binary"), b"\0\xe9\npassword = 'hunter2'\n").unwrap();
    repo.git(&["add", "."]);
    let found = json(&repo.scan(&[]));
    let files: Vec<_> = found["results"].as_object().unwrap().keys().collect();
    // Elsewhere, detect-secrets skips such a file as well.
    assert_eq!(files, if cfg!(windows) { vec!["a.py"] } else { vec![] });
    if cfg!(windows) {
        assert_eq!(found["results"]["a.py"][0]["line_number"], 2);
    }
}

#[test]
fn hook_blocks_new_secrets() {
    let repo = Repo::with_baseline("new-secret");
    repo.write("b.py", "secret = 'brandnew1'\n");
    assert_eq!(repo.hook(&["--baseline", "base.json", "a.py"]).status.code(), Some(0));

    let out = repo.hook(&["--baseline", "base.json", "a.py", "b.py"]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("b.py:1") && !text.contains("a.py:1"));
    assert!(!text.contains("brandnew1"), "secrets must not be printed");
}

#[test]
fn hook_follows_moved_and_removed_secrets() {
    let repo = Repo::with_baseline("moved");
    repo.write("a.py", "\n\npassword = 'hunter2'\n");
    assert_eq!(repo.hook(&["--baseline", "base.json", "a.py"]).status.code(), Some(3));
    assert_eq!(repo.read_json("base.json")["results"]["a.py"][0]["line_number"], 3);

    // The updated baseline has to be staged before the next run.
    assert_eq!(repo.hook(&["--baseline", "base.json", "a.py"]).status.code(), Some(1));
    repo.git(&["add", "."]);

    repo.write("a.py", "\n");
    assert_eq!(repo.hook(&["--baseline", "base.json", "a.py"]).status.code(), Some(3));
    assert!(repo.read_json("base.json")["results"].as_object().unwrap().is_empty());
}

#[test]
fn rescanning_keeps_audit_verdicts() {
    let repo = Repo::with_baseline("labels");
    let mut base = repo.read_json("base.json");
    base["results"]["a.py"][0]["is_secret"] = false.into();
    repo.write("base.json", &base.to_string());
    assert!(repo.scan(&["--baseline", "base.json"]).status.success());
    assert_eq!(repo.read_json("base.json")["results"]["a.py"][0]["is_secret"], false);
}

const PLUGINS: &str = r#"
import re
from detect_secrets.plugins.base import BasePlugin, RegexBasedDetector

class HippoDetector(RegexBasedDetector):
    secret_type = 'Hippo'
    denylist = [re.compile('(hippo)', re.I)]

class Shouting(BasePlugin):
    secret_type = 'Shouting'
    def analyze_string(self, string):
        print('this must not break anything')
        yield from (w for w in string.split() if w.isupper())
"#;

#[test]
fn custom_plugins_and_filters() {
    let repo = Repo::new("plugins");
    repo.write("plugins.py", PLUGINS);
    repo.write("filters.py", "def is_short(secret, line=None): return len(secret) < 4\n");
    repo.write("a.txt", "a Hippo\nHELP me\nNOW\n");
    repo.git(&["add", "a.txt"]);

    let out = repo.scan(&["-p", "plugins.py", "-f", "filters.py::is_short"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let found = json(&out);
    let types: Vec<_> =
        found["results"]["a.txt"].as_array().unwrap().iter().map(|s| &s["type"]).collect();
    assert_eq!(types, ["Hippo", "Shouting"]);

    let out = repo.scan(&["-n", "-p", "plugins.py", "--string", "HELP me"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("Shouting                : True"));

    // Baselines remember them.
    repo.write("base.json", &found.to_string());
    repo.git(&["add", "."]);
    repo.write("b.txt", "another hippo\n");
    assert_eq!(repo.hook(&["--baseline", "base.json", "a.txt"]).status.code(), Some(0));
    assert_eq!(repo.hook(&["--baseline", "base.json", "b.txt"]).status.code(), Some(1));
}

#[test]
fn broken_plugins_are_not_a_clean_scan() {
    let repo = Repo::with_baseline("broken");
    repo.write("p.py", "raise RuntimeError('oops')\n");
    let out = repo.scan(&["-p", "p.py"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("oops"));
}

#[test]
fn audit_labels_secrets() {
    let repo = Repo::with_baseline("audit");
    repo.write("a.py", "password = 'hunter2'\nsecret = 'second1'\n");
    repo.write("base.json", &String::from_utf8(repo.scan(&["-n", "a.py"]).stdout).unwrap());

    // Yes, back, no, then end of input.
    let text = repo.audit(&["base.json"], "y\nb\nn\n");
    assert!(text.contains("1:password = 'hunter2'"));
    let labels = repo.read_json("base.json")["results"]["a.py"].clone();
    assert_eq!(labels[0]["is_secret"], true);
    assert!(labels[1].get("is_secret").is_none());

    assert!(repo.audit(&["--stats", "base.json"], "").contains("True Positives: 1"));
    let report = repo.audit(&["--report", "--only-real", "base.json"], "");
    assert!(report.contains("hunter2") && report.contains("second1"));

    repo.write("empty.json", &String::from_utf8(repo.scan(&["-n", "p.txt"]).stdout).unwrap());
    let text = repo.audit(&["--diff", "base.json", "empty.json"], "s\nq\n");
    assert!(text.contains(">> REMOVED <<") && text.contains("Quitting"));
}

#[test]
fn word_lists() {
    let repo = Repo::new("words");
    repo.write("a.py", "password = 'hunter2'\nsecret = 'other1'\n");
    repo.write("words.txt", "HUNT\n");
    let found = json(&repo.scan(&["--word-list", "words.txt", "a.py"]));
    assert_eq!(found["results"]["a.py"].as_array().unwrap().len(), 1);
}

/// Deep nesting must not overflow the stack, on any platform.
#[test]
fn nested_yaml() {
    let repo = Repo::new("nested");
    for depth in [399, 50_000] {
        let text = format!("a: {}{}\n", "{a: [".repeat(depth / 2), "]}".repeat(depth / 2));
        repo.write("a.yaml", &text);
        assert!(repo.scan(&["a.yaml"]).status.success());
    }
}

#[test]
fn history_finds_deleted_secrets() {
    let repo = Repo::new("history");
    repo.git(&["config", "user.name", "Someone"]);
    repo.git(&["config", "user.email", "someone@example.com"]);
    repo.git(&["checkout", "-q", "-b", "main"]);
    let commit = |text: &str| {
        repo.write("a.py", text);
        repo.git(&["add", "."]);
        repo.git(&["commit", "-q", "-m", "change"]);
    };
    commit("password = 'hunter2'\n");
    commit("\npassword = 'hunter2'\n");
    commit("secret = 'second1'\n");
    commit("clean\n");
    assert_eq!(json(&repo.scan(&["-n"]))["results"], serde_json::json!({}));

    let out = repo.run("history", &["-n", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let found = json(&out)["results"].as_array().unwrap().clone();
    let lines: Vec<_> = found.iter().map(|f| f["line_number"].as_u64().unwrap()).collect();
    assert_eq!(lines, [1, 1]);
    assert_ne!(found[0]["commit"], found[1]["commit"]);

    assert_eq!(repo.run("history", &["-n", "HEAD~2..HEAD~1"]).status.code(), Some(1));
    assert_eq!(repo.run("history", &["-n", "HEAD~1..HEAD"]).status.code(), Some(0));
    assert!(!repo.run("history", &["-n", "nonsense"]).stderr.is_empty());

    // Known secrets are left out, even under another name.
    repo.write("b.py", "password = 'hunter2'\n");
    repo.write("base.json", &String::from_utf8(repo.scan(&["-n", "b.py"]).stdout).unwrap());
    let out = repo.run("history", &["-n", "--json", "--baseline", "base.json"]);
    assert_eq!(json(&out)["results"].as_array().unwrap().len(), 1);
}

#[test]
fn sarif() {
    let repo = Repo::with_baseline("sarif");
    repo.write("a.py", "password = 'hunter2'\n");
    let results = |out: &Output| json(out)["runs"][0]["results"].as_array().unwrap().len();
    assert_eq!(results(&repo.scan(&["-n", "--sarif", "a.py"])), 1);
    let out = repo.hook(&["-n", "--sarif", "a.py"]);
    assert_eq!((results(&out), out.status.code()), (1, Some(1)));
    repo.write("a.py", "\n");
    let out = repo.hook(&["-n", "--sarif", "a.py"]);
    assert_eq!((results(&out), out.status.code()), (0, Some(0)));
}

/// Finding nothing because nothing was looked at must not pass for a clean result.
#[test]
fn scanning_fails_without_git() {
    let repo = Repo::new("nogit");
    // Without this file, git would go on to look for a repository in the parent directories.
    fs::remove_dir_all(repo.0.join(".git")).unwrap();
    repo.write(".git", "gitdir: nowhere");
    for command in ["scan", "history"] {
        let out = repo.run(command, &["-n"]);
        assert_eq!((out.status.code(), out.stdout.is_empty()), (Some(1), true));
        assert!(!out.stderr.is_empty());
    }
    assert!(repo.scan(&["-n", "--all-files"]).status.success());
}

#[cfg(unix)]
#[test]
fn unusual_names() {
    let repo = Repo::new("names");
    repo.write("back\\slash \n.py", "password = 'hunter2'\n");
    std::os::unix::fs::symlink("back\\slash \n.py", repo.0.join("link")).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", repo.0.join("outside")).unwrap();
    repo.git(&["add", "."]);
    let found = json(&repo.scan(&[]));
    let names: Vec<_> = found["results"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(names, ["back\\slash \n.py"]);
}

/// macOS doesn't allow such names in the first place.
#[cfg(target_os = "linux")]
#[test]
fn names_that_are_not_text() {
    use std::os::unix::ffi::OsStrExt;
    let repo = Repo::new("bytes");
    let name = std::ffi::OsStr::from_bytes(b"caf\xe9.py");
    fs::write(repo.0.join(name), "password = 'hunter2'\n").unwrap();
    repo.git(&["add", "."]);
    for args in [&[][..], &["--all-files"]] {
        let out = repo.scan(args);
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("isn't valid UTF-8"));
    }
}

/// Baselines made on Windows work elsewhere, and the other way round.
#[test]
fn baselines_travel_between_systems() {
    let repo = Repo::new("travel");
    fs::create_dir(repo.0.join("dir")).unwrap();
    repo.write("dir/a.py", "password = 'hunter2'\n");
    let found = json(&repo.scan(&["dir/a.py"])).to_string();
    for name in ["dir/a.py", "dir\\\\a.py"] {
        let text = found.replace("dir\\\\a.py", "dir/a.py").replace("dir/a.py", name);
        repo.write("base.json", &text);
        repo.git(&["add", "."]);
        assert_eq!(repo.hook(&["--baseline", "base.json", "dir/a.py"]).status.code(), Some(0));
    }
}

#[test]
fn old_baselines_gain_newer_default_filters() {
    let repo = Repo::with_baseline("old");
    let mut base = repo.read_json("base.json");
    base["version"] = "1.0.3".into();
    base["filters_used"]
        .as_array_mut()
        .unwrap()
        .retain(|f| !f["path"].as_str().unwrap().ends_with("is_lock_file"));
    repo.write("base.json", &base.to_string());
    repo.git(&["add", "."]);
    assert_eq!(repo.hook(&["--baseline", "base.json", "a.py"]).status.code(), Some(3));
    let updated = repo.read_json("base.json");
    assert_eq!(updated["version"], "1.5.0");
    assert!(updated["filters_used"].to_string().contains("is_lock_file"));
}

#[test]
fn baselines_redirected_by_powershell() {
    let repo = Repo::with_baseline("powershell");
    let text = fs::read_to_string(repo.0.join("base.json")).unwrap();
    let utf8 = [b"\xef\xbb\xbf", text.as_bytes()].concat();
    let utf16: Vec<u8> = "\u{feff}"
        .encode_utf16()
        .chain(text.replace('\n', "\r\n").encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    for bytes in [utf8, utf16] {
        fs::write(repo.0.join("base.json"), bytes).unwrap();
        repo.git(&["add", "."]);
        assert!(repo.hook(&["--baseline", "base.json", "a.py"]).status.success());
        assert!(repo.run("audit", &["--stats", "base.json"]).status.success());
        assert!(repo.scan(&["--baseline", "base.json"]).status.success());
        assert_eq!(repo.read_json("base.json")["results"]["a.py"].as_array().unwrap().len(), 1);
    }
}
