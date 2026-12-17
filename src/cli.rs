//! The `rusty-detect` and `rusty-detect-hook` commands.

use crate::audit;
use crate::baseline::{
    self, custom_plugins, local_separators, Baseline, Secret, Secrets, COMPAT_VERSION,
};
use crate::detectors::{BASE64, HEX};
use crate::files;
use crate::filters::compile_user_pattern;
use crate::history::{self, Found};
use crate::sarif;
use crate::scan::{self, Mode, Scanner};
use crate::settings::{self, all_plugins, filter, Plugin, Settings, GIBBERISH_LIMIT};
use crate::terminal::{paint, Color};
use clap::{ArgAction, Args, Parser, Subcommand};
use rayon::prelude::*;
use serde_json::{json, Map};
use std::process::Command;

const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (compatible with detect-secrets 1.5.0)");

/// Finds secrets in code. A fast, baseline-compatible take on detect-secrets.
#[derive(Parser)]
#[command(name = "rusty-detect", version = VERSION, arg_required_else_help = true)]
struct Cli {
    /// Print the name of every file as it's scanned.
    #[arg(short, long, action = ArgAction::Count)]
    verbose: u8,
    /// Run as if started in <PATH>.
    #[arg(short = 'C', value_name = "PATH")]
    root: Option<String>,
    /// Number of threads to use. Defaults to all of them.
    #[arg(short, long, value_name = "N")]
    cores: Option<usize>,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Scans for secrets and prints a baseline.
    Scan(Box<ScanArgs>),
    /// Goes through a baseline to label what's a real secret and what isn't.
    Audit(AuditArgs),
    /// Finds secrets in past commits, including those that were deleted since.
    ///
    /// Exits with 1 if there are any.
    History(Box<HistoryArgs>),
}

#[derive(Args)]
struct HistoryArgs {
    /// What to search, as in `main` or `v1.0..HEAD`. Defaults to every branch and tag.
    revision: Vec<String>,
    /// Ignore the secrets listed in this baseline, and use its settings.
    #[arg(long, value_name = "FILENAME")]
    baseline: Option<String>,
    /// Print findings as JSON.
    #[arg(long, conflicts_with = "sarif")]
    json: bool,
    /// Print findings as SARIF, for code scanning tools.
    #[arg(long)]
    sarif: bool,
    #[command(flatten)]
    tuning: Tuning,
}

#[derive(Args)]
struct AuditArgs {
    /// The baseline, or two of them with --diff.
    #[arg(required = true, num_args = 1..=2)]
    filename: Vec<String>,
    /// Go through the differences between two baselines.
    #[arg(long, conflicts_with_all = ["stats", "report"])]
    diff: bool,
    /// Show how often each plugin was right, going by the labels.
    #[arg(long, conflicts_with = "report")]
    stats: bool,
    /// With --stats, print JSON.
    #[arg(long, requires = "stats")]
    json: bool,
    /// Print every secret and where it occurs. This includes the secrets themselves.
    #[arg(long)]
    report: bool,
    /// With --report, leave out false positives.
    #[arg(long, requires = "report", conflicts_with = "only_false")]
    only_real: bool,
    /// With --report, show false positives only.
    #[arg(long, requires = "report")]
    only_false: bool,
}

#[derive(Args)]
struct ScanArgs {
    /// Files or directories to scan.
    #[arg(default_value = ".")]
    path: Vec<String>,
    /// Scan a single string and show every plugin's verdict. Reads stdin if no value is given.
    #[arg(long, num_args = 0..=1, value_name = "STRING")]
    string: Option<Option<String>>,
    /// Only scan lines marked with an allowlist pragma.
    #[arg(long)]
    only_allowlisted: bool,
    /// Scan every file, not just those tracked by git.
    #[arg(long)]
    all_files: bool,
    /// Update this baseline in place, using the settings stored in it.
    #[arg(long, value_name = "FILENAME")]
    baseline: Option<String>,
    /// With --baseline, use every plugin rather than those the baseline lists.
    #[arg(long)]
    force_use_all_plugins: bool,
    /// Leave out line numbers and the timestamp, for smaller diffs.
    #[arg(long)]
    slim: bool,
    /// Print SARIF, for code scanning tools, instead of a baseline.
    #[arg(long, conflicts_with_all = ["slim", "baseline", "string"])]
    sarif: bool,
    #[command(flatten)]
    tuning: Tuning,
}

/// Checks files for secrets that aren't in the baseline. Meant to run from pre-commit.
#[derive(Parser)]
#[command(name = "rusty-detect-hook", version = VERSION)]
struct HookCli {
    /// Files to check.
    filenames: Vec<String>,
    /// Ignore the secrets listed in this baseline.
    #[arg(long, value_name = "FILENAME")]
    baseline: Option<String>,
    /// Print the name of every file as it's scanned.
    #[arg(short, long, action = ArgAction::Count)]
    verbose: u8,
    /// Print findings as JSON.
    #[arg(long)]
    json: bool,
    /// Print findings as SARIF, for code scanning tools, even if there are none.
    #[arg(long, conflicts_with = "json")]
    sarif: bool,
    /// Number of threads to use. Defaults to all of them.
    #[arg(short, long, value_name = "N")]
    cores: Option<usize>,
    #[command(flatten)]
    tuning: Tuning,
}

/// Options shared by both commands.
#[derive(Args)]
struct Tuning {
    /// List the plugins that would be used.
    #[arg(long)]
    list_all_plugins: bool,
    /// Entropy above which a base64 string is suspicious (0 to 8). Defaults to 4.5.
    #[arg(long, value_name = "LIMIT", value_parser = entropy_limit)]
    base64_limit: Option<f64>,
    /// Entropy above which a hex string is suspicious (0 to 8). Defaults to 3.0.
    #[arg(long, value_name = "LIMIT", value_parser = entropy_limit)]
    hex_limit: Option<f64>,
    /// Disable a plugin. Can be repeated.
    #[arg(long, value_name = "PLUGIN")]
    disable_plugin: Vec<String>,
    /// Use the plugins defined in a Python file. Can be repeated.
    #[arg(short, long, value_name = "FILE")]
    plugin: Vec<String>,
    /// Don't check with services whether the secrets found for them work.
    #[arg(short, long)]
    no_verify: bool,
    /// Only report secrets that are confirmed to work.
    #[arg(long, conflicts_with = "no_verify")]
    only_verified: bool,
    /// Ignore lines matching this regex. Can be repeated.
    #[arg(long, value_name = "REGEX", value_parser = user_pattern)]
    exclude_lines: Vec<String>,
    /// Ignore files matching this regex. Can be repeated.
    #[arg(long, value_name = "REGEX", value_parser = user_pattern)]
    exclude_files: Vec<String>,
    /// Ignore secrets matching this regex. Can be repeated.
    #[arg(long, value_name = "REGEX", value_parser = user_pattern)]
    exclude_secrets: Vec<String>,
    /// Ignore secrets containing a word from this file, which has one per line.
    #[arg(long, value_name = "FILE")]
    word_list: Option<String>,
    /// Ignore secrets that read like words, going by a model from gibberish-detector.
    #[arg(long, value_name = "FILE")]
    gibberish_model: Option<String>,
    /// How unlikely a string has to be to count as random. Defaults to 3.7. Without
    /// --gibberish-model, turns that filter on with a general model.
    #[arg(long, value_name = "LIMIT")]
    gibberish_limit: Option<f64>,
    /// Use a Python function as a filter: module.function or path/to/file.py::function.
    /// Can be repeated.
    #[arg(short, long, value_name = "FILTER")]
    filter: Vec<String>,
    /// Disable a filter by its import path. Can be repeated.
    #[arg(long, value_name = "FILTER")]
    disable_filter: Vec<String>,
}

fn entropy_limit(s: &str) -> Result<f64, String> {
    match s.parse() {
        Ok(v) if (0.0..=8.0).contains(&v) => Ok(v),
        _ => Err("must be between 0.0 and 8.0".into()),
    }
}

fn user_pattern(s: &str) -> Result<String, String> {
    compile_user_pattern(s).map(|_| s.into())
}

impl Tuning {
    fn apply(&self, settings: &mut Settings) -> Result<(), String> {
        for file in &self.plugin {
            for entry in custom_plugins(file)? {
                settings.add_plugin(Plugin::from_json(&entry)?);
            }
        }
        for name in &self.disable_plugin {
            let known = |p: &Plugin| p.name == *name;
            if !scan::plugin_names().contains(&name.as_str()) && !settings.plugins.iter().any(known)
            {
                return Err(format!("no such plugin: {name} (see --list-all-plugins)"));
            }
        }
        settings.plugins.retain(|p| !self.disable_plugin.contains(&p.name));
        for (name, limit) in [(BASE64, self.base64_limit), (HEX, self.hex_limit)] {
            if let (Some(p), Some(_)) = (settings.plugin_mut(name), limit) {
                p.limit = limit;
            }
        }
        for (path, patterns) in [
            (filter::EXCLUDE_LINE, &self.exclude_lines),
            (filter::EXCLUDE_FILE, &self.exclude_files),
            (filter::EXCLUDE_SECRET, &self.exclude_secrets),
        ] {
            if !patterns.is_empty() {
                settings.set_filter(path, Map::from_iter([("pattern".into(), json!(patterns))]));
            }
        }
        if let Some(path) = &self.word_list {
            settings.set_filter(filter::WORDLIST, settings::word_list(path, 3)?);
        }
        if self.gibberish_model.is_some() || self.gibberish_limit.is_some() {
            let limit = self.gibberish_limit.unwrap_or(GIBBERISH_LIMIT);
            let config = settings::gibberish(self.gibberish_model.as_deref(), limit)?;
            settings.set_filter(filter::GIBBERISH, config);
        }
        if self.no_verify {
            settings.disable_filter(filter::VERIFICATION);
        } else {
            let level = if self.only_verified { 3 } else { 2 };
            let config = Map::from_iter([("min_level".to_string(), json!(level))]);
            settings.set_filter(filter::VERIFICATION, config);
        }
        for path in &self.disable_filter {
            if !settings.disable_filter(path) {
                eprintln!("warning: no such filter: {path}");
            }
        }
        for path in &self.filter {
            let is_file = path.contains("::") && !path.contains("://");
            let path = if is_file { format!("file://{path}") } else { path.clone() };
            settings.set_filter(&path, Map::new());
        }
        Ok(())
    }
}

const STACK_SIZE: usize = 8 << 20;

type Outcome = Result<i32, String>;

/// Entry point of `rusty-detect`. Returns the exit code.
pub fn main() -> i32 {
    with_large_stack(scan_or_audit)
}

fn scan_or_audit() -> i32 {
    let cli = Cli::parse();
    report(match &cli.command {
        Action::Scan(args) => run_scan(&cli, args),
        Action::Audit(args) => run_audit(cli.root.as_deref(), args),
        Action::History(args) => run_history(&cli, args),
    })
}

/// Entry point of `rusty-detect-hook`. Returns the exit code.
pub fn hook_main() -> i32 {
    with_large_stack(|| report(run_hook(&HookCli::parse())))
}

/// Deeply nested YAML needs more than the main thread has on Windows.
fn with_large_stack(main: fn() -> i32) -> i32 {
    let thread = std::thread::Builder::new().stack_size(STACK_SIZE).spawn(main);
    thread.expect("can start a thread").join().unwrap_or(1)
}

fn report(outcome: Outcome) -> i32 {
    outcome.unwrap_or_else(|e| {
        eprintln!("error: {e}");
        1
    })
}

fn run_audit(root: Option<&str>, args: &AuditArgs) -> Outcome {
    if let Some(root) = root {
        std::env::set_current_dir(root).map_err(|e| format!("{root}: {e}"))?;
    }
    match (&args.filename[..], args.diff) {
        ([old, new], true) => audit::compare(old, new)?,
        (_, true) => return Err("--diff needs two baselines to compare".into()),
        ([path], _) if args.stats => audit::statistics(path, args.json)?,
        ([path], _) if args.report => {
            let real = args.only_real.then_some(true).or(args.only_false.then_some(false));
            audit::report(path, real)?;
        }
        ([path], _) => audit::label(path)?,
        _ => return Err("only --diff takes two baselines".into()),
    }
    Ok(0)
}

fn load_baseline(path: Option<&str>) -> Result<(Option<Baseline>, Settings), String> {
    let Some(path) = path else {
        return Ok((None, Settings::default()));
    };
    let loaded = Baseline::load(path)?;
    let mut settings = loaded.settings.clone();
    settings.ignore_baseline(path);
    Ok((Some(loaded), settings))
}

fn run_scan(cli: &Cli, args: &ScanArgs) -> Outcome {
    let (old, mut settings) = load_baseline(args.baseline.as_deref())?;
    if args.force_use_all_plugins {
        settings.plugins = all_plugins();
    }
    args.tuning.apply(&mut settings)?;

    if args.tuning.list_all_plugins {
        settings.plugins.iter().for_each(|p| outln!("{}", p.name));
        return Ok(0);
    }
    let output = args.baseline.as_ref().map(|p| std::path::absolute(p).unwrap_or(p.into()));
    let root = cli.root.as_deref().unwrap_or(".");
    let scanner = Scanner::new(&mut settings, root)?;
    std::env::set_current_dir(root).map_err(|e| format!("{root}: {e}"))?;

    if let Some(string) = &args.string {
        let line = match string {
            Some(s) => s.clone(),
            None => std::io::read_to_string(std::io::stdin())
                .map_err(|e| e.to_string())?
                .lines()
                .next()
                .unwrap_or_default()
                .to_string(),
        };
        outln!("{}", scanner.scan_adhoc(&line));
        return Ok(0);
    }

    let mode = if args.only_allowlisted {
        settings.disable_filter(filter::ALLOWLIST);
        Mode::OnlyAllowlisted
    } else {
        Mode::Normal
    };
    let files = files::to_scan(&args.path, args.all_files)?;
    let mut secrets = scan_files(&scanner, &files, mode, cli.cores, cli.verbose > 0)?;

    if args.sarif {
        print_sarif(&secrets);
        return Ok(0);
    }
    match (old, output) {
        (Some(old), Some(path)) if mode == Mode::Normal => {
            secrets.merge_labels(&old.secrets);
            save(&path.to_string_lossy(), &secrets, &settings)?;
        }
        _ => outln!("{}", baseline::render(&secrets, &settings, args.slim)),
    }
    Ok(0)
}

fn save(path: &str, secrets: &Secrets, settings: &Settings) -> Result<(), String> {
    std::fs::write(path, baseline::render(secrets, settings, false) + "\n")
        .map_err(|e| format!("{path}: {e}"))
}

fn scan_files(
    scanner: &Scanner,
    files: &[String],
    mode: Mode,
    cores: Option<usize>,
    verbose: bool,
) -> Result<Secrets, String> {
    let scan = |file: &String| {
        if verbose {
            eprintln!("Checking file: {file}");
        }
        scanner.scan_file(file, mode).unwrap_or_else(|e| {
            // A missing one is tracked by git, but deleted from disk.
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("warning: unable to open {file}: {e}");
            }
            vec![]
        })
    };

    // Threads cost more than they save on the handful of files a commit touches.
    let per_file: Vec<Vec<Secret>> = if files.len() < 8 || cores == Some(1) {
        files.iter().map(scan).collect()
    } else {
        threads(cores)?.install(|| files.par_iter().with_max_len(8).map(scan).collect())
    };

    let mut secrets = Secrets::default();
    for (file, found) in files.iter().zip(per_file) {
        secrets.insert(file.clone(), found);
    }
    Ok(secrets)
}

fn threads(cores: Option<usize>) -> Result<rayon::ThreadPool, String> {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(cores.unwrap_or(0));
    pool.stack_size(STACK_SIZE).build().map_err(|e| e.to_string())
}

fn print_sarif(secrets: &Secrets) {
    let sarif = sarif::render(secrets.iter().map(|s| (s, None)));
    outln!("{}", baseline::to_ascii_json(&sarif, "  "));
}

fn run_history(cli: &Cli, args: &HistoryArgs) -> Outcome {
    let (known, mut settings) = load_baseline(args.baseline.as_deref())?;
    args.tuning.apply(&mut settings)?;
    if args.tuning.list_all_plugins {
        settings.plugins.iter().for_each(|p| outln!("{}", p.name));
        return Ok(0);
    }
    let root = cli.root.as_deref().unwrap_or(".");
    let scanner = Scanner::new(&mut settings, root)?;
    std::env::set_current_dir(root).map_err(|e| format!("{root}: {e}"))?;

    let pool = threads(cli.cores)?;
    let (mut found, versions) = pool.install(|| history::scan(&scanner, &args.revision))?;
    if let Some(known) = known {
        // Wherever it was back then.
        found.retain(|f| !known.secrets.iter().any(|s| s.is_same(&f.secret)));
    }

    if args.sarif {
        let sarif = sarif::render(found.iter().map(|f| (&f.secret, Some(&f.commit))));
        outln!("{}", baseline::to_ascii_json(&sarif, "  "));
    } else if args.json {
        let results: Vec<_> = found.iter().map(to_json).collect();
        outln!("{}", baseline::to_ascii_json(&json!({ "results": results }), "  "));
    } else {
        for (i, Found { commit, secret }) in found.iter().enumerate() {
            if i == 0 || found[i - 1].commit != *commit {
                let id = paint(&commit.id, Color::Bold);
                outln!("{}{id} {} {}", if i > 0 { "\n" } else { "" }, commit.date, commit.author);
            }
            let verified = if secret.is_verified { " (confirmed to work)" } else { "" };
            outln!(
                "  {}:{}: {}{verified}",
                secret.filename,
                secret.line_number,
                secret.secret_type
            );
        }
    }
    eprintln!("{} secrets found in {versions} versions of files.", found.len());
    Ok(if found.is_empty() { 0 } else { 1 })
}

fn to_json(Found { commit, secret }: &Found) -> serde_json::Value {
    json!({
        "commit": commit.id,
        "date": commit.date,
        "author": commit.author,
        "type": secret.secret_type,
        "filename": secret.filename,
        "line_number": secret.line_number,
        "hashed_secret": secret.hash,
        "is_verified": secret.is_verified,
    })
}

/// Exits with 1 if there are new secrets, and 3 if the baseline had to be updated.
fn run_hook(args: &HookCli) -> Outcome {
    let (old, mut settings) = load_baseline(args.baseline.as_deref())?;
    args.tuning.apply(&mut settings)?;
    if args.tuning.list_all_plugins {
        settings.plugins.iter().for_each(|p| outln!("{}", p.name));
        return Ok(0);
    }
    if let Some(path) = &args.baseline {
        if unstaged_files().contains(path) {
            outln!("Your baseline file ({path}) is unstaged.\n`git add {path}` to fix this.");
            return Ok(1);
        }
    }

    let files: Vec<String> = args
        .filenames
        .iter()
        .filter(|f| std::path::Path::new(f).is_file())
        .map(|f| as_listed(f))
        .collect();
    let scanner = Scanner::new(&mut settings, ".")?;
    let found = scan_files(&scanner, &files, Mode::Normal, args.cores, args.verbose > 0)?;

    let new = match &old {
        Some(old) => found.minus(&old.secrets),
        None => found.clone(),
    };
    if args.sarif {
        print_sarif(&new);
    }
    if !new.is_empty() {
        if args.sarif {
            // Already printed.
        } else if args.json {
            outln!("{}", baseline::render(&new, &settings, false));
        } else {
            print_diagnostics(&new);
        }
        return Ok(1);
    }

    if let (Some(old), Some(path)) = (old, &args.baseline) {
        let mut updated = old.secrets.clone();
        let named: Vec<String> = args.filenames.iter().map(|f| as_listed(f)).collect();
        updated.trim(&found, &named);
        if updated != old.secrets || old.version != COMPAT_VERSION {
            save(path, &updated, &settings)?;
            outln!(
                "The baseline file was updated.\n\
                 Probably to keep line numbers of secrets up-to-date.\n\
                 Please `git add {path}`, thank you.\n"
            );
            return Ok(3);
        }
    }
    Ok(0)
}

/// Names are written with `\` in baselines made on Windows.
fn as_listed(filename: &str) -> String {
    if cfg!(windows) {
        local_separators(filename)
    } else {
        filename.to_string()
    }
}

fn unstaged_files() -> Vec<String> {
    Command::new("git")
        .args(["diff", "--name-only"])
        .output()
        .map_or(vec![], |o| String::from_utf8_lossy(&o.stdout).lines().map(String::from).collect())
}

fn print_diagnostics(secrets: &Secrets) {
    let bold = |s: &str| paint(s, Color::Bold);
    let error = "ERROR: Potential secrets about to be committed to git repo!";
    outln!("{}\n", paint(error, Color::Red));
    for s in secrets.iter() {
        outln!(
            "Secret Type: {}\nLocation:    {}:{}\n",
            bold(&s.secret_type),
            s.filename,
            s.line_number
        );
    }
    let team = std::env::var("DETECT_SECRETS_SECURITY_TEAM").unwrap_or("in #security".into());
    outln!(
        "Possible mitigations:\n  \
         - For information about putting your secrets in a safer place, please ask {team}\n  \
         - Mark false positives with an inline `{}` comment\n\n\
         If a secret has already been committed, visit\n\
         https://help.github.com/articles/removing-sensitive-data-from-a-repository",
        bold("pragma: allowlist secret")
    );
}
