//! The `audit` command: labelling, comparing and summarising baselines.

use crate::baseline::{self, Baseline, Secret, Secrets};
use crate::detectors::SPECS;
use crate::pytext::rstrip;
use crate::scan::{self, Scanner, Snippet};
use crate::terminal::{clear_screen, paint, Color};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::BufRead;
use std::path::Path;

const NO_LINE_NUMBERS: &str =
    "No line numbers found in baseline! Line numbers are needed for auditing secret \
     occurrences. Try recreating your baseline to fix this issue.";

type Outcome = Result<(), String>;

#[derive(Clone, Copy, PartialEq)]
enum Choice {
    Yes,
    No,
    Skip,
    Back,
    Quit,
}

/// Loads a baseline, minus the files that are gone.
fn load(path: &str) -> Result<(Baseline, Scanner), String> {
    let mut baseline = Baseline::load(path)?;
    baseline.settings.ignore_baseline(path);
    let scanner = Scanner::new(&mut baseline.settings, ".")?;
    baseline.secrets.0.retain(|file, _| Path::new(file).exists());
    Ok((baseline, scanner))
}

/// Asks about every secret that has no label yet. Progress is saved after each answer.
pub fn label(path: &str) -> Outcome {
    let (mut baseline, scanner) = load(path)?;
    let secrets: Vec<Secret> =
        baseline.secrets.iter().filter(|s| s.is_secret.is_none()).cloned().collect();
    if secrets.is_empty() {
        outln!("Nothing to audit!");
        return Ok(());
    }

    let mut finder = Finder::default();
    walk(secrets.len(), |i| {
        let secret = &secrets[i];
        if secret.line_number == 0 {
            return Err(NO_LINE_NUMBERS.into());
        }
        let found = show(&mut finder, &scanner, secret, i, secrets.len(), None);
        let choice = ask(found, i > 0);

        let label = match choice {
            Choice::Yes => Some(false),
            Choice::No => Some(true),
            // Skipping a secret after going back to it clears its label.
            Choice::Skip => None,
            Choice::Back | Choice::Quit => return Ok(choice),
        };
        let mut all = baseline.secrets.0.values_mut().flatten();
        let entry = all.find(|s| s.filename == secret.filename && s.is_same(secret));
        let entry = entry.expect("taken from this baseline");
        if entry.is_secret != label {
            entry.is_secret = label;
            let text = baseline::render(&baseline.secrets, &baseline.settings, false) + "\n";
            std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))?;
        }
        Ok(choice)
    })
}

/// Shows what one baseline has and the other doesn't.
pub fn compare(old: &str, new: &str) -> Outcome {
    if old == new {
        return Err("This is the same file!".into());
    }
    let ((old, old_scanner), (new, new_scanner)) = (load(old)?, load(new)?);
    let differences = differences(&old.secrets, &new.secrets)?;

    let mut finder = Finder::default();
    walk(differences.len(), |i| {
        let (secret, removed) = &differences[i];
        let (scanner, status) = if *removed {
            (&old_scanner, paint("REMOVED", Color::Red))
        } else {
            (&new_scanner, paint("ADDED", Color::LightGreen))
        };
        let header = format!("{}      >> {status} <<", paint("Status:", Color::Bold));
        show(&mut finder, scanner, secret, i, differences.len(), Some(&header));
        Ok(ask(false, i > 0))
    })
}

/// Secrets in only one of the baselines, and whether that's the old one.
fn differences(old: &Secrets, new: &Secrets) -> Result<Vec<(Secret, bool)>, String> {
    if old.iter().chain(new.iter()).any(|s| s.line_number == 0) {
        return Err(NO_LINE_NUMBERS.into());
    }
    // The type doesn't matter: it's the same secret, however it was detected.
    let key = |s: &Secret| (s.filename.clone(), s.line_number, s.hash.clone());
    let (old_keys, new_keys): (HashSet<_>, HashSet<_>) =
        (old.iter().map(key).collect(), new.iter().map(key).collect());
    let removed = old.iter().filter(|s| !new_keys.contains(&key(s))).map(|s| (s.clone(), true));
    let added = new.iter().filter(|s| !old_keys.contains(&key(s))).map(|s| (s.clone(), false));
    let mut all: Vec<_> = removed.chain(added).collect();
    all.sort_by_key(|(s, _)| key(s));
    Ok(all)
}

/// Steps through `count` items, back and forth as the user likes.
fn walk(count: usize, mut visit: impl FnMut(usize) -> Result<Choice, String>) -> Outcome {
    let mut i = 0;
    while i < count {
        match visit(i)? {
            Choice::Quit => {
                outln!("Quitting...");
                break;
            }
            Choice::Back => i -= 1,
            _ => i += 1,
        }
    }
    Ok(())
}

/// Prints a secret in context. Returns whether it's still there.
fn show(
    finder: &mut Finder,
    scanner: &Scanner,
    secret: &Secret,
    index: usize,
    total: usize,
    header: Option<&str>,
) -> bool {
    let found = finder.find(scanner, secret);
    let rule = "-".repeat(10);
    let purple = |s: &str| paint(s, Color::Purple);
    let bold = |s: &str| paint(s, Color::Bold);

    clear_screen();
    let (number, total) = (purple(&(index + 1).to_string()), purple(&total.to_string()));
    outln!("{} {number} {} {total}", bold("Secret:     "), bold("of"));
    outln!("{} {}", bold("Filename:   "), purple(&secret.filename));
    outln!("{} {}", bold("Secret Type:"), purple(&secret.secret_type));
    outln!("{rule}");
    if let Some(header) = header {
        outln!("{header}");
    }
    let Some((value, snippet)) = found else {
        outln!(
            "ERROR: Secret not found on line {}!\n\
             Try recreating your baseline to fix this issue.\n{rule}",
            secret.line_number
        );
        return false;
    };
    for (i, line) in snippet.lines.iter().enumerate() {
        let number = paint(&(snippet.start_line + i + 1).to_string(), Color::LightGreen);
        if i != snippet.target_index {
            outln!("{number}:{line}");
        } else if let Some(at) = find_ignoring_case(line, &value) {
            let end = at + value.len();
            let secret = paint(&line[at..end], Color::RedBackground);
            outln!("{number}:{}{secret}{}", &line[..at], &line[end..]);
        } else {
            // Escaped or spread over several lines in the file.
            outln!("{number}:{}\n  = {}", bold(line), paint(&value, Color::RedBackground));
        }
    }
    outln!("{rule}");
    true
}

/// INI keys are lowercased when parsed, and values may be part of one.
fn find_ignoring_case(line: &str, value: &str) -> Option<usize> {
    line.find(value).or_else(|| {
        let matches = |i: usize| line.get(i..i + value.len());
        let mut starts = line.char_indices().map(|(i, _)| i);
        starts.find(|&i| matches(i).is_some_and(|s| s.eq_ignore_ascii_case(value)))
    })
}

fn ask(can_label: bool, can_go_back: bool) -> Choice {
    let mut options = vec![("(s)kip", Choice::Skip)];
    if can_go_back {
        options.push(("(b)ack", Choice::Back));
    }
    options.push(("(q)uit", Choice::Quit));
    let question = if can_label {
        options.splice(0..0, [("(y)es", Choice::Yes), ("(n)o", Choice::No)]);
        "Should this string be committed to the repository?"
    } else {
        "What would you like to do?"
    };
    let names: Vec<&str> = options.iter().map(|(name, _)| *name).collect();
    loop {
        out!("{question} {}: ", names.join(", "));
        let mut answer = String::new();
        if !matches!(std::io::stdin().lock().read_line(&mut answer), Ok(1..)) {
            return Choice::Quit;
        }
        let Some(initial) = answer.trim().chars().next() else { continue };
        let initial = initial.to_ascii_lowercase();
        match options.iter().find(|(name, _)| name[1..].starts_with(initial)) {
            Some((_, choice)) => return *choice,
            None => outln!("Invalid input."),
        }
    }
}

/// A file as scanned: normally, as a last resort, and unchanged.
struct Lines {
    normal: Vec<String>,
    eager: Vec<String>,
    raw: Vec<String>,
}

/// Recovers plaintext secrets from the files they were found in.
#[derive(Default)]
struct Finder {
    files: HashMap<String, Option<Lines>>,
}

impl Finder {
    fn open(&mut self, filename: &str) -> Option<&Lines> {
        let load = || {
            let text = scan::read_text(filename).ok()??;
            let raw: Vec<String> = text.split_terminator('\n').map(|l| rstrip(l).into()).collect();
            Some(Lines {
                normal: scan::transform(filename, &text).unwrap_or_else(|| raw.clone()),
                eager: scan::transform_eagerly(filename, &text).unwrap_or_default(),
                raw,
            })
        };
        self.files.entry(filename.to_string()).or_insert_with(load).as_ref()
    }

    fn find(&mut self, scanner: &Scanner, secret: &Secret) -> Option<(String, Snippet)> {
        let file = self.open(&secret.filename)?;
        let index = secret.line_number - 1;
        let (_, value) = [&file.normal, &file.eager]
            .into_iter()
            .find_map(|lines| scanner.locate(secret, lines, Some(index)).pop())?;
        (index < file.raw.len()).then(|| (value, Snippet::new(&file.raw, index)))
    }
}

/// `--stats`: how often each plugin was right.
pub fn statistics(path: &str, as_json: bool) -> Outcome {
    let mut baseline = Baseline::load(path)?;
    // Only custom plugins know what they call their secrets.
    let scanner = Scanner::new(&mut baseline.settings, ".")?;
    let mut counts: Vec<(&str, [usize; 3])> = Vec::new();
    for secret in baseline.secrets.iter() {
        let built_in = || SPECS.iter().find(|s| s.secret_type == secret.secret_type);
        let name = scanner
            .plugin_of(&secret.secret_type)
            .or_else(|| built_in().map(|s| s.name))
            .unwrap_or(&secret.secret_type);
        let i = counts.iter().position(|(n, _)| *n == name).unwrap_or_else(|| {
            counts.push((name, [0; 3]));
            counts.len() - 1
        });
        counts[i].1[match secret.is_secret {
            Some(true) => 0,
            Some(false) => 1,
            None => 2,
        }] += 1;
    }

    let ratio = |a: usize, b: usize| (a as f64 / b as f64 * 1e4).round_ties_even() / 1e4;
    let mut output = Map::new();
    for (name, [real, wrong, unknown]) in counts {
        // Follows the original: with no false positives at all, precision is 0.
        let precision = if real > 0 && wrong > 0 { ratio(real, real + wrong) } else { 0.0 };
        let recall = if real + unknown > 0 { ratio(real, real + unknown) } else { 0.0 };
        if as_json {
            let raw = json!({"true-positives": real, "false-positives": wrong, "unknown": unknown});
            let score = json!({"precision": precision, "recall": recall});
            output.insert(name.into(), json!({"stats": {"raw": raw, "score": score}}));
        } else {
            outln!(
                "Plugin: {name}\nStatistics: True Positives: {real}, False Positives: {wrong}, \
                 Unknown: {unknown}, Precision: {precision:?}, Recall: {recall:?}\n"
            );
        }
    }
    if as_json {
        outln!("{}", baseline::to_ascii_json(&Value::Object(output), "  "));
    } else {
        outln!();
    }
    Ok(())
}

/// By `Entry::category`.
const CATEGORIES: [&str; 4] = ["", "VERIFIED_FALSE", "UNVERIFIED", "VERIFIED_TRUE"];

#[derive(Default)]
struct Entry {
    secret: String,
    lines: BTreeMap<usize, String>,
    types: Vec<String>,
    category: usize,
}

/// `--report`: every occurrence of every secret, in plaintext. Leaves out what's labelled a
/// false positive if `real` is true, and anything else if it's false.
pub fn report(path: &str, real: Option<bool>) -> Outcome {
    let mut baseline = Baseline::load(path)?;
    let scanner = Scanner::new(&mut baseline.settings, ".")?;

    let mut finder = Finder::default();
    let mut entries: Vec<((&str, &str), Entry)> = Vec::new();
    for secret in baseline.secrets.iter() {
        if real.is_some_and(|real| real == (secret.is_secret == Some(false))) {
            continue;
        }
        let Some(file) = finder.open(&secret.filename) else {
            eprintln!("warning: unable to open {}", secret.filename);
            continue;
        };
        let key = (secret.filename.as_str(), secret.hash.as_str());
        for lines in [&file.normal, &file.eager] {
            let found = scanner.locate(secret, lines, None);
            for (index, value) in &found {
                // Secrets are grouped by file, so the entry is near the end.
                let i = entries.iter().rposition(|(k, _)| *k == key).unwrap_or_else(|| {
                    entries.push((key, Entry { secret: value.clone(), ..Entry::default() }));
                    entries.len() - 1
                });
                let entry = &mut entries[i].1;
                entry.lines.insert(index + 1, lines[*index].clone());
                if !entry.types.contains(&secret.secret_type) {
                    entry.types.push(secret.secret_type.clone());
                }
                entry.category = entry.category.max(match secret.is_secret {
                    Some(false) => 1,
                    None => 2,
                    Some(true) => 3,
                });
            }
            if !found.is_empty() {
                break;
            }
        }
    }

    let results: Vec<Value> = entries
        .iter()
        .map(|((filename, _), entry)| {
            let lines: Map<String, Value> =
                entry.lines.iter().map(|(n, l)| (n.to_string(), json!(l))).collect();
            json!({
                "category": CATEGORIES[entry.category],
                "filename": filename,
                "lines": lines,
                "secrets": entry.secret,
                "types": entry.types,
            })
        })
        .collect();
    outln!("{}", baseline::to_ascii_json(&json!({"results": results}), "    "));
    Ok(())
}
