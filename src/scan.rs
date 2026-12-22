//! Scans files and strings for secrets.

use crate::baseline::Secret;
use crate::detectors::{self, Detector, Rule, Syntax, SPECS};
use crate::filters::{is_allowlisted, Filters};
use crate::pytext::{rstrip, universal_newlines};
use crate::python::{Finding, Python};
use crate::settings::{filter, Settings};
use crate::verify::{Verdict, Verifier};
use crate::{ini, pytext, yaml};
use regex::bytes::{Regex as ByteRegex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use std::sync::Arc;

pub struct Scanner {
    /// Those with a hint come first.
    rules: Vec<Rule>,
    /// Tells which rules a line is relevant to. Same order as `rules`.
    hints: RegexSet,
    /// Matches any line worth a closer look. `None` if all of them are.
    candidates: Option<ByteRegex>,
    filters: Filters,
    python: Option<Python>,
    /// Custom plugins that have to run in Python, line by line.
    opaque: Vec<Arc<Detector>>,
    verifier: Verifier,
    /// Findings verified as less than this are dropped. `None` turns verification off.
    min_verdict: Option<Verdict>,
}

/// Which lines of a file to report on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    /// Only lines carrying an allowlist pragma, to double-check those exceptions.
    OnlyAllowlisted,
}

/// A line and the ones around it.
#[derive(Clone, Debug, Default)]
pub struct Snippet {
    pub lines: Vec<String>,
    /// How many lines come before the snippet.
    pub start_line: usize,
    /// Which of `lines` this is about.
    pub target_index: usize,
}

impl Snippet {
    const CONTEXT: usize = 5;

    pub fn new<S: AsRef<str>>(lines: &[S], index: usize) -> Snippet {
        let start_line = index.saturating_sub(Self::CONTEXT);
        let end = (index + Self::CONTEXT + 1).min(lines.len());
        Snippet {
            lines: lines[start_line..end].iter().map(|l| l.as_ref().to_string()).collect(),
            start_line,
            target_index: index - start_line,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "lines": self.lines, "start_line": self.start_line, "target_index": self.target_index,
        })
    }
}

impl Scanner {
    /// `scan_dir` is the directory file names are relative to.
    ///
    /// Custom plugins add their own settings to `settings`.
    pub fn new(settings: &mut Settings, scan_dir: &str) -> Result<Scanner, String> {
        const DFA_CACHE: usize = 64 << 20;
        let python = Python::start(settings, scan_dir)?;
        let mut rules: Vec<Rule> = Vec::new();
        let mut opaque = Vec::new();
        let mut descriptions = python.iter().flat_map(|p| &p.plugins).enumerate();
        for plugin in &mut settings.plugins {
            let Some(custom) = &mut plugin.custom else {
                rules.extend(detectors::compile(plugin));
                continue;
            };
            let (index, description) = descriptions.next().expect("one for each custom plugin");
            custom.extend(description.json.clone());
            let detector = Arc::new(Detector {
                name: plugin.name.clone(),
                secret_type: description.secret_type.clone(),
                regex_based: description.regex_based,
                custom: Some(index),
                verifies: description.verifies,
            });
            let patterns = description.patterns.as_ref();
            match patterns.and_then(|p| detectors::compile_custom(&detector, p)) {
                Some(compiled) => rules.extend(compiled),
                None => opaque.push(detector),
            }
        }
        rules.sort_by_key(|r| r.hint.is_none());

        let hints: Vec<&String> = rules.iter().filter_map(|r| r.hint.as_ref()).collect();
        let any = hints.iter().map(|h| format!("(?:{h})")).collect::<Vec<_>>().join("|");
        let candidates = RegexBuilder::new(&any)
            .size_limit(DFA_CACHE)
            .dfa_size_limit(DFA_CACHE)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Scanner {
            candidates: (hints.len() == rules.len()).then_some(candidates),
            hints: RegexSetBuilder::new(hints)
                .size_limit(DFA_CACHE)
                .dfa_size_limit(DFA_CACHE)
                .build()
                .map_err(|e| e.to_string())?,
            rules,
            filters: Filters::new(settings)?,
            python,
            opaque,
            verifier: Verifier::default(),
            min_verdict: settings.filter(filter::VERIFICATION).map(|c| {
                Verdict::from_level(c.get("min_level").and_then(Value::as_u64).unwrap_or(2))
            }),
        })
    }

    /// `Err` means the file couldn't be read. Binary files are skipped silently.
    pub fn scan_file(&self, filename: &str, mode: Mode) -> std::io::Result<Vec<Secret>> {
        if self.skips_file(filename) {
            return Ok(vec![]);
        }
        Ok(self.scan_bytes(filename, std::fs::read(filename)?, mode))
    }

    /// Whether a filter excludes the whole file.
    pub fn skips_file(&self, filename: &str) -> bool {
        self.filters.skips_file(filename)
            || self.python.as_ref().is_some_and(|p| p.skips_file(filename))
    }

    pub fn scan_bytes(&self, filename: &str, content: Vec<u8>, mode: Mode) -> Vec<Secret> {
        decode(content).map_or(vec![], |text| self.scan_text(filename, &text, mode))
    }

    pub fn scan_text(&self, filename: &str, text: &str, mode: Mode) -> Vec<Secret> {
        let syntax = Syntax::of(filename);
        let mut sink = Sink { scanner: self, filename, syntax, mode, found: vec![] };
        match transform(filename, text) {
            Some(lines) => sink.scan_lines(&lines),
            None => sink.scan_raw(text),
        }
        if sink.found.is_empty() && mode == Mode::Normal {
            if let Some(lines) = transform_eagerly(filename, text) {
                sink.scan_lines(&lines);
            }
        }
        sink.found
    }

    /// Reports each plugin's verdict on a single string, as `--string` prints it.
    pub fn scan_adhoc(&self, line: &str) -> String {
        const FILENAME: &str = "adhoc-string-scan";
        let detectors = self.rules.iter().map(|r| &r.detector).chain(&self.opaque);
        let mut verdicts: Vec<(&str, String)> =
            detectors.map(|d| (d.name.as_str(), "False".to_string())).collect();
        verdicts.sort();
        verdicts.dedup();
        let mut set = |detector: &Detector, verdict: String| {
            let entry = verdicts.iter_mut().find(|(n, _)| *n == detector.name);
            entry.expect("has every detector").1 = verdict;
        };
        let context = Snippet::new(&[line], 0);
        // `None` if it's filtered out.
        let check = |detector: &Detector, secret: &str| {
            if self.filters.skips_secret(secret, line, detector)
                || self.filters.allows_line(FILENAME, line, "")
                || self.python.as_ref().is_some_and(|p| {
                    let finding = finding(detector, FILENAME, line, secret);
                    p.skips_secret(&finding, &context, false, true)
                })
            {
                return None;
            }
            let Some(min) = self.min_verdict else { return Some("True") };
            let verdict = self.verify(detector, secret, &context);
            (verdict >= min).then_some(match verdict {
                _ if min == Verdict::Invalid => "True",
                Verdict::Valid => "True  (verified)",
                _ => "True  (unverified)",
            })
        };

        for rule in &self.rules {
            let Some(entropy) = rule.entropy() else {
                rule.find(line, Syntax::of(FILENAME), |s| {
                    if let Some(verdict) = check(&rule.detector, s) {
                        set(&rule.detector, verdict.into());
                    }
                });
                continue;
            };
            let candidates = entropy.candidates(line).into_iter();
            let best = candidates
                .filter(|s| check(&rule.detector, s).is_some())
                .map(|s| entropy.shannon(s))
                .max_by(f64::total_cmp);
            if let Some(e) = best {
                let e = (e * 1000.0).round() / 1000.0;
                let label = if e < entropy.limit { "False" } else { "True " };
                set(&rule.detector, format!("{label} ({e:?})"));
            }
        }
        self.run_opaque(FILENAME, &[line], true, |detector, _, secret| {
            if let Some(verdict) = check(detector, secret) {
                set(detector, verdict.into());
            }
        });
        let width = verdicts.iter().map(|(n, _)| n.len()).max().unwrap_or(0);
        let lines: Vec<String> = verdicts.iter().map(|(n, v)| format!("{n:width$}: {v}")).collect();
        lines.join("\n")
    }

    /// Finds the plaintext behind a baseline entry: line indexes and values.
    ///
    /// Filters don't apply. With `only`, looks at a single line, and more thoroughly.
    pub fn locate(
        &self,
        secret: &Secret,
        lines: &[String],
        only: Option<usize>,
    ) -> Vec<(usize, String)> {
        let mut found: Vec<(usize, String)> = Vec::new();
        let mut add = |index: usize, value: &str| {
            if hash(value) == secret.hash && !found.iter().any(|(i, _)| *i == index) {
                found.push((index, value.to_string()));
            }
        };
        let syntax = Syntax::of(&secret.filename);
        let range = only.map_or(0..lines.len(), |i| i.min(lines.len())..(i + 1).min(lines.len()));
        for rule in self.rules.iter().filter(|r| r.detector.secret_type == secret.secret_type) {
            for (i, line) in lines[range.clone()].iter().enumerate() {
                let i = range.start + i;
                match rule.entropy() {
                    Some(e) if only.is_some() => {
                        e.candidates(line).into_iter().for_each(|s| add(i, s))
                    }
                    _ => rule.find(line, syntax, |s| add(i, s)),
                }
            }
        }
        if self.opaque.iter().any(|d| d.secret_type == secret.secret_type) {
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            self.run_opaque(&secret.filename, &lines, only.is_some(), |detector, i, value| {
                if detector.secret_type == secret.secret_type && range.contains(&i) {
                    add(i, value);
                }
            });
        }
        found
    }

    /// The plugin that reports a type of secret.
    pub fn plugin_of(&self, secret_type: &str) -> Option<&str> {
        let mut detectors = self.rules.iter().map(|r| &r.detector).chain(&self.opaque);
        detectors.find(|d| d.secret_type == secret_type).map(|d| d.name.as_str())
    }

    fn run_opaque(
        &self,
        filename: &str,
        lines: &[&str],
        eager: bool,
        mut emit: impl FnMut(&Detector, usize, &str),
    ) {
        let Some(python) = self.python.as_ref().filter(|_| !self.opaque.is_empty()) else { return };
        let plugins: Vec<usize> = self.opaque.iter().filter_map(|d| d.custom).collect();
        for (plugin, line, secret) in python.scan(&plugins, filename, lines, eager) {
            if let Some(detector) = self.opaque.iter().find(|d| d.custom == Some(plugin)) {
                emit(detector, line, &secret);
            }
        }
    }

    fn verify(&self, detector: &Detector, secret: &str, context: &Snippet) -> Verdict {
        match (detector.custom, &self.python) {
            (Some(plugin), Some(python)) if detector.verifies => {
                Verdict::from_level(python.verify(plugin, secret, Some(context)))
            }
            (Some(_), _) => Verdict::Unknown,
            (None, _) => self.verifier.verify(&detector.name, secret, Some(context)),
        }
    }
}

fn finding<'a>(
    detector: &'a Detector,
    filename: &'a str,
    line: &'a str,
    secret: &'a str,
) -> Finding<'a> {
    Finding {
        filename,
        line,
        secret,
        plugin: detector.custom,
        name: &detector.name,
        secret_type: &detector.secret_type,
    }
}

/// `None` for binary files.
pub fn read_text(filename: &str) -> std::io::Result<Option<String>> {
    Ok(decode(std::fs::read(filename)?))
}

/// Reads UTF-8. On Windows, other text is taken for cp1252, its traditional encoding there.
fn decode(content: Vec<u8>) -> Option<String> {
    let text = match String::from_utf8(content) {
        Ok(text) => text,
        Err(e) if cfg!(windows) => decode_cp1252(e.as_bytes())?,
        Err(_) => return None,
    };
    Some(universal_newlines(text))
}

/// `None` for bytes that cp1252 doesn't define, and for control characters, which binary
/// files are full of.
fn decode_cp1252(content: &[u8]) -> Option<String> {
    /// 0x80 to 0x9f, with NUL for those undefined. The rest is the same as in Unicode.
    const SPECIAL: &str = "€\0‚ƒ„…†‡ˆ‰Š‹Œ\0Ž\0\0‘’“”•–—˜™š›œ\0žŸ";
    let decode = |&b: &u8| match b {
        b'\t'..=b'\r' => Some(b as char),
        0..=0x1f | 0x7f => None,
        0x80..=0x9f => SPECIAL.chars().nth(b as usize - 0x80).filter(|&c| c != '\0'),
        _ => Some(b as char),
    };
    content.iter().map(decode).collect()
}

/// INI files parse as INI, YAML as YAML, and everything else is scanned as is.
pub fn transform(filename: &str, text: &str) -> Option<Vec<String>> {
    let is_yaml = || matches!(pytext::extension(filename), ".yaml" | ".yml" | ".eyaml");
    let lines = ini::transform(text, false)
        .ok()
        .or_else(|| is_yaml().then(|| yaml::transform(text).ok()).flatten())?;
    (!lines.is_empty()).then_some(lines)
}

/// Last resort: files like `.env`, which are INI without a section header.
pub fn transform_eagerly(filename: &str, text: &str) -> Option<Vec<String>> {
    if !is_unknown_type(filename) {
        return None;
    }
    ini::transform(text, true).ok().filter(|lines| !lines.is_empty())
}

/// Extensions the original has no file type for.
fn is_unknown_type(filename: &str) -> bool {
    !matches!(
        pytext::extension(filename),
        ".cls"
            | ".example"
            | ".eyaml"
            | ".go"
            | ".java"
            | ".js"
            | ".m"
            | ".php"
            | ".py"
            | ".pyi"
            | ".swift"
            | ".tf"
            | ".yaml"
            | ".yml"
            | ".cs"
            | ".c"
            | ".cpp"
            | ".cnf"
            | ".conf"
            | ".cfg"
            | ".cf"
            | ".ini"
            | ".properties"
            | ".toml"
    )
}

/// Where a line is, to look at its neighbours if need be.
enum Place<'a> {
    Raw { text: &'a str, start: usize },
    Listed { lines: &'a [String], index: usize },
}

impl Place<'_> {
    fn previous(&self) -> &str {
        match self {
            Place::Raw { text, start } => {
                text[..*start].split_terminator('\n').next_back().unwrap_or("")
            }
            Place::Listed { lines, index } => index.checked_sub(1).map_or("", |i| &lines[i]),
        }
    }

    fn snippet(&self) -> Snippet {
        match self {
            Place::Raw { text, start } => {
                let index = memchr::memchr_iter(b'\n', &text.as_bytes()[..*start]).count();
                let first = index.saturating_sub(Snippet::CONTEXT);
                let wanted = index - first + Snippet::CONTEXT + 1;
                let lines: Vec<&str> =
                    text.split_inclusive('\n').skip(first).take(wanted).collect();
                Snippet { start_line: first, ..Snippet::new(&lines, index - first) }
            }
            Place::Listed { lines, index } => Snippet::new(lines, *index),
        }
    }
}

struct Sink<'a> {
    scanner: &'a Scanner,
    filename: &'a str,
    syntax: Syntax,
    mode: Mode,
    found: Vec<Secret>,
}

impl Sink<'_> {
    /// Jumps from candidate to candidate without splitting the file into lines.
    fn scan_raw(&mut self, text: &str) {
        let scanner = self.scanner;
        let bytes = text.as_bytes();
        let (mut at, mut line_number) = (0, 1);
        while at < bytes.len() {
            let start = match &scanner.candidates {
                None => at,
                Some(candidates) => {
                    let Some(m) = candidates.find_at(bytes, at) else { break };
                    // Hints start on the line they describe, but may run past its end.
                    memchr::memrchr(b'\n', &bytes[at..m.start()]).map_or(at, |i| at + i + 1)
                }
            };
            line_number += memchr::memchr_iter(b'\n', &bytes[at..start]).count();
            let end = memchr::memchr(b'\n', &bytes[start..]).map_or(bytes.len(), |i| start + i);
            self.scan_line(&text[start..end], &Place::Raw { text, start }, line_number);
            at = end + 1;
            line_number += 1;
        }

        if !scanner.opaque.is_empty() {
            // Plugins get to see line endings, as in the original.
            let lines: Vec<&str> = text.split_inclusive('\n').collect();
            scanner.run_opaque(self.filename, &lines, false, |detector, i, secret| {
                let place =
                    Place::Raw { text, start: lines[i].as_ptr() as usize - text.as_ptr() as usize };
                self.accept(detector, secret, rstrip(lines[i]), &place, i + 1, &mut None);
            });
        }
    }

    fn scan_lines(&mut self, lines: &[String]) {
        let scanner = self.scanner;
        for (index, line) in lines.iter().enumerate() {
            if scanner.candidates.as_ref().is_none_or(|c| c.is_match(line.as_bytes())) {
                self.scan_line(line, &Place::Listed { lines, index }, index + 1);
            }
        }
        if !scanner.opaque.is_empty() {
            let all: Vec<&str> = lines.iter().map(String::as_str).collect();
            scanner.run_opaque(self.filename, &all, false, |detector, index, secret| {
                let place = Place::Listed { lines, index };
                self.accept(detector, secret, rstrip(all[index]), &place, index + 1, &mut None);
            });
        }
    }

    fn scan_line(&mut self, line: &str, place: &Place, line_number: usize) {
        let line = rstrip(line);
        let scanner = self.scanner;
        let mut skip = None;
        let hinted = scanner.hints.matches(line.as_bytes());
        for i in hinted.iter().chain(scanner.hints.len()..scanner.rules.len()) {
            let rule = &scanner.rules[i];
            rule.find(line, self.syntax, |secret| {
                self.accept(&rule.detector, secret, line, place, line_number, &mut skip);
            });
        }
    }

    /// Records a match unless a filter objects. `skip` remembers whether the line as a whole
    /// is filtered out, which is worked out only once something is found on it.
    fn accept(
        &mut self,
        detector: &Detector,
        text: &str,
        line: &str,
        place: &Place,
        line_number: usize,
        skip: &mut Option<bool>,
    ) {
        let Sink { scanner, filename, mode, .. } = *self;
        let filters = &scanner.filters;
        if filters.skips_secret(text, line, detector)
            || *skip.get_or_insert_with(|| match mode {
                Mode::Normal => filters.skips_line(filename, line, place.previous()),
                Mode::OnlyAllowlisted => {
                    !is_allowlisted(filename, line, place.previous())
                        || filters.skips_line_content(line)
                }
            })
        {
            return;
        }
        let normal = mode == Mode::Normal;
        if let Some(python) = &scanner.python {
            let finding = finding(detector, filename, line, text);
            if python.skips_secret(&finding, &place.snippet(), true, normal) {
                return;
            }
        }
        let mut secret = Secret::new(&detector.secret_type, filename, hash(text), line_number);
        if self.found.iter().any(|s| s.is_same(&secret)) {
            return;
        }
        if let Some(min) = scanner.min_verdict {
            let verdict = scanner.verify(detector, text, &place.snippet());
            if normal && verdict < min {
                return;
            }
            secret.is_verified = verdict == Verdict::Valid;
        }
        self.found.push(secret);
    }
}

pub fn hash(secret: &str) -> String {
    Sha1::digest(secret.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn plugin_names() -> Vec<&'static str> {
    SPECS.iter().map(|s| s.name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline() -> Settings {
        let mut settings = Settings::default();
        settings.disable_filter(filter::VERIFICATION);
        settings
    }

    fn scan(name: &str, text: &str) -> Vec<(String, usize)> {
        Scanner::new(&mut offline(), ".")
            .unwrap()
            .scan_text(name, text, Mode::Normal)
            .into_iter()
            .map(|s| (s.secret_type, s.line_number))
            .collect()
    }

    #[test]
    fn finds_line_numbers() {
        let text = "a\nb\npassword = 'hunter2'\nc\nsecret = 'hunter3'\n";
        let want = [("Secret Keyword".to_string(), 3), ("Secret Keyword".to_string(), 5)];
        assert_eq!(scan("a.py", text), want);
    }

    #[test]
    fn same_secret_is_reported_once() {
        assert_eq!(scan("a.py", "password = 'hunter2'\npassword = 'hunter2'\n").len(), 1);
    }

    #[test]
    fn env_files() {
        assert_eq!(scan(".env", "A=1\nDB_PASSWORD=hunter2\n"), [("Secret Keyword".to_string(), 2)]);
    }

    #[test]
    fn pragmas_are_honoured() {
        assert!(scan("a.py", "password = 'hunter2'  # pragma: allowlist secret\n").is_empty());
        assert!(
            scan("a.py", "# pragma: allowlist nextline secret\npassword = 'hunter2'\n").is_empty()
        );
        assert!(
            scan("a.ini", "[a]\n; pragma: allowlist nextline secret\npassword = hunter2\n").len()
                == 1
        );
    }

    #[test]
    fn spaces_as_python_sees_them() {
        assert_eq!(scan("a.js", "password\x1c = \x1f'AbC123xyz987'\n").len(), 1);
    }

    #[test]
    fn text_that_is_not_utf8() {
        let text = |bytes: &[u8]| decode_cp1252(bytes);
        assert_eq!(text(b"caf\xe9\r\n\x80 \x9f").as_deref(), Some("café\r\n€ Ÿ"));
        assert_eq!(text(b"\x81"), None);
        assert_eq!(text(b"PK\x03\x04\xe9"), None);
        assert_eq!(text(b"\xff\xfea\0"), None);

        assert_eq!(decode("café".into()).as_deref(), Some("café"));
        let want = cfg!(windows).then_some("café\n");
        assert_eq!(decode(b"caf\xe9\r\n".to_vec()).as_deref(), want);
    }

    #[test]
    fn yaml_merging_text() {
        let found = scan("a.yml", "- <<: 'AKIAIOSFODNN7EXAMPL2'\n  b: 1\n");
        assert_eq!(found.len(), 1);
    }
}
