//! Heuristics that discard false positives.

use crate::detectors::Detector;
use crate::gibberish::Gibberish;
use crate::pytext::{basename, extension, strip, with_python_spaces};
use crate::settings::{filter, Settings, GIBBERISH_LIMIT};
use aho_corasick::AhoCorasick;
use fancy_regex::Regex as UserRegex;
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::LazyLock;

pub struct Filters {
    non_text: bool,
    lock_file: bool,
    swagger: bool,
    baseline: Option<String>,
    allowlist: bool,
    indirect: bool,
    sequential: bool,
    uuid: bool,
    likely_id: bool,
    templated: bool,
    dollar: bool,
    not_alnum: bool,
    words: Option<AhoCorasick>,
    gibberish: Option<Gibberish>,
    exclude_files: Vec<UserRegex>,
    exclude_lines: Vec<UserRegex>,
    exclude_secrets: Vec<UserRegex>,
}

impl Filters {
    pub fn new(s: &Settings) -> Result<Filters, String> {
        let patterns = |path| s.filter(path).map_or(Ok(vec![]), compile_patterns);
        Ok(Filters {
            non_text: s.has(filter::NON_TEXT),
            lock_file: s.has(filter::LOCK_FILE),
            swagger: s.has(filter::SWAGGER),
            baseline: s
                .filter(filter::BASELINE_FILE)
                .and_then(|c| c.get("filename")?.as_str().map(String::from)),
            allowlist: s.has(filter::ALLOWLIST),
            indirect: s.has(filter::INDIRECT),
            sequential: s.has(filter::SEQUENTIAL),
            uuid: s.has(filter::UUID),
            likely_id: s.has(filter::LIKELY_ID),
            templated: s.has(filter::TEMPLATED),
            dollar: s.has(filter::DOLLAR),
            not_alnum: s.has(filter::NOT_ALNUM),
            words: s.filter(filter::WORDLIST).map(load_words).transpose()?,
            gibberish: s.filter(filter::GIBBERISH).map(load_gibberish).transpose()?,
            exclude_files: patterns(filter::EXCLUDE_FILE)?,
            exclude_lines: patterns(filter::EXCLUDE_LINE)?,
            exclude_secrets: patterns(filter::EXCLUDE_SECRET)?,
        })
    }

    pub fn skips_file(&self, filename: &str) -> bool {
        (self.non_text && IGNORED_EXTENSIONS.contains(&extension(filename)))
            || (self.lock_file && LOCK_FILES.contains(&basename(filename)))
            || (self.swagger && filename.contains("swagger"))
            || self.baseline.as_deref() == Some(basename(filename))
            || any_match(&self.exclude_files, filename)
    }

    /// `previous` is the line above, where an `allowlist nextline secret` pragma may sit.
    pub fn skips_line(&self, filename: &str, line: &str, previous: &str) -> bool {
        self.allows_line(filename, line, previous) || self.skips_line_content(line)
    }

    pub fn allows_line(&self, filename: &str, line: &str, previous: &str) -> bool {
        self.allowlist && is_allowlisted(filename, line, previous)
    }

    /// Like `skips_line`, ignoring pragmas.
    pub fn skips_line_content(&self, line: &str) -> bool {
        (self.indirect && is_indirect_reference(line)) || any_match(&self.exclude_lines, line)
    }

    pub fn skips_secret(&self, secret: &str, line: &str, detector: &Detector) -> bool {
        (self.not_alnum && !secret.bytes().any(|b| b.is_ascii_alphabetic()))
            || (self.dollar && secret.starts_with('$'))
            || (self.templated && is_templated(secret))
            || (self.sequential && is_sequential(secret))
            || (self.uuid && is_uuid(secret))
            || (self.likely_id && !detector.regex_based && is_likely_id(secret, line))
            || any_match(&self.exclude_secrets, secret)
            || self.words.as_ref().is_some_and(|w| w.is_match(&secret.to_lowercase()))
            // Private key headers are made of words.
            || (detector.name != "PrivateKeyDetector"
                && self.gibberish.as_ref().is_some_and(|g| g.is_words(secret)))
    }
}

/// User patterns are Python regexes, so they may use lookaround and backreferences.
pub fn compile_user_pattern(pattern: &str) -> Result<UserRegex, String> {
    UserRegex::new(pattern).map_err(|e| format!("invalid pattern {pattern:?}: {e}"))
}

fn load_words(config: &Map<String, Value>) -> Result<AhoCorasick, String> {
    let path = config.get("file_name").and_then(Value::as_str).ok_or("Invalid word list.")?;
    let shortest = config.get("min_length").and_then(Value::as_u64).unwrap_or(3) as usize;
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?.to_lowercase();
    let words = text.lines().map(strip).filter(|w| w.chars().count() >= shortest.max(1));
    AhoCorasick::new(words).map_err(|e| format!("{path}: {e}"))
}

fn load_gibberish(config: &Map<String, Value>) -> Result<Gibberish, String> {
    let model = config.get("model").and_then(Value::as_str);
    Gibberish::new(model, config.get("limit").and_then(Value::as_f64).unwrap_or(GIBBERISH_LIMIT))
}

fn compile_patterns(config: &Map<String, Value>) -> Result<Vec<UserRegex>, String> {
    match config.get("pattern") {
        Some(Value::Array(list)) => {
            list.iter().filter_map(Value::as_str).map(compile_user_pattern).collect()
        }
        Some(Value::String(s)) => Ok(vec![compile_user_pattern(s)?]),
        _ => Ok(vec![]),
    }
}

fn any_match(patterns: &[UserRegex], text: &str) -> bool {
    patterns.iter().any(|re| re.is_match(text).unwrap_or(false))
}

// ---------------------------------------------------------------------------
// Allowlist pragmas
// ---------------------------------------------------------------------------

/// Comment openers and closers. The first one is used alone for `.yaml` files.
const COMMENTS: [(&str, &str); 6] =
    [("#", ""), ("//", ""), (r"/\*", r" *\*/"), ("'", ""), ("--", ""), (r"<!--[# \t]*?", " *?-->")];

fn pragma(comment: (&str, &str), nextline: bool) -> Regex {
    let (start, end) = comment;
    let (anchor, word, next) =
        if nextline { ("^", "allowlist", "[ -]nextline") } else { ("", "(?:allow|white)list", "") };
    Regex::new(&format!(r"{anchor}[ \t]*{start} *pragma: ?{word}{next}[ -]secret.*?{end}[ \t]*$"))
        .unwrap()
}

pub fn is_allowlisted(filename: &str, line: &str, previous: &str) -> bool {
    static SAME_LINE: LazyLock<Vec<Regex>> =
        LazyLock::new(|| COMMENTS.iter().map(|&c| pragma(c, false)).collect());
    static NEXT_LINE: LazyLock<Vec<Regex>> =
        LazyLock::new(|| COMMENTS.iter().map(|&c| pragma(c, true)).collect());

    let n = if extension(filename) == ".yaml" { 1 } else { COMMENTS.len() };
    let matches = |res: &[Regex], text: &str| {
        text.contains("pragma:") && res[..n].iter().any(|re| re.is_match(text))
    };
    matches(&SAME_LINE, line) || matches(&NEXT_LINE, previous)
}

/// INI files also accept `;` comments. The INI parser drops comments, so it has to
/// carry these over by hand.
pub fn is_ini_nextline_pragma(line: &str) -> bool {
    static RES: LazyLock<[Regex; 2]> =
        LazyLock::new(|| [pragma(("#", ""), true), pragma((";", ""), true)]);
    line.contains("pragma:") && RES.iter().any(|re| re.is_match(line))
}

// ---------------------------------------------------------------------------
// Heuristics
// ---------------------------------------------------------------------------

/// Lines like `secret = get_secret_key()` or `secret = request.headers['apikey']`.
fn is_indirect_reference(line: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        let pattern = r"(?::=?|[!=]{1,3})\s*[\w.\-]+[\[(][^\x0B]*[\])]";
        Regex::new(&with_python_spaces(pattern)).unwrap()
    });
    (line.len() <= 1000 || line.chars().count() <= 1000) && RE.is_match(line)
}

fn is_sequential(secret: &str) -> bool {
    const SEQUENCES: [&str; 6] = [
        "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ+/",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "01234567890123456789",
        "0123456789ABCDEFABCDEF0123456789ABCDEFABCDEF",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ=/",
    ];
    if secret.len() > 72 {
        return false;
    }
    let upper = secret.to_uppercase();
    SEQUENCES.iter().any(|s| s.contains(&upper))
}

fn is_uuid(secret: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new("(?i)[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}").unwrap()
    });
    secret.len() >= 36 && RE.is_match(secret)
}

/// The text before the secret names an identifier, such as `user_id = `.
fn is_likely_id(secret: &str, line: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("(?i)(?:^(?:id|myid|userid)|_id)s?[^a-z0-9]").unwrap());
    line.find(secret).is_some_and(|i| RE.is_match(&line[..i]))
}

/// `{secret}`, `<secret>` or `${secret}`.
fn is_templated(secret: &str) -> bool {
    secret.is_empty()
        || secret == "$"
        || (secret.starts_with('{') && secret.ends_with('}'))
        || (secret.starts_with('<') && secret.ends_with('>'))
        || (secret.starts_with("${") && secret.ends_with('}'))
}

const IGNORED_EXTENSIONS: &[&str] = &[
    ".7z", ".bin", ".bmp", ".bz2", ".class", ".css", ".dmg", ".doc", ".eot", ".exe", ".gif", ".gz",
    ".ico", ".iml", ".ipr", ".iws", ".jar", ".jpg", ".jpeg", ".lock", ".map", ".mo", ".pdf",
    ".png", ".prefs", ".psd", ".rar", ".realm", ".s7z", ".sum", ".svg", ".tar", ".tif", ".tiff",
    ".ttf", ".webp", ".woff", ".xls", ".xlsx", ".zip",
];

const LOCK_FILES: &[&str] = &[
    "Brewfile.lock.json",
    "Cartfile.resolved",
    "composer.lock",
    "Gemfile.lock",
    "Package.resolved",
    "package-lock.json",
    "Podfile.lock",
    "yarn.lock",
    "Pipfile.lock",
    "poetry.lock",
    "Cargo.lock",
    "packages.lock.json",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pragmas() {
        for line in [
            "x = 'y'  # pragma: allowlist secret",
            "x = 'y'  // pragma: whitelist secret",
            "x /* pragma: allowlist secret */",
            "<a/> <!-- pragma: allowlist secret -->",
        ] {
            assert!(is_allowlisted("a.txt", line, ""), "{line}");
        }
        assert!(!is_allowlisted("a.yaml", "x: y // pragma: allowlist secret", ""));
        assert!(is_allowlisted("a.py", "x", "  # pragma: allowlist nextline secret"));
        assert!(!is_allowlisted("a.py", "x", "y # pragma: allowlist nextline secret"));
    }

    #[test]
    fn heuristics() {
        assert!(is_indirect_reference("secret = get_secret_key()"));
        assert!(!is_indirect_reference("secret = 'abc'"));
        assert!(is_sequential("abcdefg"));
        assert!(is_likely_id("deadbeef", "user_id = 'deadbeef'"));
        assert!(!is_likely_id("deadbeef", "token = 'deadbeef'"));
        assert!(is_templated("${x}") && !is_templated("x"));
    }
}
