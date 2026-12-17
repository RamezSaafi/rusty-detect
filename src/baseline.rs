//! Baseline files, and the set of secrets they hold.

use crate::python::Python;
use crate::settings::{filter, Settings};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// The detect-secrets version whose baseline format and behaviour this matches.
pub const COMPAT_VERSION: &str = "1.5.0";

#[derive(Clone, Debug, PartialEq)]
pub struct Secret {
    pub secret_type: String,
    pub filename: String,
    /// SHA-1 of the secret. Plaintext is never stored.
    pub hash: String,
    /// 0 if unknown, as in slim baselines.
    pub line_number: usize,
    pub is_verified: bool,
    /// The verdict of a manual audit.
    pub is_secret: Option<bool>,
}

impl Secret {
    pub fn new(secret_type: &str, filename: &str, hash: String, line_number: usize) -> Secret {
        Secret {
            secret_type: secret_type.into(),
            filename: filename.into(),
            hash,
            line_number,
            is_verified: false,
            is_secret: None,
        }
    }

    /// Identity within a file. Line numbers don't count, since lines move around.
    pub fn is_same(&self, other: &Secret) -> bool {
        self.hash == other.hash && self.secret_type == other.secret_type
    }
}

/// Secrets by file name.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Secrets(pub BTreeMap<String, Vec<Secret>>);

impl Secrets {
    pub fn insert(&mut self, filename: String, mut secrets: Vec<Secret>) {
        if secrets.is_empty() {
            return;
        }
        secrets.sort_by(|a, b| {
            (a.line_number, &a.hash, &a.secret_type).cmp(&(b.line_number, &b.hash, &b.secret_type))
        });
        self.0.insert(filename, secrets);
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Secret> {
        self.0.values().flatten()
    }

    fn get(&self, filename: &str, secret: &Secret) -> Option<&Secret> {
        self.0.get(filename)?.iter().find(|s| s.is_same(secret))
    }

    /// Secrets that aren't in `known`.
    pub fn minus(&self, known: &Secrets) -> Secrets {
        let mut out = Secrets::default();
        for (file, secrets) in &self.0 {
            let new = secrets.iter().filter(|s| known.get(file, s).is_none()).cloned().collect();
            out.insert(file.clone(), new);
        }
        out
    }

    /// Carries audit verdicts over from a previous baseline.
    pub fn merge_labels(&mut self, old: &Secrets) {
        for (file, secrets) in &mut self.0 {
            for s in secrets {
                if let Some(o) = old.get(file, s) {
                    s.is_secret = s.is_secret.or(o.is_secret);
                    s.is_verified |= o.is_verified;
                }
            }
        }
    }

    /// Drops secrets that are gone from the scanned files, and refreshes line numbers.
    pub fn trim(&mut self, scanned: &Secrets, files: &[String]) {
        for (file, secrets) in std::mem::take(&mut self.0) {
            if !files.contains(&file) {
                self.0.insert(file, secrets);
                continue;
            }
            let kept = secrets
                .into_iter()
                .filter_map(|mut s| {
                    let current = scanned.get(&file, &s)?;
                    if s.line_number != 0 {
                        s.line_number = current.line_number;
                    }
                    Some(s)
                })
                .collect();
            self.insert(file, kept);
        }
    }

    fn to_json(&self, slim: bool) -> Value {
        let mut out = Map::new();
        for (file, secrets) in &self.0 {
            let list = secrets
                .iter()
                .map(|s| {
                    let mut m = Map::new();
                    m.insert("type".into(), json!(s.secret_type));
                    m.insert("filename".into(), json!(s.filename));
                    m.insert("hashed_secret".into(), json!(s.hash));
                    m.insert("is_verified".into(), json!(s.is_verified));
                    if s.line_number != 0 && !slim {
                        m.insert("line_number".into(), json!(s.line_number));
                    }
                    if let Some(v) = s.is_secret {
                        m.insert("is_secret".into(), json!(v));
                    }
                    Value::Object(m)
                })
                .collect();
            out.insert(file.clone(), Value::Array(list));
        }
        Value::Object(out)
    }
}

pub struct Baseline {
    pub version: String,
    pub settings: Settings,
    pub secrets: Secrets,
}

impl Baseline {
    pub fn load(path: &str) -> Result<Baseline, String> {
        let bytes = std::fs::read(path).map_err(|_| "Unable to read baseline.")?;
        let text = decode(&bytes).ok_or("Unable to read baseline.")?;
        let root: Value = serde_json::from_str(&text).map_err(|_| "Unable to read baseline.")?;
        Self::parse(&root).ok_or("Invalid baseline.")?
    }

    /// `None` if the structure is wrong.
    fn parse(root: &Value) -> Option<Result<Baseline, String>> {
        let mut root = root.as_object()?.clone();
        let version = root.get("version")?.as_str()?.to_string();
        if let Err(e) = upgrade(&mut root, &version)? {
            return Some(Err(e));
        }
        let settings = match Settings::from_baseline(&root) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };

        let mut secrets = Secrets::default();
        for (file, list) in root.get("results")?.as_object()? {
            let file = local_separators(file);
            let mut parsed = Vec::new();
            for s in list.as_array()? {
                parsed.push(Secret {
                    secret_type: s.get("type")?.as_str()?.into(),
                    filename: file.clone(),
                    hash: s.get("hashed_secret")?.as_str()?.into(),
                    line_number: s["line_number"].as_u64().unwrap_or(0) as usize,
                    is_verified: s["is_verified"].as_bool().unwrap_or(false),
                    is_secret: s["is_secret"].as_bool(),
                });
            }
            secrets.insert(file, parsed);
        }
        Some(Ok(Baseline { version, settings, secrets }))
    }
}

/// Windows PowerShell saves what `>` redirects as UTF-16, or as UTF-8 with a byte order mark.
fn decode(bytes: &[u8]) -> Option<String> {
    let utf16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> =
            bytes.chunks(2).map(|c| Some(unit(c.try_into().ok()?))).collect::<Option<_>>()?;
        String::from_utf16(&units).ok()
    };
    match bytes {
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8(rest.to_vec()).ok(),
        _ => String::from_utf8(bytes.to_vec()).ok(),
    }
}

/// Brings settings written by older versions up to date. `None` if they make no sense.
fn upgrade(root: &mut Map<String, Value>, version: &str) -> Option<Result<(), String>> {
    let mut numbers = version.split('.').map(|n| n.parse::<u32>().unwrap_or(0));
    let version = (numbers.next()?, numbers.next().unwrap_or(0));

    if version < (1, 0) {
        // Filters were not configurable yet, apart from these.
        let mut filters: Vec<Value> = [
            filter::ALLOWLIST,
            filter::SEQUENTIAL,
            filter::UUID,
            filter::LIKELY_ID,
            filter::TEMPLATED,
            filter::DOLLAR,
            filter::INDIRECT,
        ]
        .iter()
        .map(|path| json!({"path": path}))
        .collect();
        filters.push(json!({"path": filter::VERIFICATION, "min_level": 2}));

        let exclude = root.shift_remove("exclude").unwrap_or_default();
        // Before 0.12, there was a single pattern.
        let files = root.shift_remove("exclude_regex").unwrap_or_else(|| exclude["files"].clone());
        for (path, pattern) in
            [(filter::EXCLUDE_FILE, &files), (filter::EXCLUDE_LINE, &exclude["lines"])]
        {
            if pattern.as_str().is_some_and(|p| !p.is_empty()) {
                filters.push(json!({"path": path, "pattern": [pattern]}));
            }
        }
        let words = root.shift_remove("word_list").unwrap_or_default();
        if let Some(file) = words["file"].as_str() {
            filters.push(json!({"path": filter::WORDLIST, "min_length": 3, "file_name": file}));
        }
        root.insert("filters_used".into(), Value::Array(filters));

        let custom = root.shift_remove("custom_plugin_paths").unwrap_or_default();
        let plugins = root.get_mut("plugins_used")?.as_array_mut()?;
        for plugin in plugins.iter_mut() {
            let plugin = plugin.as_object_mut()?;
            for old in ["base64_limit", "hex_limit"] {
                if let Some(limit) = plugin.shift_remove(old) {
                    plugin.insert("limit".into(), limit);
                }
            }
        }
        for path in custom.as_array().into_iter().flatten() {
            let path = path.as_str()?;
            match custom_plugins(path) {
                Ok(found) => plugins.extend(found),
                Err(e) => return Some(Err(e)),
            }
        }
    }
    if version < (1, 1) {
        for path in [filter::LOCK_FILE, filter::NOT_ALNUM, filter::SWAGGER] {
            root.get_mut("filters_used")?.as_array_mut()?.push(json!({"path": path}));
        }
    }
    Some(Ok(()))
}

/// The `plugins_used` entries for a file of custom plugins.
pub fn custom_plugins(path: &str) -> Result<Vec<Value>, String> {
    let absolute = std::path::absolute(path).map_err(|e| format!("{path}: {e}"))?;
    let names = Python::classes(path).map_err(|e| format!("{path}: {e}"))?;
    if names.is_empty() {
        return Err(format!("{path} doesn't define any plugins"));
    }
    let uri = format!("file://{}", absolute.display());
    Ok(names.iter().map(|name| json!({"name": name, "path": uri})).collect())
}

/// Renders a baseline the way the original does, down to key order and escaping.
pub fn render(secrets: &Secrets, settings: &Settings, slim: bool) -> String {
    let (plugins, filters) = settings.to_json();
    let mut root = Map::new();
    root.insert("version".into(), json!(COMPAT_VERSION));
    root.insert("plugins_used".into(), plugins);
    root.insert("filters_used".into(), filters);
    root.insert("results".into(), secrets.to_json(slim));
    if !slim {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        root.insert("generated_at".into(), json!(utc_timestamp(now)));
    }
    to_ascii_json(&Value::Object(root), "  ")
}

/// Formats like Python's `json.dumps`.
pub fn to_ascii_json(value: &Value, indent: &str) -> String {
    let mut out = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes());
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, formatter);
    value.serialize(&mut serializer).expect("writing to memory doesn't fail");
    escape_non_ascii(&String::from_utf8(out).expect("JSON is text"))
}

/// Python's `json.dumps` writes ASCII only.
fn escape_non_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\n' || (' '..='~').contains(&c) {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// `secs` is a Unix time.
pub fn utc_timestamp(secs: u64) -> String {
    let (days, rest) = (secs / 86400, secs % 86400);
    // Civil date from a day count, with years starting in March so leap days come last.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let (h, m, s) = (rest / 3600, rest / 60 % 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

/// `\` on Windows, `/` everywhere else.
pub fn local_separators(path: &str) -> String {
    if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path.replace('\\', "/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        let at = utc_timestamp;
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_735_689_599), "2024-12-31T23:59:59Z");
    }

    #[test]
    fn decodes_powershell_output() {
        let text = Some("{é}".to_string());
        assert_eq!(decode("{é}".as_bytes()), text);
        assert_eq!(decode(b"\xef\xbb\xbf{\xc3\xa9}"), text);
        assert_eq!(decode(b"\xff\xfe{\0\xe9\0}\0"), text);
        assert_eq!(decode(b"\xfe\xff\0{\0\xe9\0}"), text);
        assert_eq!(decode(b"\xff\xfe{\0}"), None);
        assert_eq!(decode(b"\xff{}"), None);
    }

    #[test]
    fn escapes_like_python() {
        assert_eq!(escape_non_ascii("é😀"), "\\u00e9\\ud83d\\ude00");
    }

    #[test]
    fn trim_updates_and_drops() {
        let s = |h: &str, line| Secret::new("T", "a", h.into(), line);
        let mut base = Secrets::default();
        base.insert("a".into(), vec![s("1", 1), s("2", 2)]);
        base.insert("b".into(), vec![s("3", 3)]);
        let mut scanned = Secrets::default();
        scanned.insert("a".into(), vec![s("1", 9)]);
        base.trim(&scanned, &["a".into()]);
        assert_eq!(base.0["a"], [s("1", 9)]);
        assert!(base.0.contains_key("b"));
    }
}
