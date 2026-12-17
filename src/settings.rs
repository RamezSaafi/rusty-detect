//! Which detectors and filters are active, and how baselines spell them.

use crate::detectors::{self, BASE64, HEX, KEYWORD, SPECS};
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};

#[derive(Clone, Debug, PartialEq)]
pub struct Plugin {
    pub name: String,
    /// Entropy detectors only.
    pub limit: Option<f64>,
    /// Keyword detector only.
    pub keyword_exclude: String,
    /// Set if it's defined in a Python file.
    pub custom: Option<Custom>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Custom {
    /// Its baseline entry, `path` included.
    config: Map<String, Value>,
}

impl Custom {
    pub fn file(&self) -> &str {
        let path = self.config["path"].as_str().unwrap_or_default();
        path.strip_prefix("file://").unwrap_or(path)
    }

    /// What to construct the plugin with.
    pub fn arguments(&self) -> Map<String, Value> {
        let mut arguments = self.config.clone();
        arguments.retain(|k, _| k != "name" && k != "path");
        arguments
    }

    /// Adds what the plugin itself wants in baselines.
    pub fn extend(&mut self, json: Map<String, Value>) {
        self.config.extend(json);
    }
}

impl Plugin {
    pub fn default_for(name: &str) -> Option<Plugin> {
        detectors::spec(name).map(|s| Plugin {
            name: s.name.to_string(),
            limit: match s.name {
                BASE64 => Some(4.5),
                HEX => Some(3.0),
                _ => None,
            },
            keyword_exclude: String::new(),
            custom: None,
        })
    }

    /// Reads an entry of `plugins_used`.
    pub fn from_json(entry: &Value) -> Result<Plugin, String> {
        let name = entry["name"].as_str().ok_or("Invalid baseline.")?;
        if entry["path"].is_string() {
            let config = entry.as_object().cloned().unwrap_or_default();
            let custom = Some(Custom { config });
            let keyword_exclude = String::new();
            return Ok(Plugin { name: name.into(), limit: None, keyword_exclude, custom });
        }
        let mut plugin =
            Plugin::default_for(name).ok_or_else(|| format!("no such plugin: {name}"))?;
        if let (Some(limit), Some(l)) = (&mut plugin.limit, entry["limit"].as_f64()) {
            *limit = l;
        }
        if let Some(exclude) = entry["keyword_exclude"].as_str() {
            plugin.keyword_exclude = exclude.to_string();
        }
        Ok(plugin)
    }

    fn to_json(&self) -> Value {
        if let Some(custom) = &self.custom {
            return Value::Object(custom.config.clone());
        }
        let mut m = Map::new();
        m.insert("name".into(), json!(self.name));
        if let Some(limit) = self.limit {
            m.insert("limit".into(), json!(limit));
        }
        if self.name == KEYWORD {
            m.insert("keyword_exclude".into(), json!(self.keyword_exclude));
        }
        Value::Object(m)
    }
}

pub mod filter {
    pub const INVALID_FILE: &str = "detect_secrets.filters.common.is_invalid_file";
    pub const BASELINE_FILE: &str = "detect_secrets.filters.common.is_baseline_file";
    pub const VERIFICATION: &str =
        "detect_secrets.filters.common.is_ignored_due_to_verification_policies";
    pub const NON_TEXT: &str = "detect_secrets.filters.heuristic.is_non_text_file";
    pub const ALLOWLIST: &str = "detect_secrets.filters.allowlist.is_line_allowlisted";
    pub const SEQUENTIAL: &str = "detect_secrets.filters.heuristic.is_sequential_string";
    pub const UUID: &str = "detect_secrets.filters.heuristic.is_potential_uuid";
    pub const LIKELY_ID: &str = "detect_secrets.filters.heuristic.is_likely_id_string";
    pub const TEMPLATED: &str = "detect_secrets.filters.heuristic.is_templated_secret";
    pub const DOLLAR: &str = "detect_secrets.filters.heuristic.is_prefixed_with_dollar_sign";
    pub const INDIRECT: &str = "detect_secrets.filters.heuristic.is_indirect_reference";
    pub const LOCK_FILE: &str = "detect_secrets.filters.heuristic.is_lock_file";
    pub const NOT_ALNUM: &str = "detect_secrets.filters.heuristic.is_not_alphanumeric_string";
    pub const SWAGGER: &str = "detect_secrets.filters.heuristic.is_swagger_file";
    pub const WORDLIST: &str = "detect_secrets.filters.wordlist.should_exclude_secret";
    pub const GIBBERISH: &str = "detect_secrets.filters.gibberish.should_exclude_secret";
    pub const EXCLUDE_LINE: &str = "detect_secrets.filters.regex.should_exclude_line";
    pub const EXCLUDE_FILE: &str = "detect_secrets.filters.regex.should_exclude_file";
    pub const EXCLUDE_SECRET: &str = "detect_secrets.filters.regex.should_exclude_secret";

    /// Always on unless explicitly disabled, and never written to baselines.
    pub const IMPLICIT: [&str; 2] = [INVALID_FILE, NON_TEXT];
    pub const DEFAULT: [&str; 10] = [
        ALLOWLIST, SEQUENTIAL, UUID, LIKELY_ID, TEMPLATED, DOLLAR, INDIRECT, LOCK_FILE, NOT_ALNUM,
        SWAGGER,
    ];
    /// Filters that only exist with extra configuration.
    pub const CONFIGURED: [&str; 7] = [
        BASELINE_FILE,
        VERIFICATION,
        EXCLUDE_LINE,
        EXCLUDE_FILE,
        EXCLUDE_SECRET,
        WORDLIST,
        GIBBERISH,
    ];
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub plugins: Vec<Plugin>,
    /// Import path to configuration.
    pub filters: Vec<(String, Map<String, Value>)>,
}

impl Default for Settings {
    fn default() -> Self {
        let filters = filter::IMPLICIT
            .iter()
            .chain(&filter::DEFAULT)
            .map(|f| (f.to_string(), Map::new()))
            .collect();
        Settings { plugins: all_plugins(), filters }
    }
}

pub const GIBBERISH_LIMIT: f64 = 3.7;

/// Configures the filter that ignores secrets containing a word from a list.
pub fn word_list(path: &str, min_length: u64) -> Result<Map<String, Value>, String> {
    Ok(Map::from_iter([
        ("min_length".to_string(), json!(min_length)),
        ("file_name".to_string(), json!(path)),
        ("file_hash".to_string(), json!(hash_file(path)?)),
    ]))
}

/// Configures the filter that ignores secrets which read like words.
pub fn gibberish(model: Option<&str>, limit: f64) -> Result<Map<String, Value>, String> {
    let mut config = Map::from_iter([("limit".to_string(), json!(limit))]);
    if let Some(path) = model {
        config.insert("model".into(), json!(path));
        config.insert("file_hash".into(), json!(hash_file(path)?));
    }
    Ok(config)
}

/// Shows in the baseline when a file that affects its results has changed.
fn hash_file(path: &str) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(Sha1::digest(bytes).iter().map(|b| format!("{b:02x}")).collect())
}

pub fn all_plugins() -> Vec<Plugin> {
    SPECS.iter().filter_map(|s| Plugin::default_for(s.name)).collect()
}

impl Settings {
    /// Reads `plugins_used` and `filters_used`.
    pub fn from_baseline(baseline: &Map<String, Value>) -> Result<Settings, String> {
        let mut settings = Settings::default();

        if let Some(list) = baseline.get("plugins_used") {
            settings.plugins.clear();
            for entry in list.as_array().ok_or("Invalid baseline.")? {
                settings.add_plugin(Plugin::from_json(entry)?);
            }
        }

        if let Some(list) = baseline.get("filters_used") {
            settings.filters =
                filter::IMPLICIT.iter().map(|f| (f.to_string(), Map::new())).collect();
            for entry in list.as_array().ok_or("Invalid baseline.")? {
                let path = entry["path"].as_str().ok_or("Invalid baseline.")?;
                let mut config = entry.as_object().cloned().unwrap_or_default();
                config.shift_remove("path");
                if path == filter::WORDLIST {
                    let file = entry["file_name"].as_str().ok_or("Invalid baseline.")?;
                    config = word_list(file, entry["min_length"].as_u64().unwrap_or(3))?;
                } else if path == filter::GIBBERISH {
                    let limit = entry["limit"].as_f64().unwrap_or(GIBBERISH_LIMIT);
                    config = gibberish(entry["model"].as_str(), limit)?;
                }
                settings.set_filter(path, config);
            }
        }
        Ok(settings)
    }

    /// Baselines look full of secrets, so they're never scanned themselves.
    pub fn ignore_baseline(&mut self, path: &str) {
        self.set_filter(
            filter::BASELINE_FILE,
            Map::from_iter([("filename".to_string(), json!(path))]),
        );
    }

    pub fn add_plugin(&mut self, plugin: Plugin) {
        self.plugins.retain(|p| p.name != plugin.name);
        self.plugins.push(plugin);
    }

    /// Filters that aren't part of this program.
    pub fn custom_filters(&self) -> Vec<&str> {
        self.filters.iter().map(|(p, _)| p.as_str()).filter(|p| !is_known_filter(p)).collect()
    }

    pub fn set_filter(&mut self, path: &str, config: Map<String, Value>) {
        self.filters.retain(|(p, _)| p != path);
        self.filters.push((path.to_string(), config));
    }

    pub fn disable_filter(&mut self, path: &str) -> bool {
        let before = self.filters.len();
        self.filters.retain(|(p, _)| p != path);
        self.filters.len() != before
    }

    pub fn filter(&self, path: &str) -> Option<&Map<String, Value>> {
        self.filters.iter().find(|(p, _)| p == path).map(|(_, c)| c)
    }

    pub fn has(&self, path: &str) -> bool {
        self.filter(path).is_some()
    }

    pub fn plugin_mut(&mut self, name: &str) -> Option<&mut Plugin> {
        self.plugins.iter_mut().find(|p| p.name == name)
    }

    /// The `plugins_used` and `filters_used` sections.
    pub fn to_json(&self) -> (Value, Value) {
        let mut plugins = self.plugins.clone();
        plugins.sort_by_key(|p| p.name.to_lowercase());

        let mut filters: Vec<_> =
            self.filters.iter().filter(|(p, _)| !filter::IMPLICIT.contains(&p.as_str())).collect();
        filters.sort_by_key(|(p, _)| p.to_lowercase());
        let filters = filters
            .into_iter()
            .map(|(path, config)| {
                let mut m = Map::new();
                m.insert("path".into(), json!(path));
                m.extend(config.clone());
                Value::Object(m)
            })
            .collect();

        (plugins.iter().map(Plugin::to_json).collect(), filters)
    }
}

fn is_known_filter(path: &str) -> bool {
    filter::IMPLICIT.contains(&path)
        || filter::DEFAULT.contains(&path)
        || filter::CONFIGURED.contains(&path)
}
