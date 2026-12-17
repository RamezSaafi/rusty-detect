//! Tells random strings from words, by how likely each letter is to follow the last.

use serde_json::Value;
use std::collections::HashMap;

/// Trained on RFCs. Comes with detect-secrets.
const DEFAULT_MODEL: &str = include_str!("rfc.model");

pub struct Gibberish {
    /// Negative log probability of a pair of characters. Also defines the character set.
    costs: HashMap<char, HashMap<char, f64>>,
    limit: f64,
}

impl Gibberish {
    /// `model` is a file made by `gibberish-detector`.
    pub fn new(model: Option<&str>, limit: f64) -> Result<Gibberish, String> {
        let text = match model {
            Some(path) => std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?,
            None => DEFAULT_MODEL.to_string(),
        };
        let costs = Self::parse(&text).ok_or("Invalid model.")?;
        Ok(Gibberish { costs, limit })
    }

    fn parse(text: &str) -> Option<HashMap<char, HashMap<char, f64>>> {
        let model: Value = serde_json::from_str(text).ok()?;
        let mut costs = HashMap::new();
        for (a, row) in model["counts"].as_object()? {
            let row = row.as_object()?;
            let total: f64 = row.values().filter_map(Value::as_f64).sum();
            let row = row
                .iter()
                .map(|(b, n)| Some((b.chars().next()?, -(n.as_f64()? / total).ln())))
                .collect::<Option<_>>()?;
            costs.insert(a.chars().next()?, row);
        }
        (!costs.is_empty()).then_some(costs)
    }

    pub fn is_words(&self, secret: &str) -> bool {
        // Hex strings have too few distinct characters to judge.
        if secret.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return false;
        }
        let lower = secret.to_lowercase();
        let chars: Vec<char> = lower.chars().filter(|c| self.costs.contains_key(c)).collect();
        let pairs = chars.windows(2).map(|w| self.costs[&w[0]].get(&w[1]).copied().unwrap_or(0.0));
        let average =
            if chars.len() < 2 { 0.0 } else { pairs.sum::<f64>() / (chars.len() - 1) as f64 };
        average <= self.limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_words_from_noise() {
        let g = Gibberish::new(None, 3.7).unwrap();
        assert!(g.is_words("correct-horse-battery-staple"));
        assert!(!g.is_words("xq7zkvwpjq9xzqk"));
        assert!(!g.is_words("deadbeef"));
    }
}
