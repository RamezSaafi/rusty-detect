//! SARIF 2.1.0, the format code scanning tools such as GitHub's take results in.

use crate::baseline::Secret;
use crate::history::Commit;
use serde_json::{json, Value};

pub fn render<'a>(secrets: impl Iterator<Item = (&'a Secret, Option<&'a Commit>)>) -> Value {
    let mut rules: Vec<&str> = Vec::new();
    let mut results = Vec::new();
    for (secret, commit) in secrets {
        let known = rules.iter().position(|r| *r == secret.secret_type);
        let rule = known.unwrap_or_else(|| {
            rules.push(&secret.secret_type);
            rules.len() - 1
        });
        let mut message = format!("Possible secret: {}", secret.secret_type);
        if secret.is_verified {
            message += ", confirmed to work";
        }
        if let Some(c) = commit {
            message += &format!(", since commit {}", c.id);
        }
        results.push(json!({
            "ruleId": rule_id(&secret.secret_type),
            "ruleIndex": rule,
            "level": if secret.is_verified { "error" } else { "warning" },
            "message": {"text": message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": to_uri(&secret.filename)},
                // Unknown lines are 0, which isn't allowed here.
                "region": {"startLine": secret.line_number.max(1)},
            }}],
            // Keeps track of a result when its line moves.
            "partialFingerprints": {"hashedSecret/v1": secret.hash},
        }));
    }
    let rules: Vec<Value> = rules
        .iter()
        .map(|r| json!({"id": rule_id(r), "name": r, "shortDescription": {"text": r}}))
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": env!("CARGO_PKG_NAME"),
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

fn rule_id(secret_type: &str) -> String {
    let words = secret_type.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty());
    words.map(str::to_lowercase).collect::<Vec<_>>().join("-")
}

fn to_uri(filename: &str) -> String {
    let mut out = String::new();
    for b in filename.bytes() {
        match b {
            b'\\' if cfg!(windows) => out.push('/'),
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b.into())
            }
            _ => out += &format!("%{b:02X}"),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_escaped() {
        assert_eq!(to_uri("a b/é#1.py"), "a%20b/%C3%A9%231.py");
        assert_eq!(rule_id("IBM COS HMAC Credentials"), "ibm-cos-hmac-credentials");
    }

    #[test]
    fn rules_are_listed_once() {
        let secret = |kind: &str| Secret::new(kind, "a.py", "ff".into(), 0);
        let secrets = [secret("B"), secret("A"), secret("B")];
        let run = &render(secrets.iter().map(|s| (s, None)))["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        assert_eq!(run["results"][2]["ruleIndex"], 0);
        let place = &run["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(place["region"]["startLine"], 1);
    }
}
