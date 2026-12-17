//! Asks services whether the credentials found for them work.
//!
//! Requests go through the system's `curl`, which brings TLS, proxies and certificates
//! along. Secrets are passed on its standard input, never as arguments, as those are
//! visible to other users.

use crate::detectors::assignment;
use crate::pytext::b2a_base64;
use crate::scan::Snippet;
use fancy_regex::Regex;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Ordered, and numbered as in baselines' `min_level`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Verdict {
    Invalid = 1,
    Unknown = 2,
    Valid = 3,
}

impl Verdict {
    pub fn from_level(level: u64) -> Verdict {
        match level {
            ..=1 => Verdict::Invalid,
            2 => Verdict::Unknown,
            _ => Verdict::Valid,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Default)]
struct Request {
    url: String,
    headers: Vec<String>,
    /// `name:password`
    user: Option<String>,
    /// Makes it a POST.
    body: Option<String>,
}

impl Request {
    fn get(url: impl Into<String>) -> Request {
        Request { url: url.into(), ..Request::default() }
    }

    fn header(mut self, header: impl Into<String>) -> Request {
        self.headers.push(header.into());
        self
    }

    fn body(mut self, body: impl Into<String>) -> Request {
        self.body = Some(body.into());
        self
    }

    /// Everything curl needs to know, in its config file format.
    fn to_config(&self) -> String {
        let quote = |s: &str| {
            let mut out = String::from("\"");
            for c in s.chars() {
                match c {
                    '"' | '\\' => out.extend(['\\', c]),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c => out.push(c),
                }
            }
            out + "\""
        };
        let mut lines = vec![
            "silent".to_string(),
            "location".into(),
            "globoff".into(),
            "proto = \"=https\"".into(),
            "connect-timeout = 5".into(),
            "max-time = 15".into(),
            "write-out = \"\\n%{http_code}\"".into(),
            format!("url = {}", quote(&self.url)),
        ];
        lines.extend(self.headers.iter().map(|h| format!("header = {}", quote(h))));
        lines.extend(self.user.iter().map(|u| format!("user = {}", quote(u))));
        lines.extend(self.body.iter().map(|b| format!("data-raw = {}", quote(b))));
        lines.join("\n")
    }
}

#[derive(Clone)]
struct Response {
    status: u16,
    body: String,
}

impl Response {
    /// Outages and rate limits say nothing about the credentials.
    fn verdict(&self) -> Verdict {
        match self.status {
            200 => Verdict::Valid,
            429 | 500.. => Verdict::Unknown,
            _ => Verdict::Invalid,
        }
    }
}

/// `None` if there's no answer.
type Send<'a> = &'a dyn Fn(Request) -> Option<Response>;

#[derive(Default)]
pub struct Verifier {
    /// The same secret tends to show up in many places.
    seen: Mutex<HashMap<Request, Option<Response>>>,
    /// In a row.
    failures: AtomicUsize,
    warned: AtomicBool,
}

impl Verifier {
    /// `plugin` is the name of a built-in detector. Most can't verify anything.
    pub fn verify(&self, plugin: &str, secret: &str, context: Option<&Snippet>) -> Verdict {
        verify(plugin, secret, context, unix_time(), &|r| self.send(r))
    }

    fn send(&self, request: Request) -> Option<Response> {
        const MAX_FAILURES: usize = 3;
        if let Some(known) = self.seen.lock().unwrap().get(&request) {
            return known.clone();
        }
        if self.failures.load(Ordering::Relaxed) >= MAX_FAILURES {
            return None;
        }
        let response = curl(&request);
        if response.is_some() {
            self.failures.store(0, Ordering::Relaxed);
        } else {
            self.failures.fetch_add(1, Ordering::Relaxed);
            if !self.warned.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "warning: no answer from a service asked to verify a secret. Secrets like \
                     that count as unverified. --no-verify skips the check."
                );
            }
        }
        self.seen.lock().unwrap().insert(request, response.clone());
        response
    }
}

fn curl(request: &Request) -> Option<Response> {
    let mut process = Command::new("curl")
        .args(["--disable", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    process.stdin.take()?.write_all(request.to_config().as_bytes()).ok()?;
    let output = process.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let (body, status) = text.rsplit_once('\n')?;
    Some(Response { status: status.parse().ok()?, body: body.to_string() })
}

fn verify(plugin: &str, secret: &str, context: Option<&Snippet>, now: u64, send: Send) -> Verdict {
    let check = |request| send(request).map_or(Verdict::Unknown, |r| r.verdict());
    let basic = |credentials: String| {
        format!("Authorization: Basic {}", b2a_base64(credentials.as_bytes()).trim_end())
    };
    const JSON: &str = "Content-type: application/json";

    match plugin {
        "AWSKeyDetector" => {
            static KEY_ID: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new("^(?:A3T[A-Z0-9]|ABIA|ACCA|AKIA|ASIA)[0-9A-Z]{16}").unwrap()
            });
            static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r#"(?:=|,|\() *(['"]?)([A-Za-z0-9+/=]{40})\1\)?"#).unwrap()
            });
            if !KEY_ID.is_match(secret).unwrap_or(false) {
                return Verdict::Unknown;
            }
            let keys = search(&SECRET_KEY, 2, context);
            first_valid(keys.iter().map(|key| check(aws_request(secret, key, now))))
        }
        "CloudantDetector" => {
            static HOSTS: LazyLock<[Regex; 2]> = LazyLock::new(|| {
                let re = |s| Regex::new(s).unwrap();
                [
                    re(assignment!(
                        "(?:cloudant|cl|clou)",
                        "(?:hostname|host|username|id|user|userid|user-id|user-name|name|user_id|user_name|uname|account)",
                        r"(\w[\w\-]*)"
                    )),
                    re(r"(?i)(?:https?://)(?:[\w\-:%]*@)?(\w[\w\-]*)\.cloudant\.com"),
                ]
            });
            let Some(host) = HOSTS.iter().find_map(|re| search(re, 1, context).into_iter().next())
            else {
                return Verdict::Unknown;
            };
            let mut request = Request::get(format!("https://{host}.cloudant.com")).header(JSON);
            request.user = Some(format!("{host}:{secret}"));
            check(request)
        }
        "IbmCloudIamDetector" => check(
            Request::get("https://iam.cloud.ibm.com/identity/token")
                .header("Accept: application/json")
                .body(format!(
                    "grant_type=urn%3Aibm%3Aparams%3Aoauth%3Agrant-type%3Aapikey&apikey={secret}"
                )),
        ),
        "IbmCosHmacDetector" => {
            static KEY_ID: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(assignment!(
                    "(?:(?:ibm)?[-_]?cos[-_]?(?:hmac)?|)",
                    "(?:access[-_]?(?:key)?[-_]?(?:id)?|key[-_]?id)",
                    "([a-f0-9]{32})"
                ))
                .unwrap()
            });
            let ids = search(&KEY_ID, 1, context);
            first_valid(ids.iter().map(|id| check(ibm_cos_request(id, secret, now))))
        }
        "MailchimpDetector" => {
            let datacenter = secret.rsplit("-us").next().unwrap_or_default();
            let url = format!("https://us{datacenter}.api.mailchimp.com/3.0/");
            check(Request::get(url).header(basic(format!("any_user:{secret}"))))
        }
        "SlackDetector" => {
            let webhook = secret.to_lowercase().starts_with("https://hooks.slack.com/services/t");
            let request = if webhook {
                // Slack rejects the empty message, so this posts nothing.
                Request::get(secret)
                    .header("Content-Type: application/json")
                    .body(r#"{"text": ""}"#)
            } else {
                Request::get("https://slack.com/api/auth.test").body(format!("token={secret}"))
            };
            let Some(response) = send(request) else { return Verdict::Unknown };
            let valid = if webhook {
                ["missing_text_or_fallback_or_attachments", "no_text"]
                    .contains(&response.body.as_str())
            } else {
                match serde_json::from_str::<serde_json::Value>(&response.body) {
                    Ok(body) => body["ok"] == true,
                    Err(_) => return Verdict::Unknown,
                }
            };
            match response.verdict() {
                _ if valid => Verdict::Valid,
                Verdict::Unknown => Verdict::Unknown,
                _ => Verdict::Invalid,
            }
        }
        "SoftlayerDetector" => {
            static USER: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(assignment!(
                    "(?:softlayer|sl)(?:_|-|)(?:api|)",
                    "(?:username|id|user|userid|user-id|user-name|name|user_id|user_name|uname)",
                    r"(\w(?:\w|_|@|\.|-)+)"
                ))
                .unwrap()
            });
            let Some(user) = search(&USER, 1, context).into_iter().next() else {
                return Verdict::Unknown;
            };
            let url = "https://api.softlayer.com/rest/v3/SoftLayer_Account.json";
            let mut request = Request::get(url).header(JSON);
            request.user = Some(format!("{user}:{secret}"));
            check(request)
        }
        "StripeDetector" => {
            let request = Request::get("https://api.stripe.com/v1/charges")
                .header(basic(format!("{secret}:")));
            match check(request) {
                // Restricted keys may work for other endpoints.
                Verdict::Invalid if secret.starts_with("rk_live") => Verdict::Unknown,
                verdict => verdict,
            }
        }
        "TelegramBotTokenDetector" => {
            check(Request::get(format!("https://api.telegram.org/bot{secret}/getMe")))
        }
        _ => Verdict::Unknown,
    }
}

/// Every match of a group in the lines around a secret.
fn search(re: &Regex, group: usize, context: Option<&Snippet>) -> Vec<String> {
    let lines = context.into_iter().flat_map(|c| &c.lines);
    lines
        .flat_map(|line| re.captures_iter(line).filter_map(Result::ok))
        .filter_map(|c| c.get(group).map(|m| m.as_str().to_string()))
        .collect()
}

/// For credentials whose other half may be any of several candidates.
fn first_valid(verdicts: impl Iterator<Item = Verdict>) -> Verdict {
    let mut result = None;
    for verdict in verdicts {
        if verdict == Verdict::Valid {
            return verdict;
        }
        result = result.max(Some(verdict));
    }
    result.unwrap_or(Verdict::Unknown)
}

// ---------------------------------------------------------------------------
// AWS request signing, which IBM uses as well
// ---------------------------------------------------------------------------

fn aws_request(key_id: &str, key: &str, now: u64) -> Request {
    let body = "Action=GetCallerIdentity&Version=2011-06-15";
    let host = "sts.amazonaws.com";
    let (date, signature) = sign("POST", host, body, "us-east-1", "sts", key_id, key, now);
    Request::get(format!("https://{host}")).header(date).header(signature).body(body)
}

fn ibm_cos_request(key_id: &str, key: &str, now: u64) -> Request {
    let host = "s3.us.cloud-object-storage.appdomain.cloud";
    let (date, signature) = sign("GET", host, "", "us-standard", "s3", key_id, key, now);
    Request::get(format!("https://{host}//")).header(date).header(signature)
}

/// Signature version 4. Returns the two headers to add.
#[allow(clippy::too_many_arguments)]
fn sign(
    method: &str,
    host: &str,
    body: &str,
    region: &str,
    service: &str,
    key_id: &str,
    key: &str,
    now: u64,
) -> (String, String) {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let hmac = |key: &[u8], message: &str| {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length is fine");
        mac.update(message.as_bytes());
        mac.finalize().into_bytes().to_vec()
    };
    let time = crate::baseline::utc_timestamp(now).replace(['-', ':'], "");
    let date = &time[..8];
    let path = if method == "GET" { "//" } else { "/" };

    let request = format!(
        "{method}\n{path}\n\nhost:{host}\nx-amz-date:{time}\n\nhost;x-amz-date\n{}",
        hex(&Sha256::digest(body))
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{}", hex(&Sha256::digest(request)));
    let signing_key = [date, region, service, "aws4_request"]
        .iter()
        .fold(format!("AWS4{key}").into_bytes(), |key, part| hmac(&key, part));
    let signature = hex(&hmac(&signing_key, &to_sign));
    (
        format!("X-Amz-Date: {time}"),
        format!(
            "Authorization: AWS4-HMAC-SHA256 Credential={key_id}/{scope}, \
             SignedHeaders=host;x-amz-date, Signature={signature}"
        ),
    )
}

fn unix_time() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const NOW: u64 = 1_767_323_045;

    /// Verifies against a fake service. Returns the verdict and the requests made.
    fn run(plugin: &str, secret: &str, line: &str, reply: (u16, &str)) -> (Verdict, Vec<Request>) {
        let sent = RefCell::new(vec![]);
        let context = Snippet::new(&[line], 0);
        let verdict = verify(plugin, secret, Some(&context), NOW, &|request| {
            sent.borrow_mut().push(request);
            (reply.0 > 0).then(|| Response { status: reply.0, body: reply.1.into() })
        });
        (verdict, sent.into_inner())
    }

    #[test]
    fn signs_like_the_original() {
        // Made by detect-secrets 1.5.0 for the same inputs.
        let aws = aws_request("AKIAEXAMPLEEXAMPLE12", &"a".repeat(40), NOW);
        assert_eq!(aws.headers[0], "X-Amz-Date: 20260102T030405Z");
        assert!(aws.headers[1].ends_with(
            "Signature=e8cdea2600a78c3ce3908f8b5c09baece7db9939cfe28149799d5c8d1782dea4"
        ));
        let ibm = ibm_cos_request(&"b".repeat(32), &"c".repeat(48), NOW);
        assert!(ibm.headers[1].ends_with(
            "Signature=41300317bfa814b5a6aa962abaa4fcd4881e57779086dffb43eb1b3326203695"
        ));
    }

    #[test]
    fn outages_are_not_verdicts() {
        let telegram = |status| run("TelegramBotTokenDetector", "1:x", "", (status, "")).0;
        assert_eq!(telegram(200), Verdict::Valid);
        assert_eq!(telegram(401), Verdict::Invalid);
        assert_eq!(telegram(503), Verdict::Unknown);
        assert_eq!(telegram(0), Verdict::Unknown);
    }

    #[test]
    fn finds_the_other_half_nearby() {
        let id = "AKIA0123456789ABCDEF";
        let key = "k".repeat(40);
        let (verdict, sent) = run("AWSKeyDetector", id, &format!("secret = '{key}'"), (403, ""));
        assert_eq!((verdict, sent.len()), (Verdict::Invalid, 1));
        assert!(run("AWSKeyDetector", id, "nothing here", (200, "")).1.is_empty());

        let (_, sent) = run("SoftlayerDetector", "s3cret", "sl_username = 'me@x'", (200, ""));
        assert_eq!(sent[0].user.as_deref(), Some("me@x:s3cret"));
        let (_, sent) = run("CloudantDetector", "p", "https://me:p@acme.cloudant.com", (200, ""));
        assert_eq!(sent[0].url, "https://acme.cloudant.com");
    }

    #[test]
    fn slack_answers_in_the_body() {
        let slack = |body| run("SlackDetector", "xoxb-1-a", "", (200, body)).0;
        assert_eq!(slack(r#"{"ok": true}"#), Verdict::Valid);
        assert_eq!(slack(r#"{"ok": false}"#), Verdict::Invalid);
        assert_eq!(slack("<html>"), Verdict::Unknown);
    }

    #[test]
    fn requests_cannot_smuggle_in_curl_options() {
        let config = Request::get("https://x/\"\nurl = \"https://evil").to_config();
        assert_eq!(config.lines().filter(|l| l.starts_with("url")).count(), 1);
    }
}
