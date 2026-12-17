//! The secret detectors.
//!
//! Each pattern has a cheap `hint` that every match must also satisfy. All hints are
//! compiled into one automaton, so most lines are dismissed without running anything else.
//!
//! Patterns are kept byte-for-byte equivalent to the original's, oddities included: the
//! captured text is what gets hashed into the baseline, so "fixing" one would break
//! every existing baseline.

use crate::pytext::{self, with_python_spaces};
use crate::settings::Plugin;
use regex::{Captures, Regex};
use std::sync::{Arc, LazyLock};

/// Python class name, the `type` written to baselines, and the patterns.
pub struct Spec {
    pub name: &'static str,
    pub secret_type: &'static str,
    patterns: &'static [Pattern],
}

struct Pattern {
    hint: &'static str,
    regex: &'static str,
}

const fn p(hint: &'static str, regex: &'static str) -> Pattern {
    Pattern { hint, regex }
}
/// The pattern is its own hint.
const fn same(regex: &'static str) -> Pattern {
    Pattern { hint: regex, regex }
}

pub const BASE64: &str = "Base64HighEntropyString";
pub const HEX: &str = "HexHighEntropyString";
pub const KEYWORD: &str = "KeywordDetector";
const JWT: &str = "JwtTokenDetector";

/// `RegexBasedDetector.build_assignment_regex`
macro_rules! assignment {
    ($prefix:literal, $keyword:literal, $secret:literal) => {
        concat!(
            r#"(?i)(?<!\w)\[?(?:"|'|)"#,
            $prefix,
            "(?:_|-|)",
            $keyword,
            r#"(?:"|'|)\]?(?: *)(?:=|:|:=|=>| +|::)(?: *)(?:"|'|)"#,
            $secret,
            r#"(?:"|'|)"#
        )
    };
}

pub(crate) use assignment;

/// Every built-in detector, sorted the way baselines list them.
pub const SPECS: &[Spec] = &[
    Spec {
        name: "ArtifactoryDetector",
        secret_type: "Artifactory Credentials",
        patterns: &[
            p("AKC[a-zA-Z0-9]{10}", r#"(?:\s|=|:|"|^)AKC[a-zA-Z0-9]{10,}(?:\s|"|$)"#),
            p("AP[0-9A-F][a-zA-Z0-9]{8}", r#"(?:\s|=|:|"|^)AP[\dABCDEF][a-zA-Z0-9]{8,}(?:\s|"|$)"#),
        ],
    },
    Spec {
        name: "AWSKeyDetector",
        secret_type: "AWS Access Key",
        patterns: &[
            same("(?:A3T[A-Z0-9]|ABIA|ACCA|AKIA|ASIA)[0-9A-Z]{16}"),
            p(
                r#"['"][0-9a-zA-Z/+]{40}['"]"#,
                r#"(?i)aws.{0,20}?(?:key|pwd|pw|password|pass|token).{0,20}?['"]([0-9a-zA-Z/+]{40})['"]"#,
            ),
        ],
    },
    Spec {
        name: "AzureStorageKeyDetector",
        secret_type: "Azure Storage Account access key",
        patterns: &[same("AccountKey=[a-zA-Z0-9+/=]{88}")],
    },
    Spec { name: BASE64, secret_type: "Base64 High Entropy String", patterns: &[] },
    Spec {
        name: "BasicAuthDetector",
        secret_type: "Basic Auth Credentials",
        patterns: &[p(
            r"://[^:/?#\[\]@!$&'()*+,;=\s]+:[^:/?#\[\]@!$&'()*+,;=\s]+@",
            r"://[^:/?#\[\]@!$&'()*+,;=\s]+:([^:/?#\[\]@!$&'()*+,;=\s]+)@",
        )],
    },
    Spec {
        name: "CloudantDetector",
        secret_type: "Cloudant Credentials",
        patterns: &[
            p(
                r#"(?i)cl[a-z_\-]{0,20}["'\]]{0,2}[=: ][=:> ]*["']?[0-9a-f]{64}"#,
                assignment!("(?:cloudant|cl|clou)", "(?:api|)(?:key|pwd|pw|password|pass|token)", "([0-9a-f]{64})"),
            ),
            p(
                r#"(?i)cl[a-z_\-]{0,20}["'\]]{0,2}[=: ][=:> ]*["']?[a-z]{24}"#,
                assignment!("(?:cloudant|cl|clou)", "(?:api|)(?:key|pwd|pw|password|pass|token)", "([a-z]{24})"),
            ),
            p(r"(?i)cloudant\.com", r"(?i)(?:https?://)[\w\-]+:([0-9a-f]{64})@[\w\-]+\.cloudant\.com"),
            p(r"(?i)cloudant\.com", r"(?i)(?:https?://)[\w\-]+:([a-z]{24})@[\w\-]+\.cloudant\.com"),
        ],
    },
    Spec {
        name: "DiscordBotTokenDetector",
        secret_type: "Discord Bot Token",
        patterns: &[same(r"[MNO][a-zA-Z0-9_\-]{23,25}\.[a-zA-Z0-9_\-]{6}\.[a-zA-Z0-9_\-]{27}")],
    },
    Spec {
        name: "GitHubTokenDetector",
        secret_type: "GitHub Token",
        patterns: &[same("(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}")],
    },
    Spec {
        name: "GitLabTokenDetector",
        secret_type: "GitLab Token",
        patterns: &[
            p("gl(?:pat|dt|ft|soat|rt)-", r"(glpat|gldt|glft|glsoat|glrt)-[A-Za-z0-9_\-]{20,50}(?!\w)"),
            p("GR1348941", r"GR1348941[A-Za-z0-9_\-]{20,50}(?!\w)"),
            p("glcbt-", r"glcbt-([0-9a-fA-F]{2}_)?[A-Za-z0-9_\-]{20,50}(?!\w)"),
            p("glimt-", r"glimt-[A-Za-z0-9_\-]{25}(?!\w)"),
            p("glptt-", r"glptt-[A-Za-z0-9_\-]{40}(?!\w)"),
            p("glagent-", r"glagent-[A-Za-z0-9_\-]{50,1024}(?!\w)"),
            p("gloas-", r"gloas-[A-Za-z0-9_\-]{64}(?!\w)"),
        ],
    },
    Spec { name: HEX, secret_type: "Hex High Entropy String", patterns: &[] },
    Spec {
        name: "IbmCloudIamDetector",
        secret_type: "IBM Cloud IAM Key",
        patterns: &[p(
            r#"(?i)(?:key|pwd|pass|password|token)["'\]]{0,2}[=: ][=:> ]*["']?[a-z0-9_\-]{44}"#,
            assignment!(
                "(?:ibm(?:_|-|)cloud(?:_|-|)iam|cloud(?:_|-|)iam|ibm(?:_|-|)cloud|ibm(?:_|-|)iam|ibm|iam|cloud|)(?:_|-|)(?:api|)",
                "(?:key|pwd|password|pass|token)",
                r"([a-zA-Z0-9_\-]{44}(?![a-zA-Z0-9_\-]))"
            ),
        )],
    },
    Spec {
        name: "IbmCosHmacDetector",
        secret_type: "IBM COS HMAC Credentials",
        patterns: &[p(
            r#"(?i)secret[-_]?(?:access)?[-_]?key["'\]]{0,2}[=: ][=:> ]*["']?[a-f0-9]{48}"#,
            assignment!(
                "(?:(?:ibm)?[-_]?cos[-_]?(?:hmac)?|)",
                "(?:secret[-_]?(?:access)?[-_]?key)",
                "([a-f0-9]{48}(?![a-f0-9]))"
            ),
        )],
    },
    Spec {
        name: "IPPublicDetector",
        secret_type: "Public IP (ipv4)",
        patterns: &[p(
            r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]",
            r"(?x)(?<![\w.])
            ((?!192\.168\.|127\.|10\.|172\.(?:1[6-9]|2[0-9]|3[01]))
             (?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\.){3}
             (?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])
             (?::\d{1,5})?)
            (?![\w.])",
        )],
    },
    Spec {
        name: JWT,
        secret_type: "JSON Web Token",
        patterns: &[same(r"eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*?")],
    },
    Spec { name: KEYWORD, secret_type: "Secret Keyword", patterns: &[] },
    Spec {
        name: "MailchimpDetector",
        secret_type: "Mailchimp Access Key",
        patterns: &[same("[0-9a-z]{32}-us[0-9]{1,2}")],
    },
    Spec {
        name: "NpmDetector",
        secret_type: "NPM tokens",
        patterns: &[p("/:_authToken=", r"//.+/:_authToken=\s*((npm_.+)|([A-Fa-f0-9\-]{36})).*")],
    },
    Spec {
        name: "OpenAIDetector",
        secret_type: "OpenAI Token",
        patterns: &[p(
            "T3BlbkFJ[A-Za-z0-9]{20}",
            r"sk-[A-Za-z0-9\-_]*[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
        )],
    },
    Spec {
        name: "PrivateKeyDetector",
        secret_type: "Private Key",
        patterns: &[
            same("BEGIN DSA PRIVATE KEY"),
            same("BEGIN EC PRIVATE KEY"),
            same("BEGIN OPENSSH PRIVATE KEY"),
            same("BEGIN PGP PRIVATE KEY BLOCK"),
            same("BEGIN PRIVATE KEY"),
            same("BEGIN RSA PRIVATE KEY"),
            same("BEGIN SSH2 ENCRYPTED PRIVATE KEY"),
            same("PuTTY-User-Key-File-2"),
        ],
    },
    Spec {
        name: "PypiTokenDetector",
        secret_type: "PyPI Token",
        patterns: &[
            p("pypi-AgEIcHlwaS5vcmc", r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{70,}"),
            p("pypi-AgENdGVzdC5weXBpLm9yZw", r"pypi-AgENdGVzdC5weXBpLm9yZw[A-Za-z0-9\-_]{70,}"),
        ],
    },
    Spec {
        name: "SendGridDetector",
        secret_type: "SendGrid API Key",
        patterns: &[same(r"SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}")],
    },
    Spec {
        name: "SlackDetector",
        secret_type: "Slack Token",
        patterns: &[
            p("(?i)xox[abpors]-", r"(?i)xox(?:a|b|p|o|s|r)-(?:\d+-)+[a-z0-9]+"),
            p(
                r"(?i)hooks\.slack\.com",
                r"(?i)https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
            ),
        ],
    },
    Spec {
        name: "SoftlayerDetector",
        secret_type: "SoftLayer Credentials",
        patterns: &[
            p(
                r#"(?i)sl[a-z_\-]{3,14}["'\]]{0,2}[=: ][=:> ]*["']?[a-z0-9]{64}|(?i)softlayer"#,
                assignment!("(?:softlayer|sl)(?:_|-|)(?:api|)", "(?:key|pwd|password|pass|token)", "([a-z0-9]{64})"),
            ),
            p(
                "(?i)softlayer.com/soap",
                r"(?i)(?:http|https)://api.softlayer.com/soap/(?:v3|v3.1)/([a-z0-9]{64})",
            ),
        ],
    },
    Spec {
        name: "SquareOAuthDetector",
        secret_type: "Square OAuth Secret",
        patterns: &[same(r"sq0csp-[0-9A-Za-z\\\-_]{43}")],
    },
    Spec {
        name: "StripeDetector",
        secret_type: "Stripe Access Key",
        patterns: &[same("(?:r|s)k_live_[0-9a-zA-Z]{24}")],
    },
    Spec {
        name: "TelegramBotTokenDetector",
        secret_type: "Telegram Bot Token",
        patterns: &[p(r"[0-9]{8}:[0-9A-Za-z_\-]{35}", r"\d{8,10}:[0-9A-Za-z_\-]{35}")],
    },
    Spec {
        name: "TwilioKeyDetector",
        secret_type: "Twilio API Key",
        patterns: &[same("AC[a-z0-9]{32}"), same("SK[a-z0-9]{32}")],
    },
];

pub fn spec(name: &str) -> Option<&'static Spec> {
    SPECS.iter().find(|s| s.name == name)
}

// ---------------------------------------------------------------------------
// Compiled rules
// ---------------------------------------------------------------------------

/// What filters may want to know about where a finding comes from.
pub struct Detector {
    pub name: String,
    pub secret_type: String,
    /// Whether the original derives it from `RegexBasedDetector`.
    pub regex_based: bool,
    /// Index among custom plugins, for those.
    pub custom: Option<usize>,
    /// Whether a custom plugin can verify its findings.
    pub verifies: bool,
}

/// One hint and the work to do when it fires.
pub struct Rule {
    pub detector: Arc<Detector>,
    /// `None` if every line has to be checked.
    pub hint: Option<String>,
    matcher: Matcher,
}

/// Compiled on first use. Most runs only ever need a few of them.
enum Matcher {
    Plain(Lazy<Regex>),
    /// For the few patterns that need lookaround.
    Fancy(Lazy<fancy_regex::Regex>),
    Jwt(Lazy<Regex>),
    Entropy(Entropy),
    Keyword(Lazy<Keyword>),
}

type Lazy<T> = LazyLock<T, Box<dyn FnOnce() -> T + Send + Sync>>;

fn lazy<T>(f: impl FnOnce() -> T + Send + Sync + 'static) -> Lazy<T> {
    LazyLock::new(Box::new(f))
}

fn plain(regex: &'static str) -> Lazy<Regex> {
    lazy(|| Regex::new(&with_python_spaces(regex)).unwrap())
}

pub fn compile(plugin: &Plugin) -> Vec<Rule> {
    let Some(spec) = spec(&plugin.name) else {
        return vec![];
    };
    let detector = Arc::new(Detector {
        name: spec.name.into(),
        secret_type: spec.secret_type.into(),
        regex_based: !matches!(spec.name, BASE64 | HEX | KEYWORD),
        custom: None,
        verifies: false,
    });
    let one = |hint, matcher| vec![Rule { detector: detector.clone(), hint: Some(hint), matcher }];
    match spec.name {
        BASE64 | HEX => {
            let e = Entropy::new(spec.name == HEX, plugin.limit.unwrap_or(0.0));
            one(e.hint(), Matcher::Entropy(e))
        }
        KEYWORD => {
            let exclude = plugin.keyword_exclude.clone();
            let matcher = Matcher::Keyword(lazy(move || Keyword::new(&exclude)));
            one(format!("(?i)(?:{DENYLIST})"), matcher)
        }
        _ => spec
            .patterns
            .iter()
            .map(|p| {
                let matcher = if p.regex.contains("(?!") || p.regex.contains("(?<!") {
                    Matcher::Fancy(lazy(|| {
                        fancy_regex::Regex::new(&with_python_spaces(p.regex)).unwrap()
                    }))
                } else if spec.name == JWT {
                    Matcher::Jwt(plain(p.regex))
                } else {
                    Matcher::Plain(plain(p.regex))
                };
                Rule { detector: detector.clone(), hint: Some(p.hint.to_string()), matcher }
            })
            .collect(),
    }
}

/// Rules for a custom plugin's Python patterns, given as `flags:pattern`. `None` if one
/// might mean something else here.
pub fn compile_custom(detector: &Arc<Detector>, patterns: &[String]) -> Option<Vec<Rule>> {
    let compile = |pattern: &String| {
        let (flags, pattern) = pattern.split_once(':')?;
        if !is_portable(pattern) {
            return None;
        }
        let flagged =
            if flags.is_empty() { pattern.into() } else { format!("(?{flags}){pattern}") };
        let regex = fancy_regex::Regex::new(&flagged).ok()?;
        // The hint runs on whole files, where `$` and lookaround would see other lines.
        let local = pattern.contains('$') || pattern.contains("(?") || pattern.contains("\\A");
        let hint = format!("(?m{flags}:{pattern})");
        let hint = (!local && regex::bytes::Regex::new(&hint).is_ok()).then_some(hint);
        let matcher = Matcher::Fancy(lazy(move || regex));
        Some(Rule { detector: detector.clone(), hint, matcher })
    };
    patterns.iter().map(compile).collect()
}

/// Rules out syntax that Python and Rust interpret differently.
fn is_portable(pattern: &str) -> bool {
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    let mut previous = ' ';
    while let Some(c) = chars.next() {
        let next = chars.peek().copied().unwrap_or(' ');
        match c {
            '\\' => {
                let same = "wWdDsSbBAnrtfvx";
                if next.is_ascii_alphanumeric()
                    && !same.contains(next)
                    && !('1'..='9').contains(&next)
                    || matches!(next, '<' | '>')
                    || (in_class && next == 'b')
                {
                    return false;
                }
                chars.next();
                previous = ' ';
                continue;
            }
            '[' if !in_class => {
                in_class = true;
                if next == '^' {
                    chars.next();
                }
                // A bracket in first position is literal.
                if chars.peek() == Some(&']') {
                    return false;
                }
                previous = ' ';
                continue;
            }
            ']' if in_class => in_class = false,
            // Nested classes and set operations.
            '[' => return false,
            '&' | '~' | '-' if in_class && previous == c => return false,
            '{' if !in_class && !next.is_ascii_digit() => return false,
            '(' if !in_class && next == '?' => {
                let rest: String = chars.clone().skip(1).take(2).collect();
                if !matches!(rest.chars().next(), Some(':' | '=' | '!'))
                    && !matches!(rest.as_str(), "<=" | "<!" | "P<")
                {
                    return false;
                }
            }
            // Python also matches `$` before a final newline.
            _ => {}
        }
        previous = c;
    }
    true
}

impl Rule {
    pub fn find(&self, line: &str, syntax: Syntax, mut emit: impl FnMut(&str)) {
        match &self.matcher {
            Matcher::Plain(re) => find_all(re, line, emit),
            Matcher::Jwt(re) => find_all(re, line, |s| {
                if is_valid_jwt(s) {
                    emit(s)
                }
            }),
            Matcher::Fancy(re) => {
                let groups = re.captures_len() - 1;
                for caps in re.captures_iter(line) {
                    // Only fails on pathological backtracking.
                    let Ok(caps) = caps else { return };
                    let get = |i| caps.get(i).map_or("", |m| m.as_str());
                    emit_groups(groups, get, &mut emit);
                }
            }
            Matcher::Entropy(e) => e.find(line, emit),
            Matcher::Keyword(k) => k.find(line, syntax, emit),
        }
    }

    pub fn entropy(&self) -> Option<&Entropy> {
        match &self.matcher {
            Matcher::Entropy(e) => Some(e),
            _ => None,
        }
    }
}

fn find_all(re: &Regex, line: &str, mut emit: impl FnMut(&str)) {
    let groups = re.captures_len() - 1;
    if groups == 0 {
        re.find_iter(line).for_each(|m| emit(m.as_str()));
        return;
    }
    for caps in re.captures_iter(line) {
        emit_groups(groups, |i| caps.get(i).map_or("", |m| m.as_str()), &mut emit);
    }
}

/// `re.findall` semantics: the whole match, the only group, or every non-empty group.
fn emit_groups<'a>(groups: usize, get: impl Fn(usize) -> &'a str, emit: &mut impl FnMut(&str)) {
    match groups {
        0 => emit(get(0)),
        1 => emit(get(1)),
        _ => (1..=groups).map(get).filter(|s| !s.is_empty()).for_each(emit),
    }
}

fn is_valid_jwt(token: &str) -> bool {
    token.split('.').enumerate().all(|(i, part)| {
        let mut bytes: Vec<u8> = part
            .bytes()
            .map(|b| match b {
                b'-' => b'+',
                b'_' => b'/',
                b => b,
            })
            .collect();
        match bytes.len() % 4 {
            1 => return false,
            2 => bytes.extend(b"=="),
            3 => bytes.extend(b"==="),
            _ => {}
        }
        let Some(decoded) = pytext::a2b_base64(&bytes) else {
            return false;
        };
        i >= 2
            || std::str::from_utf8(&decoded)
                .is_ok_and(|s| serde_json::from_str::<serde_json::Value>(s).is_ok())
    })
}

// ---------------------------------------------------------------------------
// High entropy strings
// ---------------------------------------------------------------------------

pub struct Entropy {
    hex: bool,
    pub limit: f64,
    quoted: Regex,
    bare: Regex,
}

impl Entropy {
    const BASE64_CHARS: &'static [u8] =
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/\\-_=";
    const HEX_CHARS: &'static [u8] = b"0123456789abcdefABCDEF";

    fn new(hex: bool, limit: f64) -> Self {
        let class = Self::class(hex);
        Entropy {
            hex,
            limit,
            quoted: Regex::new(&format!("'({class}+)'|\"({class}+)\"")).unwrap(),
            bare: Regex::new(&format!("{class}+")).unwrap(),
        }
    }

    fn class(hex: bool) -> &'static str {
        if hex {
            "[0-9a-fA-F]"
        } else {
            r"[A-Za-z0-9+/\\\-_=]"
        }
    }

    /// A string of `n` characters has at most `log2(n)` bits per character.
    fn hint(&self) -> String {
        let min = (self.limit.exp2().floor() as usize + 1).min(257);
        format!("['\"]{}{{{min},}}['\"]", Self::class(self.hex))
    }

    fn find(&self, line: &str, mut emit: impl FnMut(&str)) {
        for caps in self.quoted.captures_iter(line) {
            let s = caps.get(1).or(caps.get(2)).unwrap().as_str();
            if self.shannon(s) > self.limit {
                emit(s);
            }
        }
    }

    /// Every candidate regardless of its entropy, for ad-hoc string scans.
    /// Quotes are optional when nothing in the string is quoted.
    pub fn candidates<'a>(&self, line: &'a str) -> Vec<&'a str> {
        let quoted: Vec<&str> = self
            .quoted
            .captures_iter(line)
            .map(|c| c.get(1).or(c.get(2)).unwrap().as_str())
            .collect();
        if quoted.is_empty() {
            self.bare.find_iter(line).map(|m| m.as_str()).collect()
        } else {
            quoted.into_iter().filter(|s| self.shannon(s) > self.limit).collect()
        }
    }

    pub fn shannon(&self, s: &str) -> f64 {
        if s.is_empty() {
            return 0.0;
        }
        let mut counts = [0u32; 256];
        s.bytes().for_each(|b| counts[b as usize] += 1);
        let len = s.len() as f64;
        let chars = if self.hex { Self::HEX_CHARS } else { Self::BASE64_CHARS };
        // Summed in the original's order, so borderline values round the same way.
        let mut entropy = 0.0;
        for &c in chars {
            let n = counts[c as usize];
            if n > 0 {
                let p = f64::from(n) / len;
                entropy += -p * (p.ln() / std::f64::consts::LN_2);
            }
        }
        // Plain numbers are rarely secrets, so short ones are penalised.
        if self.hex && s.len() > 1 && s.bytes().all(|b| b.is_ascii_digit()) {
            entropy -= 1.2 / (len.ln() / std::f64::consts::LN_2);
        }
        entropy
    }
}

// ---------------------------------------------------------------------------
// Keywords
// ---------------------------------------------------------------------------

const DENYLIST: &str = "api_?key|auth_?key|service_?key|account_?key|db_?key|database_?key|\
    priv_?key|private_?key|client_?key|db_?pass|database_?pass|key_?pass|password|passwd|pwd|\
    secret|contraseña|contrasena";

/// Which assignment syntaxes to look for, decided by file extension.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Syntax {
    /// Config formats, where values may be unquoted.
    Config,
    Go,
    /// C, C# and Objective-C.
    C,
    Cpp,
    QuotesRequired,
}

impl Syntax {
    pub fn of(filename: &str) -> Syntax {
        match pytext::extension(filename) {
            ".yaml" | ".yml" | ".eyaml" | ".cnf" | ".conf" | ".cfg" | ".cf" | ".ini"
            | ".properties" | ".toml" => Syntax::Config,
            ".go" => Syntax::Go,
            ".m" | ".cs" | ".c" => Syntax::C,
            ".cpp" => Syntax::Cpp,
            _ => Syntax::QuotesRequired,
        }
    }
}

pub struct Keyword {
    exclude: Option<fancy_regex::Regex>,
    config: Vec<Regex>,
    go: Vec<Regex>,
    c: Vec<Regex>,
    cpp: Vec<Regex>,
    quoted: Vec<Regex>,
}

impl Keyword {
    /// The original patterns use backreferences to pair up quotes, e.g. `(['"`])...(\1)`.
    /// Spelling out one alternative per quote is equivalent, and avoids backtracking.
    fn new(exclude: &str) -> Self {
        const S: &str = r#"(\w[^\x0B'"]*[^\x0B,'"`]|\w)"#;
        let quoted = |suffix: &str| format!("(?:'{S}'{suffix}|\"{S}\"{suffix}|`{S}`{suffix})");
        let required = quoted("");
        let optional = format!("(?:'{S}'|\"{S}\"|`{S}`|{S})");
        let key = format!(r"(?:{DENYLIST})\w*");
        let closing = r#"(?:[\]'"]{0,2})?"#;
        let re = |body: String| Regex::new(&with_python_spaces(&body)).unwrap();

        let colon_equal = re(format!(r"(?i){key}{closing}\s*:=\s*{optional}"));
        let colon = re(format!(r"(?i){key}{closing}:\s*{optional}"));
        let colon_quoted = re(format!(r"(?i){key}{closing}:\s*{required}"));
        let bracket_equal = re(format!(r#"(?i){key}(?:\[[0-9]*\])?\s*[!=]{{1,2}}\s*@?"{S}""#));
        let call = re(format!(r#"{key}(?:.assign)?\("{S}""#));
        let equal = re(format!(r"(?i){key}{closing}\s*(?:={{1,3}}|!==?)\s*{optional}"));
        let equal_quoted = re(format!(r"(?i){key}{closing}\s*(?:={{1,3}}|!==?)\s*{required}"));
        let reversed = re(format!(r"{required}\s*[!=]{{2,3}}\s*\w*{key}"));
        let semicolon = re(format!(r"(?i){key}[^\s]{{0,50}}?\s*{}", quoted(";")));
        let arrow = re(format!(r"(?i){key}{closing}\s*=>?\s*{required}"));

        Keyword {
            exclude: (!exclude.is_empty())
                .then(|| fancy_regex::Regex::new(&format!("(?i){exclude}")).ok())
                .flatten(),
            config: vec![colon, reversed.clone(), equal.clone(), semicolon.clone()],
            go: vec![colon_equal, reversed.clone(), equal, semicolon.clone()],
            c: vec![bracket_equal],
            cpp: vec![call, equal_quoted.clone()],
            quoted: vec![colon_quoted, reversed, equal_quoted, semicolon, arrow],
        }
    }

    fn find(&self, line: &str, syntax: Syntax, mut emit: impl FnMut(&str)) {
        if self.exclude.as_ref().is_some_and(|re| re.is_match(line).unwrap_or(false)) {
            return;
        }
        let set = match syntax {
            Syntax::Config => &self.config,
            Syntax::Go => &self.go,
            Syntax::C => &self.c,
            Syntax::Cpp => &self.cpp,
            Syntax::QuotesRequired => &self.quoted,
        };
        let value = |c: Captures| (1..c.len()).find_map(|i| c.get(i)).map(|m| m.range());
        for re in set {
            if let Some(range) = re.captures(line).and_then(value) {
                emit(&line[range]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(name: &str, line: &str, file: &str) -> Vec<String> {
        let plugin = Plugin::default_for(name).unwrap();
        let mut out = vec![];
        for rule in compile(&plugin) {
            let hinted = regex::bytes::Regex::new(rule.hint.as_ref().unwrap())
                .unwrap()
                .is_match(line.as_bytes());
            rule.find(line, Syntax::of(file), |s| {
                assert!(hinted, "{name}: hint missed {line:?}");
                out.push(s.to_string())
            });
        }
        out
    }

    #[test]
    fn specs_are_sorted_like_baselines() {
        assert!(SPECS.windows(2).all(|w| w[0].name.to_lowercase() < w[1].name.to_lowercase()));
    }

    #[test]
    fn keyword_syntaxes() {
        let cases = [
            ("password = \"hunter2\"", "a.py", vec!["hunter2"]),
            ("password = hunter2", "a.py", vec![]),
            ("password: hunter2", "a.yaml", vec!["hunter2"]),
            ("password := 'hunter2'", "a.go", vec!["hunter2"]),
            ("char password[25] = \"hunter2\";", "a.c", vec!["hunter2"]),
            ("std::string secret(\"hunter2\");", "a.cpp", vec!["hunter2"]),
            ("if (\"hunter2\" == my_password_secure) {}", "a.js", vec!["hunter2"]),
            ("private_key \"hunter2\";", "a.txt", vec!["hunter2"]),
            ("password => `hunter2`", "a.rb", vec!["hunter2"]),
            ("password = \"x'", "a.py", vec![]),
        ];
        for (line, file, want) in cases {
            let mut got = hits(KEYWORD, line, file);
            got.dedup();
            assert_eq!(got, want, "{line}");
        }
    }

    #[test]
    fn github_tokens_hash_only_the_prefix() {
        // A quirk of the original that baselines depend on.
        let token = format!("ghp_{}", "a".repeat(36));
        assert_eq!(hits("GitHubTokenDetector", &token, "x"), ["ghp"]);
    }

    #[test]
    fn public_ips() {
        assert_eq!(hits("IPPublicDetector", "at 8.8.8.8:53 now", "x"), ["8.8.8.8:53"]);
        for private in ["10.0.0.1", "192.168.1.1", "127.0.0.1", "172.16.0.1", "1.2.3.4.5"] {
            assert!(hits("IPPublicDetector", private, "x").is_empty(), "{private}");
        }
    }

    #[test]
    fn entropy_limits() {
        assert_eq!(hits(HEX, "x = '2b00042f7481c7b056c4b410d28f33cf'", "x").len(), 1);
        assert!(hits(HEX, "x = '1234567890'", "x").is_empty());
        assert!(hits(HEX, "x = 2b00042f7481c7b056c4b410d28f33cf", "x").is_empty());
    }

    #[test]
    fn jwt_must_decode() {
        let good = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0";
        assert_eq!(hits(JWT, good, "x").len(), 1);
        assert!(hits(JWT, "eyJhbGciOiJIUzI1NiJ9.notjson0", "x").is_empty());
    }

    #[test]
    fn only_portable_patterns_run_natively() {
        for ok in
            [r"(hippo)", r"(?<=def )test_(\w+)", r"[a-z\-_]{2,}$", r"[^\]]x", r"(?P<a>x)(?P=a)"]
        {
            let expected = !ok.contains("(?P=");
            assert_eq!(is_portable(ok), expected, "{ok}");
        }
        for bad in ["[[a]", "[a&&b]", "x{,3}", r"a\Z", "[]a]", "(?i)x", r"[\b]"] {
            assert!(!is_portable(bad), "{bad}");
        }
    }
}
