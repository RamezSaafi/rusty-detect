//! Port of the YAML transformer.
//!
//! detect-secrets reads line numbers out of PyYAML's scanner *while it is running*, so
//! the numbers depend on exactly how far that scanner has looked ahead. A generic YAML
//! crate can't reproduce that, hence this port of PyYAML's scanner, parser and composer.

use crate::pytext::{a2b_base64, b2a_base64, splitlines, strip};
use regex::Regex;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::LazyLock;

/// Any `yaml.YAMLError`. The caller falls back to the raw lines.
#[derive(Debug)]
pub struct NotYaml;
type Res<T> = Result<T, NotYaml>;

const MAX_DEPTH: usize = 400;
/// Guards against "billion laughs" alias bombs.
const MAX_VISITED: usize = 5_000_000;

/// Returns the file rewritten as `key: "value"` lines, at their original line numbers.
pub fn transform(content: &str) -> Res<Vec<String>> {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+#[\S ]*").unwrap());

    let mut items = string_values(content)?;
    items.sort_by_key(|i| i.line);
    let source = splitlines(content);

    let mut seen: HashSet<Item> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if seen.contains(&item) {
            continue;
        }
        while out.len() + 1 < item.line {
            out.push(String::new());
        }
        let line = strip(source.get(item.line - 1).copied().unwrap_or(""));
        let comment = COMMENT.find(line).map_or("", |m| m.as_str());
        out.push(format!("{}: \"{}\"{comment}", item.key, item.value.replace('"', "\\\"")));
        seen.insert(item);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum K {
    StreamStart,
    StreamEnd,
    Directive,
    DocumentStart,
    DocumentEnd,
    BlockSequenceStart,
    BlockMappingStart,
    BlockEnd,
    FlowSequenceStart,
    FlowMappingStart,
    FlowSequenceEnd,
    FlowMappingEnd,
    Key,
    Value,
    BlockEntry,
    FlowEntry,
    Alias,
    Anchor,
    Tag,
    Scalar,
}

struct Token {
    kind: K,
    line: usize,
    /// Scalar value, anchor/alias name, tag suffix or directive name.
    text: String,
    /// Tag handle, or `%TAG` handle.
    handle: Option<String>,
    /// `%TAG` prefix, or the major version of `%YAML`.
    extra: String,
    plain: bool,
}

impl Token {
    fn new(kind: K, line: usize) -> Self {
        Token { kind, line, text: String::new(), handle: None, extra: String::new(), plain: false }
    }
}

struct SimpleKey {
    token_number: usize,
    required: bool,
    index: usize,
    line: usize,
    column: isize,
}

struct Scanner {
    buf: Vec<char>,
    index: usize,
    line: usize,
    column: isize,
    done: bool,
    flow_level: usize,
    tokens: VecDeque<Token>,
    tokens_taken: usize,
    indent: isize,
    indents: Vec<isize>,
    allow_simple_key: bool,
    simple_keys: BTreeMap<usize, SimpleKey>,
}

fn is_break(c: char) -> bool {
    matches!(c, '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}
fn is_break_or_end(c: char) -> bool {
    c == '\0' || is_break(c)
}
fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t' || is_break_or_end(c)
}
/// Like `is_blank`, for the places where PyYAML doesn't accept a tab.
fn is_space_or_end(c: char) -> bool {
    c == ' ' || is_break_or_end(c)
}
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}
fn is_printable(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | ' '..='~' | '\u{85}'
        | '\u{a0}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

impl Scanner {
    fn new(content: &str) -> Res<Self> {
        let buf: Vec<char> = content.chars().collect();
        if !buf.iter().all(|&c| is_printable(c)) {
            return Err(NotYaml);
        }
        Ok(Scanner {
            buf,
            index: 0,
            line: 0,
            column: 0,
            done: false,
            flow_level: 0,
            tokens: VecDeque::from([Token::new(K::StreamStart, 0)]),
            tokens_taken: 0,
            indent: -1,
            indents: vec![],
            allow_simple_key: true,
            simple_keys: BTreeMap::new(),
        })
    }

    fn peek(&self, n: usize) -> char {
        self.buf.get(self.index + n).copied().unwrap_or('\0')
    }

    fn take(&mut self, n: usize) -> String {
        let end = (self.index + n).min(self.buf.len());
        let s = self.buf[self.index..end].iter().collect();
        self.forward(n);
        s
    }

    fn forward(&mut self, n: usize) {
        for _ in 0..n {
            let c = self.peek(0);
            self.index += 1;
            if matches!(c, '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
                || (c == '\r' && self.peek(0) != '\n')
            {
                self.line += 1;
                self.column = 0;
            } else if c != '\u{feff}' {
                self.column += 1;
            }
        }
    }

    /// Kind of the next token, scanning further only if PyYAML would.
    fn next_kind(&mut self) -> Res<Option<K>> {
        while self.need_more_tokens()? {
            self.fetch_more_tokens()?;
        }
        Ok(self.tokens.front().map(|t| t.kind))
    }

    fn next_is(&mut self, kinds: &[K]) -> Res<bool> {
        Ok(self.next_kind()?.is_some_and(|k| kinds.contains(&k)))
    }

    fn next_line(&mut self) -> Res<usize> {
        self.next_kind()?;
        self.tokens.front().map(|t| t.line).ok_or(NotYaml)
    }

    fn get_token(&mut self) -> Res<Token> {
        self.next_kind()?;
        self.tokens_taken += 1;
        self.tokens.pop_front().ok_or(NotYaml)
    }

    fn need_more_tokens(&mut self) -> Res<bool> {
        if self.done {
            return Ok(false);
        }
        if self.tokens.is_empty() {
            return Ok(true);
        }
        self.drop_stale_keys()?;
        let min = self.simple_keys.values().map(|k| k.token_number).min();
        Ok(min == Some(self.tokens_taken))
    }

    fn drop_stale_keys(&mut self) -> Res<()> {
        let (line, index) = (self.line, self.index);
        let mut failed = false;
        self.simple_keys.retain(|_, k| {
            let stale = k.line != line || index - k.index > 1024;
            failed |= stale && k.required;
            !stale
        });
        if failed {
            Err(NotYaml)
        } else {
            Ok(())
        }
    }

    fn save_simple_key(&mut self) -> Res<()> {
        let required = self.flow_level == 0 && self.indent == self.column;
        if self.allow_simple_key {
            self.remove_simple_key()?;
            let key = SimpleKey {
                token_number: self.tokens_taken + self.tokens.len(),
                required,
                index: self.index,
                line: self.line,
                column: self.column,
            };
            self.simple_keys.insert(self.flow_level, key);
        }
        Ok(())
    }

    fn remove_simple_key(&mut self) -> Res<()> {
        match self.simple_keys.remove(&self.flow_level) {
            Some(k) if k.required => Err(NotYaml),
            _ => Ok(()),
        }
    }

    fn unwind_indent(&mut self, column: isize) {
        if self.flow_level > 0 {
            return;
        }
        while self.indent > column {
            self.indent = self.indents.pop().unwrap_or(-1);
            self.push(K::BlockEnd);
        }
    }

    fn add_indent(&mut self, column: isize) -> bool {
        if self.indent < column {
            self.indents.push(self.indent);
            self.indent = column;
            return true;
        }
        false
    }

    fn push(&mut self, kind: K) {
        self.tokens.push_back(Token::new(kind, self.line));
    }

    fn push_indicator(&mut self, kind: K, width: usize) {
        self.push(kind);
        self.forward(width);
    }

    fn fetch_more_tokens(&mut self) -> Res<()> {
        self.scan_to_next_token();
        self.drop_stale_keys()?;
        self.unwind_indent(self.column);
        let c = self.peek(0);
        let next_blank = is_blank(self.peek(1));
        let flow = self.flow_level > 0;
        match c {
            '\0' => {
                self.unwind_indent(-1);
                self.remove_simple_key()?;
                self.allow_simple_key = false;
                self.simple_keys.clear();
                self.push(K::StreamEnd);
                self.done = true;
            }
            '%' if self.column == 0 => {
                self.unwind_indent(-1);
                self.remove_simple_key()?;
                self.allow_simple_key = false;
                let t = self.scan_directive()?;
                self.tokens.push_back(t);
            }
            '-' | '.' if self.at_document_marker() => {
                self.unwind_indent(-1);
                self.remove_simple_key()?;
                self.allow_simple_key = false;
                self.push_indicator(if c == '-' { K::DocumentStart } else { K::DocumentEnd }, 3);
            }
            '[' | '{' => {
                self.save_simple_key()?;
                self.flow_level += 1;
                self.allow_simple_key = true;
                let kind = if c == '[' { K::FlowSequenceStart } else { K::FlowMappingStart };
                self.push_indicator(kind, 1);
            }
            ']' | '}' => {
                self.remove_simple_key()?;
                // An unbalanced close is a parse error either way.
                self.flow_level = self.flow_level.checked_sub(1).ok_or(NotYaml)?;
                self.allow_simple_key = false;
                let kind = if c == ']' { K::FlowSequenceEnd } else { K::FlowMappingEnd };
                self.push_indicator(kind, 1);
            }
            ',' => {
                self.allow_simple_key = true;
                self.remove_simple_key()?;
                self.push_indicator(K::FlowEntry, 1);
            }
            '-' if next_blank => {
                if !flow {
                    self.open_block(K::BlockSequenceStart)?;
                }
                self.allow_simple_key = true;
                self.remove_simple_key()?;
                self.push_indicator(K::BlockEntry, 1);
            }
            '?' if flow || next_blank => {
                if !flow {
                    self.open_block(K::BlockMappingStart)?;
                }
                self.allow_simple_key = !flow;
                self.remove_simple_key()?;
                self.push_indicator(K::Key, 1);
            }
            ':' if flow || next_blank => self.fetch_value()?,
            '*' | '&' => {
                self.save_simple_key()?;
                self.allow_simple_key = false;
                let t = self.scan_anchor(if c == '*' { K::Alias } else { K::Anchor })?;
                self.tokens.push_back(t);
            }
            '!' => {
                self.save_simple_key()?;
                self.allow_simple_key = false;
                let t = self.scan_tag()?;
                self.tokens.push_back(t);
            }
            '|' | '>' if !flow => {
                self.allow_simple_key = true;
                self.remove_simple_key()?;
                let t = self.scan_block_scalar(c == '>')?;
                self.tokens.push_back(t);
            }
            '\'' | '"' => {
                self.save_simple_key()?;
                self.allow_simple_key = false;
                let t = self.scan_flow_scalar(c == '"')?;
                self.tokens.push_back(t);
            }
            _ => {
                let plain = !(is_blank(c) || "-?:,[]{}#&*!|>'\"%@`".contains(c))
                    || (!next_blank && (c == '-' || (!flow && matches!(c, '?' | ':'))));
                if !plain {
                    return Err(NotYaml);
                }
                self.save_simple_key()?;
                self.allow_simple_key = false;
                let t = self.scan_plain();
                self.tokens.push_back(t);
            }
        }
        Ok(())
    }

    fn open_block(&mut self, kind: K) -> Res<()> {
        if !self.allow_simple_key {
            return Err(NotYaml);
        }
        if self.add_indent(self.column) {
            self.push(kind);
        }
        Ok(())
    }

    fn fetch_value(&mut self) -> Res<()> {
        if let Some(key) = self.simple_keys.remove(&self.flow_level) {
            let at = key.token_number - self.tokens_taken;
            self.tokens.insert(at, Token::new(K::Key, key.line));
            if self.flow_level == 0 && self.add_indent(key.column) {
                self.tokens.insert(at, Token::new(K::BlockMappingStart, key.line));
            }
            self.allow_simple_key = false;
        } else {
            if self.flow_level == 0 {
                self.open_block(K::BlockMappingStart)?;
            }
            self.allow_simple_key = self.flow_level == 0;
            self.remove_simple_key()?;
        }
        self.push_indicator(K::Value, 1);
        Ok(())
    }

    /// `---` or `...` at the current position, followed by a blank.
    fn at_separator(&self) -> bool {
        let c = self.peek(0);
        (c == '-' || c == '.') && self.peek(1) == c && self.peek(2) == c && is_blank(self.peek(3))
    }

    fn at_document_marker(&self) -> bool {
        self.column == 0 && self.at_separator()
    }

    fn skip_spaces(&mut self) {
        while self.peek(0) == ' ' {
            self.forward(1);
        }
    }

    fn skip_comment(&mut self) {
        if self.peek(0) == '#' {
            self.skip_to_break();
        }
    }

    fn skip_to_break(&mut self) {
        while !is_break_or_end(self.peek(0)) {
            self.forward(1);
        }
    }

    fn scan_to_next_token(&mut self) {
        if self.index == 0 && self.peek(0) == '\u{feff}' {
            self.forward(1);
        }
        loop {
            self.skip_spaces();
            self.skip_comment();
            if self.scan_line_break().is_none() {
                return;
            }
            if self.flow_level == 0 {
                self.allow_simple_key = true;
            }
        }
    }

    fn scan_line_break(&mut self) -> Option<char> {
        let c = self.peek(0);
        match c {
            '\r' | '\n' | '\u{85}' => {
                self.forward(if c == '\r' && self.peek(1) == '\n' { 2 } else { 1 });
                Some('\n')
            }
            '\u{2028}' | '\u{2029}' => {
                self.forward(1);
                Some(c)
            }
            _ => None,
        }
    }

    /// Consumes `[A-Za-z0-9_-]+`.
    fn scan_word(&mut self) -> Res<String> {
        let n = (0..).take_while(|&i| is_word(self.peek(i))).count();
        if n == 0 {
            return Err(NotYaml);
        }
        Ok(self.take(n))
    }

    fn scan_ignored_line(&mut self) -> Res<()> {
        self.skip_spaces();
        self.skip_comment();
        if !is_break_or_end(self.peek(0)) {
            return Err(NotYaml);
        }
        self.scan_line_break();
        Ok(())
    }

    fn scan_directive(&mut self) -> Res<Token> {
        let mut t = Token::new(K::Directive, self.line);
        self.forward(1);
        t.text = self.scan_word()?;
        if !is_space_or_end(self.peek(0)) {
            return Err(NotYaml);
        }
        match t.text.as_str() {
            "YAML" => {
                self.skip_spaces();
                t.extra = self.scan_number()?;
                if self.peek(0) != '.' {
                    return Err(NotYaml);
                }
                self.forward(1);
                self.scan_number()?;
            }
            "TAG" => {
                self.skip_spaces();
                t.handle = Some(self.scan_tag_handle()?);
                if self.peek(0) != ' ' {
                    return Err(NotYaml);
                }
                self.skip_spaces();
                t.extra = self.scan_tag_uri()?;
            }
            _ => self.skip_to_break(),
        }
        if !is_space_or_end(self.peek(0)) {
            return Err(NotYaml);
        }
        self.scan_ignored_line()?;
        Ok(t)
    }

    fn scan_number(&mut self) -> Res<String> {
        let n = (0..).take_while(|&i| self.peek(i).is_ascii_digit()).count();
        if n == 0 {
            return Err(NotYaml);
        }
        Ok(self.take(n))
    }

    fn scan_anchor(&mut self, kind: K) -> Res<Token> {
        let mut t = Token::new(kind, self.line);
        self.forward(1);
        t.text = self.scan_word()?;
        let c = self.peek(0);
        if !is_blank(c) && !"?:,]}%@`".contains(c) {
            return Err(NotYaml);
        }
        Ok(t)
    }

    fn scan_tag(&mut self) -> Res<Token> {
        let mut t = Token::new(K::Tag, self.line);
        let c = self.peek(1);
        if c == '<' {
            self.forward(2);
            t.text = self.scan_tag_uri()?;
            if self.peek(0) != '>' {
                return Err(NotYaml);
            }
            self.forward(1);
        } else if is_blank(c) {
            t.text = "!".into();
            self.forward(1);
        } else {
            let use_handle =
                (1..).map(|i| self.peek(i)).take_while(|&c| !is_space_or_end(c)).any(|c| c == '!');
            t.handle = Some(if use_handle {
                self.scan_tag_handle()?
            } else {
                self.forward(1);
                "!".into()
            });
            t.text = self.scan_tag_uri()?;
        }
        if !is_space_or_end(self.peek(0)) {
            return Err(NotYaml);
        }
        Ok(t)
    }

    fn scan_tag_handle(&mut self) -> Res<String> {
        if self.peek(0) != '!' {
            return Err(NotYaml);
        }
        let mut n = 1;
        if self.peek(1) != ' ' {
            n += (1..).take_while(|&i| is_word(self.peek(i))).count();
            if self.peek(n) != '!' {
                return Err(NotYaml);
            }
            n += 1;
        }
        Ok(self.take(n))
    }

    fn scan_tag_uri(&mut self) -> Res<String> {
        let mut out = String::new();
        loop {
            let c = self.peek(0);
            if c == '%' {
                let mut bytes = Vec::new();
                while self.peek(0) == '%' {
                    self.forward(1);
                    bytes.push(self.scan_hex(2)? as u8);
                }
                out.push_str(&String::from_utf8(bytes).map_err(|_| NotYaml)?);
            } else if c.is_ascii_alphanumeric() || "-;/?:@&=+$,_.!~*'()[]".contains(c) {
                out.push(c);
                self.forward(1);
            } else {
                break;
            }
        }
        if out.is_empty() {
            return Err(NotYaml);
        }
        Ok(out)
    }

    fn scan_hex(&mut self, n: usize) -> Res<u32> {
        if !(0..n).all(|i| self.peek(i).is_ascii_hexdigit()) {
            return Err(NotYaml);
        }
        u32::from_str_radix(&self.take(n), 16).map_err(|_| NotYaml)
    }

    fn scan_block_scalar(&mut self, folded: bool) -> Res<Token> {
        let mut t = Token::new(K::Scalar, self.line);
        self.forward(1);

        // Indicators: chomping (`+`/`-`) and explicit indentation, in either order.
        let mut keep: Option<bool> = None;
        let mut increment: Option<isize> = None;
        for _ in 0..2 {
            match self.peek(0) {
                c @ ('+' | '-') if keep.is_none() => {
                    keep = Some(c == '+');
                    self.forward(1);
                }
                c @ '0'..='9' if increment.is_none() => {
                    if c == '0' {
                        return Err(NotYaml);
                    }
                    increment = Some(c as isize - '0' as isize);
                    self.forward(1);
                }
                _ => break,
            }
        }
        if !is_space_or_end(self.peek(0)) {
            return Err(NotYaml);
        }
        self.scan_ignored_line()?;

        let min_indent = (self.indent + 1).max(1);
        let mut breaks = String::new();
        let indent = match increment {
            Some(n) => {
                let indent = min_indent + n - 1;
                self.scan_block_breaks(indent, &mut breaks);
                indent
            }
            None => {
                let mut max_indent = 0;
                loop {
                    if self.peek(0) == ' ' {
                        self.forward(1);
                        max_indent = max_indent.max(self.column);
                    } else if let Some(b) = self.scan_line_break() {
                        breaks.push(b);
                    } else {
                        break;
                    }
                }
                min_indent.max(max_indent)
            }
        };

        let out = &mut t.text;
        let mut line_break: Option<char> = None;
        while self.column == indent && self.peek(0) != '\0' {
            out.push_str(&breaks);
            let leading_text = !matches!(self.peek(0), ' ' | '\t');
            while !is_break_or_end(self.peek(0)) {
                out.push(self.peek(0));
                self.forward(1);
            }
            line_break = self.scan_line_break();
            breaks.clear();
            self.scan_block_breaks(indent, &mut breaks);
            if self.column != indent || self.peek(0) == '\0' {
                break;
            }
            let foldable = folded
                && line_break == Some('\n')
                && leading_text
                && !matches!(self.peek(0), ' ' | '\t');
            if foldable {
                if breaks.is_empty() {
                    out.push(' ');
                }
            } else {
                out.extend(line_break);
            }
        }
        if keep != Some(false) {
            out.extend(line_break);
        }
        if keep == Some(true) {
            out.push_str(&breaks);
        }
        Ok(t)
    }

    fn scan_block_breaks(&mut self, indent: isize, out: &mut String) {
        loop {
            while self.column < indent && self.peek(0) == ' ' {
                self.forward(1);
            }
            match self.scan_line_break() {
                Some(b) => out.push(b),
                None => return,
            }
        }
    }

    fn scan_flow_scalar(&mut self, double: bool) -> Res<Token> {
        let mut t = Token::new(K::Scalar, self.line);
        let quote = self.peek(0);
        self.forward(1);
        self.scan_flow_text(double, &mut t.text)?;
        while self.peek(0) != quote {
            self.scan_flow_spaces(&mut t.text)?;
            self.scan_flow_text(double, &mut t.text)?;
        }
        self.forward(1);
        Ok(t)
    }

    fn scan_flow_text(&mut self, double: bool, out: &mut String) -> Res<()> {
        loop {
            let mut c = self.peek(0);
            while !is_blank(c) && !matches!(c, '\'' | '"' | '\\') {
                out.push(c);
                self.forward(1);
                c = self.peek(0);
            }
            match (double, c) {
                (false, '\'') if self.peek(1) == '\'' => {
                    out.push('\'');
                    self.forward(2);
                }
                (true, '\'') | (false, '"' | '\\') => {
                    out.push(c);
                    self.forward(1);
                }
                (true, '\\') => {
                    self.forward(1);
                    self.scan_escape(out)?;
                }
                _ => return Ok(()),
            }
        }
    }

    fn scan_escape(&mut self, out: &mut String) -> Res<()> {
        let c = self.peek(0);
        let simple = match c {
            '0' => '\0',
            'a' => '\x07',
            'b' => '\x08',
            't' | '\t' => '\t',
            'n' => '\n',
            'v' => '\x0b',
            'f' => '\x0c',
            'r' => '\r',
            'e' => '\x1b',
            ' ' | '"' | '\\' | '/' => c,
            'N' => '\u{85}',
            '_' => '\u{a0}',
            'L' => '\u{2028}',
            'P' => '\u{2029}',
            'x' | 'u' | 'U' => {
                self.forward(1);
                let code = self.scan_hex(match c {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                })?;
                // Python allows lone surrogates here; Rust strings can't hold them.
                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                return Ok(());
            }
            c if is_break(c) => {
                self.scan_line_break();
                return self.scan_flow_breaks(out);
            }
            _ => return Err(NotYaml),
        };
        out.push(simple);
        self.forward(1);
        Ok(())
    }

    fn scan_flow_spaces(&mut self, out: &mut String) -> Res<()> {
        let n = (0..).take_while(|&i| matches!(self.peek(i), ' ' | '\t')).count();
        let spaces = self.take(n);
        if self.peek(0) == '\0' {
            return Err(NotYaml);
        }
        match self.scan_line_break() {
            Some(b) => {
                let mut breaks = String::new();
                self.scan_flow_breaks(&mut breaks)?;
                if b != '\n' {
                    out.push(b);
                } else if breaks.is_empty() {
                    out.push(' ');
                }
                out.push_str(&breaks);
            }
            None => out.push_str(&spaces),
        }
        Ok(())
    }

    fn scan_flow_breaks(&mut self, out: &mut String) -> Res<()> {
        loop {
            if self.at_separator() {
                return Err(NotYaml);
            }
            while matches!(self.peek(0), ' ' | '\t') {
                self.forward(1);
            }
            match self.scan_line_break() {
                Some(b) => out.push(b),
                None => return Ok(()),
            }
        }
    }

    fn scan_plain(&mut self) -> Token {
        let mut t = Token::new(K::Scalar, self.line);
        t.plain = true;
        let flow = self.flow_level > 0;
        let indent = self.indent + 1;
        let mut spaces = String::new();
        loop {
            if self.peek(0) == '#' {
                break;
            }
            let mut n = 0;
            loop {
                let c = self.peek(n);
                let next = self.peek(n + 1);
                if is_blank(c)
                    || (c == ':' && (is_blank(next) || (flow && ",[]{}".contains(next))))
                    || (flow && ",?[]{}".contains(c))
                {
                    break;
                }
                n += 1;
            }
            if n == 0 {
                break;
            }
            self.allow_simple_key = false;
            t.text.push_str(&spaces);
            t.text.push_str(&self.take(n));
            spaces = self.scan_plain_spaces();
            if spaces.is_empty() || self.peek(0) == '#' || (!flow && self.column < indent) {
                break;
            }
        }
        t
    }

    fn scan_plain_spaces(&mut self) -> String {
        let n = (0..).take_while(|&i| self.peek(i) == ' ').count();
        let spaces = self.take(n);
        let Some(line_break) = self.scan_line_break() else {
            return spaces;
        };
        self.allow_simple_key = true;
        if self.at_separator() {
            return String::new();
        }
        let mut breaks = String::new();
        loop {
            if self.peek(0) == ' ' {
                self.forward(1);
            } else if let Some(b) = self.scan_line_break() {
                breaks.push(b);
                if self.at_separator() {
                    return String::new();
                }
            } else {
                break;
            }
        }
        if line_break != '\n' {
            breaks.insert(0, line_break);
        } else if breaks.is_empty() {
            breaks.push(' ');
        }
        breaks
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

enum Event {
    StreamStart,
    StreamEnd,
    DocumentStart,
    DocumentEnd,
    Alias(String),
    Scalar { anchor: Option<String>, tag: Option<String>, implicit: bool, value: String },
    SequenceStart { anchor: Option<String>, tag: Option<String> },
    SequenceEnd,
    MappingStart { anchor: Option<String>, tag: Option<String> },
    MappingEnd,
}

#[derive(Clone, Copy)]
enum State {
    StreamStart,
    ImplicitDocumentStart,
    DocumentStart,
    DocumentEnd,
    DocumentContent,
    BlockNode,
    BlockSequenceFirstEntry,
    BlockSequenceEntry,
    IndentlessSequenceEntry,
    BlockMappingFirstKey,
    BlockMappingKey,
    BlockMappingValue,
    FlowSequenceFirstEntry,
    FlowSequenceEntry,
    FlowSequenceEntryMappingKey,
    FlowSequenceEntryMappingValue,
    FlowSequenceEntryMappingEnd,
    FlowMappingFirstKey,
    FlowMappingKey,
    FlowMappingValue,
    FlowMappingEmptyValue,
    End,
}

struct Parser {
    scan: Scanner,
    current: Option<Event>,
    tag_handles: HashMap<String, String>,
    states: Vec<State>,
    marks: Vec<usize>,
    state: State,
    /// Set while the current flow mapping's keys sit on the line that opened it.
    inline_flow_key: bool,
}

fn empty_scalar() -> Event {
    Event::Scalar { anchor: None, tag: None, implicit: true, value: String::new() }
}

impl Parser {
    fn peek_event(&mut self) -> Res<&Event> {
        if self.current.is_none() {
            self.current = Some(self.advance()?);
        }
        self.current.as_ref().ok_or(NotYaml)
    }

    fn get_event(&mut self) -> Res<Event> {
        self.peek_event()?;
        self.current.take().ok_or(NotYaml)
    }

    fn pop_state(&mut self) {
        self.state = self.states.pop().unwrap_or(State::End);
    }

    fn node_then(&mut self, next: State, block: bool, indentless: bool) -> Res<Event> {
        self.states.push(next);
        self.parse_node(block, indentless)
    }

    fn empty_then(&mut self, next: State) -> Res<Event> {
        self.state = next;
        Ok(empty_scalar())
    }

    fn close(&mut self, event: Event) -> Res<Event> {
        self.scan.get_token()?;
        self.pop_state();
        self.marks.pop();
        Ok(event)
    }

    fn open(&mut self) -> Res<()> {
        let t = self.scan.get_token()?;
        self.marks.push(t.line);
        Ok(())
    }

    fn advance(&mut self) -> Res<Event> {
        use State as S;
        match self.state {
            S::StreamStart => {
                self.scan.get_token()?;
                self.state = S::ImplicitDocumentStart;
                Ok(Event::StreamStart)
            }
            S::ImplicitDocumentStart => {
                if self.scan.next_is(&[K::Directive, K::DocumentStart, K::StreamEnd])? {
                    return self.parse_document_start();
                }
                self.reset_tag_handles();
                self.states.push(S::DocumentEnd);
                self.state = S::BlockNode;
                Ok(Event::DocumentStart)
            }
            S::DocumentStart => self.parse_document_start(),
            S::DocumentEnd => {
                if self.scan.next_is(&[K::DocumentEnd])? {
                    self.scan.get_token()?;
                }
                self.state = S::DocumentStart;
                Ok(Event::DocumentEnd)
            }
            S::DocumentContent => {
                let empty = [K::Directive, K::DocumentStart, K::DocumentEnd, K::StreamEnd];
                if self.scan.next_is(&empty)? {
                    self.pop_state();
                    return Ok(empty_scalar());
                }
                self.parse_node(true, false)
            }
            S::BlockNode => self.parse_node(true, false),
            S::BlockSequenceFirstEntry => {
                self.open()?;
                self.parse_block_sequence_entry()
            }
            S::BlockSequenceEntry => self.parse_block_sequence_entry(),
            S::IndentlessSequenceEntry => {
                if self.scan.next_is(&[K::BlockEntry])? {
                    self.scan.get_token()?;
                    if self.scan.next_is(&[K::BlockEntry, K::Key, K::Value, K::BlockEnd])? {
                        return self.empty_then(S::IndentlessSequenceEntry);
                    }
                    return self.node_then(S::IndentlessSequenceEntry, true, false);
                }
                self.pop_state();
                Ok(Event::SequenceEnd)
            }
            S::BlockMappingFirstKey => {
                self.open()?;
                self.parse_block_mapping_key()
            }
            S::BlockMappingKey => self.parse_block_mapping_key(),
            S::BlockMappingValue => {
                if !self.scan.next_is(&[K::Value])? {
                    return self.empty_then(S::BlockMappingKey);
                }
                self.scan.get_token()?;
                if self.scan.next_is(&[K::Key, K::Value, K::BlockEnd])? {
                    return self.empty_then(S::BlockMappingKey);
                }
                self.node_then(S::BlockMappingKey, true, true)
            }
            S::FlowSequenceFirstEntry => {
                self.open()?;
                self.parse_flow_sequence_entry(true)
            }
            S::FlowSequenceEntry => self.parse_flow_sequence_entry(false),
            S::FlowSequenceEntryMappingKey => {
                self.scan.get_token()?;
                if self.scan.next_is(&[K::Value, K::FlowEntry, K::FlowSequenceEnd])? {
                    return self.empty_then(S::FlowSequenceEntryMappingValue);
                }
                self.node_then(S::FlowSequenceEntryMappingValue, false, false)
            }
            S::FlowSequenceEntryMappingValue => {
                if !self.scan.next_is(&[K::Value])? {
                    return self.empty_then(S::FlowSequenceEntryMappingEnd);
                }
                self.scan.get_token()?;
                if self.scan.next_is(&[K::FlowEntry, K::FlowSequenceEnd])? {
                    return self.empty_then(S::FlowSequenceEntryMappingEnd);
                }
                self.node_then(S::FlowSequenceEntryMappingEnd, false, false)
            }
            S::FlowSequenceEntryMappingEnd => {
                self.state = S::FlowSequenceEntry;
                self.scan.next_kind()?;
                Ok(Event::MappingEnd)
            }
            S::FlowMappingFirstKey => {
                self.open()?;
                self.parse_flow_mapping_key(true)
            }
            S::FlowMappingKey => self.parse_flow_mapping_key(false),
            S::FlowMappingValue => {
                if !self.scan.next_is(&[K::Value])? {
                    return self.empty_then(S::FlowMappingKey);
                }
                self.scan.get_token()?;
                if self.scan.next_is(&[K::FlowEntry, K::FlowMappingEnd])? {
                    return self.empty_then(S::FlowMappingKey);
                }
                self.node_then(S::FlowMappingKey, false, false)
            }
            S::FlowMappingEmptyValue => {
                self.scan.next_kind()?;
                self.empty_then(S::FlowMappingKey)
            }
            S::End => Err(NotYaml),
        }
    }

    fn reset_tag_handles(&mut self) {
        self.tag_handles = HashMap::from([
            ("!".to_string(), "!".to_string()),
            ("!!".to_string(), "tag:yaml.org,2002:".to_string()),
        ]);
    }

    fn parse_document_start(&mut self) -> Res<Event> {
        while self.scan.next_is(&[K::DocumentEnd])? {
            self.scan.get_token()?;
        }
        if self.scan.next_is(&[K::StreamEnd])? {
            self.scan.get_token()?;
            self.state = State::End;
            return Ok(Event::StreamEnd);
        }

        let mut version_seen = false;
        let mut handles: HashMap<String, String> = HashMap::new();
        while self.scan.next_is(&[K::Directive])? {
            let t = self.scan.get_token()?;
            match t.text.as_str() {
                "YAML" => {
                    if version_seen || t.extra.trim_start_matches('0') != "1" {
                        return Err(NotYaml);
                    }
                    version_seen = true;
                }
                "TAG" if handles.insert(t.handle.unwrap_or_default(), t.extra).is_some() => {
                    return Err(NotYaml);
                }
                _ => {}
            }
        }
        self.reset_tag_handles();
        self.tag_handles.extend(handles);

        if !self.scan.next_is(&[K::DocumentStart])? {
            return Err(NotYaml);
        }
        self.scan.get_token()?;
        self.states.push(State::DocumentEnd);
        self.state = State::DocumentContent;
        Ok(Event::DocumentStart)
    }

    fn parse_node(&mut self, block: bool, indentless: bool) -> Res<Event> {
        if self.scan.next_is(&[K::Alias])? {
            let t = self.scan.get_token()?;
            self.pop_state();
            return Ok(Event::Alias(t.text));
        }

        let (mut anchor, mut raw_tag) = (None, None);
        if self.scan.next_is(&[K::Anchor])? {
            anchor = Some(self.scan.get_token()?.text);
            if self.scan.next_is(&[K::Tag])? {
                raw_tag = Some(self.scan.get_token()?);
            }
        } else if self.scan.next_is(&[K::Tag])? {
            raw_tag = Some(self.scan.get_token()?);
            if self.scan.next_is(&[K::Anchor])? {
                anchor = Some(self.scan.get_token()?.text);
            }
        }
        let tag = match raw_tag {
            None => None,
            Some(Token { handle: None, text, .. }) => Some(text),
            Some(Token { handle: Some(h), text, .. }) => {
                Some(format!("{}{text}", self.tag_handles.get(&h).ok_or(NotYaml)?))
            }
        };
        let untagged = tag.as_deref().is_none_or(|t| t == "!");

        match self.scan.next_kind()? {
            Some(K::BlockEntry) if indentless => {
                self.state = State::IndentlessSequenceEntry;
                Ok(Event::SequenceStart { anchor, tag })
            }
            Some(K::Scalar) => {
                let t = self.scan.get_token()?;
                self.pop_state();
                let implicit = (t.plain && tag.is_none()) || tag.as_deref() == Some("!");
                Ok(Event::Scalar { anchor, tag, implicit, value: t.text })
            }
            Some(K::FlowSequenceStart) => {
                self.state = State::FlowSequenceFirstEntry;
                Ok(Event::SequenceStart { anchor, tag })
            }
            Some(K::FlowMappingStart) => {
                self.state = State::FlowMappingFirstKey;
                Ok(Event::MappingStart { anchor, tag })
            }
            Some(K::BlockSequenceStart) if block => {
                self.state = State::BlockSequenceFirstEntry;
                Ok(Event::SequenceStart { anchor, tag })
            }
            Some(K::BlockMappingStart) if block => {
                self.state = State::BlockMappingFirstKey;
                Ok(Event::MappingStart { anchor, tag })
            }
            _ if anchor.is_some() || tag.is_some() => {
                self.pop_state();
                Ok(Event::Scalar { anchor, tag, implicit: untagged, value: String::new() })
            }
            _ => Err(NotYaml),
        }
    }

    fn parse_block_sequence_entry(&mut self) -> Res<Event> {
        match self.scan.next_kind()? {
            Some(K::BlockEntry) => {
                self.scan.get_token()?;
                if self.scan.next_is(&[K::BlockEntry, K::BlockEnd])? {
                    return self.empty_then(State::BlockSequenceEntry);
                }
                self.node_then(State::BlockSequenceEntry, true, false)
            }
            Some(K::BlockEnd) => self.close(Event::SequenceEnd),
            _ => Err(NotYaml),
        }
    }

    fn parse_block_mapping_key(&mut self) -> Res<Event> {
        match self.scan.next_kind()? {
            Some(K::Key) => {
                self.scan.get_token()?;
                if self.scan.next_is(&[K::Key, K::Value, K::BlockEnd])? {
                    return self.empty_then(State::BlockMappingValue);
                }
                self.node_then(State::BlockMappingValue, true, true)
            }
            Some(K::BlockEnd) => self.close(Event::MappingEnd),
            _ => Err(NotYaml),
        }
    }

    fn parse_flow_sequence_entry(&mut self, first: bool) -> Res<Event> {
        if !self.scan.next_is(&[K::FlowSequenceEnd])? {
            if !first {
                if !self.scan.next_is(&[K::FlowEntry])? {
                    return Err(NotYaml);
                }
                self.scan.get_token()?;
            }
            match self.scan.next_kind()? {
                Some(K::Key) => {
                    self.state = State::FlowSequenceEntryMappingKey;
                    return Ok(Event::MappingStart { anchor: None, tag: None });
                }
                Some(K::FlowSequenceEnd) => {}
                _ => return self.node_then(State::FlowSequenceEntry, false, false),
            }
        }
        self.close(Event::SequenceEnd)
    }

    fn parse_flow_mapping_key(&mut self, first: bool) -> Res<Event> {
        let same_line = first && {
            let line = self.scan.next_line()?;
            self.marks.last() == Some(&line)
        };
        // Deliberately inspects the queue without scanning further.
        let queued = !self.scan.tokens.is_empty()
            && self.scan.tokens.iter().zip([K::FlowEntry, K::Key]).all(|(t, k)| t.kind == k);
        self.inline_flow_key = same_line || queued;

        if !self.scan.next_is(&[K::FlowMappingEnd])? {
            if !first {
                if !self.scan.next_is(&[K::FlowEntry])? {
                    return Err(NotYaml);
                }
                self.scan.get_token()?;
            }
            match self.scan.next_kind()? {
                Some(K::Key) => {
                    self.scan.get_token()?;
                    if self.scan.next_is(&[K::Value, K::FlowEntry, K::FlowMappingEnd])? {
                        return self.empty_then(State::FlowMappingValue);
                    }
                    return self.node_then(State::FlowMappingValue, false, false);
                }
                Some(K::FlowMappingEnd) => {}
                _ => return self.node_then(State::FlowMappingEmptyValue, false, false),
            }
        }
        self.close(Event::MappingEnd)
    }
}

// ---------------------------------------------------------------------------
// Composer
// ---------------------------------------------------------------------------

type NodeId = usize;

#[derive(Clone)]
enum Body {
    Scalar(Rc<str>),
    Sequence(Vec<NodeId>),
    Mapping(Vec<(NodeId, NodeId)>),
    /// A string-valued mapping entry, annotated with its key and line number.
    Tagged {
        key: Rc<str>,
        value: Rc<str>,
        tag: Cow<'static, str>,
        line: usize,
    },
}

struct Node {
    tag: Cow<'static, str>,
    body: Body,
    line: usize,
    flattened: bool,
}

const STR: &str = "tag:yaml.org,2002:str";
const SEQ: &str = "tag:yaml.org,2002:seq";
const MAP: &str = "tag:yaml.org,2002:map";

struct Composer {
    parser: Parser,
    nodes: Vec<Node>,
    anchors: HashMap<String, NodeId>,
}

impl Composer {
    fn add(&mut self, tag: Cow<'static, str>, body: Body) -> NodeId {
        self.nodes.push(Node { tag, body, line: 0, flattened: false });
        self.nodes.len() - 1
    }

    fn single_document(&mut self) -> Res<Option<NodeId>> {
        self.parser.get_event()?;
        let mut document = None;
        if !matches!(self.parser.peek_event()?, Event::StreamEnd) {
            self.parser.get_event()?;
            document = Some(self.compose(0)?);
            self.parser.get_event()?;
        }
        match self.parser.peek_event()? {
            Event::StreamEnd => Ok(document),
            _ => Err(NotYaml),
        }
    }

    fn compose(&mut self, depth: usize) -> Res<NodeId> {
        if depth > MAX_DEPTH {
            return Err(NotYaml);
        }
        // Read before peeking at the event: the scanner's position is the whole point.
        let line = if self.parser.inline_flow_key {
            *self.parser.marks.last().ok_or(NotYaml)?
        } else {
            self.parser.scan.line
        };

        let id = self.compose_node(depth)?;
        self.nodes[id].line = line + 1;
        if self.nodes[id].tag.ends_with(":map") {
            self.parser.inline_flow_key = false;
            return self.tag_values(id);
        }
        Ok(id)
    }

    fn compose_node(&mut self, depth: usize) -> Res<NodeId> {
        match self.parser.get_event()? {
            Event::Alias(name) => self.anchors.get(&name).copied().ok_or(NotYaml),
            Event::Scalar { anchor, tag, implicit, value } => {
                let tag = match tag {
                    Some(t) if t != "!" => Cow::Owned(t),
                    _ if implicit => Cow::Borrowed(resolve(&value)),
                    _ => Cow::Borrowed(STR),
                };
                let id = self.add(tag, Body::Scalar(value.into()));
                self.anchor(anchor, id)?;
                Ok(id)
            }
            Event::SequenceStart { anchor, tag } => {
                let id = self.add(collection_tag(tag, SEQ), Body::Sequence(vec![]));
                self.anchor(anchor, id)?;
                while !matches!(self.parser.peek_event()?, Event::SequenceEnd) {
                    let child = self.compose(depth + 1)?;
                    if let Body::Sequence(v) = &mut self.nodes[id].body {
                        v.push(child);
                    }
                }
                self.parser.get_event()?;
                Ok(id)
            }
            Event::MappingStart { anchor, tag } => {
                let id = self.add(collection_tag(tag, MAP), Body::Mapping(vec![]));
                self.anchor(anchor, id)?;
                while !matches!(self.parser.peek_event()?, Event::MappingEnd) {
                    let key = self.compose(depth + 1)?;
                    let value = self.compose(depth + 1)?;
                    if let Body::Mapping(v) = &mut self.nodes[id].body {
                        v.push((key, value));
                    }
                }
                self.parser.get_event()?;
                Ok(id)
            }
            _ => Err(NotYaml),
        }
    }

    fn anchor(&mut self, name: Option<String>, id: NodeId) -> Res<()> {
        let duplicate = name.is_some_and(|n| self.anchors.insert(n, id).is_some());
        if duplicate {
            return Err(NotYaml);
        }
        Ok(())
    }

    /// Copies a mapping, annotating its string values with where they came from.
    fn tag_values(&mut self, id: NodeId) -> Res<NodeId> {
        let Body::Mapping(pairs) = &self.nodes[id].body else {
            return Err(NotYaml);
        };
        let mut tagged = pairs.clone();
        for (key, value) in &mut tagged {
            let node = &self.nodes[*value];
            if !(node.tag.ends_with(":str") || node.tag.ends_with(":binary")) {
                continue;
            }
            let Body::Scalar(text) = &node.body else {
                return Err(NotYaml);
            };
            let Body::Scalar(key_text) = &self.nodes[*key].body else {
                return Err(NotYaml); // unhashable key
            };
            let body = Body::Tagged {
                key: key_text.clone(),
                value: text.clone(),
                tag: node.tag.clone(),
                line: node.line,
            };
            *value = self.add(Cow::Borrowed(MAP), body);
        }
        let tag = self.nodes[id].tag.clone();
        Ok(self.add(tag, Body::Mapping(tagged)))
    }
}

fn collection_tag(tag: Option<String>, default: &'static str) -> Cow<'static, str> {
    match tag {
        Some(t) if t != "!" => Cow::Owned(t),
        _ => Cow::Borrowed(default),
    }
}

/// YAML 1.1 implicit typing of plain scalars.
fn resolve(value: &str) -> &'static str {
    static FLOAT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?x)^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?
            |\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?
            |[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*
            |[-+]?\.(?:inf|Inf|INF)
            |\.(?:nan|NaN|NAN))$",
        )
        .unwrap()
    });
    static INT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?x)^(?:[-+]?0b[0-1_]+
            |[-+]?0[0-7_]+
            |[-+]?(?:0|[1-9][0-9_]*)
            |[-+]?0x[0-9a-fA-F_]+
            |[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$",
        )
        .unwrap()
    });
    static TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?x)^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}
            |[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}
             (?:[Tt]|[\ \t]+)[0-9]{1,2}
             :[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?
             (?:[\ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)$",
        )
        .unwrap()
    });

    match value.as_bytes().first() {
        None => "tag:yaml.org,2002:null",
        Some(b'0'..=b'9' | b'-' | b'+' | b'.') => {
            if FLOAT.is_match(value) {
                "tag:yaml.org,2002:float"
            } else if INT.is_match(value) {
                "tag:yaml.org,2002:int"
            } else if TIMESTAMP.is_match(value) {
                "tag:yaml.org,2002:timestamp"
            } else {
                STR
            }
        }
        _ => match value {
            "yes" | "Yes" | "YES" | "no" | "No" | "NO" | "true" | "True" | "TRUE" | "false"
            | "False" | "FALSE" | "on" | "On" | "ON" | "off" | "Off" | "OFF" => {
                "tag:yaml.org,2002:bool"
            }
            "~" | "null" | "Null" | "NULL" => "tag:yaml.org,2002:null",
            "<<" => "tag:yaml.org,2002:merge",
            "=" => "tag:yaml.org,2002:value",
            _ => STR,
        },
    }
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Hash)]
struct Item {
    key: Rc<str>,
    value: String,
    binary: bool,
    line: usize,
}

enum Value {
    Item(Item),
    Children(Vec<usize>),
    Other,
}

/// Dictionary keys, equal when Python would consider them equal.
#[derive(PartialEq, Eq, Hash)]
enum Key {
    Text(Rc<str>),
    Number(u64),
    Other(String, Rc<str>),
}

struct Constructor {
    nodes: Vec<Node>,
    values: Vec<Value>,
    /// `None` while a node is still being built.
    built: HashMap<NodeId, Option<usize>>,
}

impl Constructor {
    fn build(&mut self, id: NodeId) -> Res<usize> {
        if let Some(&built) = self.built.get(&id) {
            return built.ok_or(NotYaml); // `None`: the node contains itself
        }
        self.built.insert(id, None);
        let value = self.build_new(id)?;
        self.values.push(value);
        let v = self.values.len() - 1;
        self.built.insert(id, Some(v));
        Ok(v)
    }

    fn build_new(&mut self, id: NodeId) -> Res<Value> {
        let node = &self.nodes[id];
        let kind = node.tag.strip_prefix("tag:yaml.org,2002:").ok_or(NotYaml)?;
        match (&node.body, kind) {
            (Body::Tagged { key, value, tag, line }, _) => {
                let (value, binary) = match &**tag {
                    STR => (value.to_string(), false),
                    "tag:yaml.org,2002:binary" if value.is_ascii() => {
                        let raw = a2b_base64(value.as_bytes()).ok_or(NotYaml)?;
                        (b2a_base64(&raw), true)
                    }
                    _ => return Err(NotYaml),
                };
                Ok(Value::Item(Item { key: key.clone(), value, binary, line: *line }))
            }
            (Body::Scalar(_), "null" | "bool" | "int" | "float" | "timestamp" | "str") => {
                Ok(Value::Other)
            }
            (Body::Scalar(s), "binary") if s.is_ascii() => {
                a2b_base64(s.as_bytes()).map(|_| Value::Other).ok_or(NotYaml)
            }
            (Body::Sequence(items), "seq") => {
                let items = items.clone();
                Ok(Value::Children(items.into_iter().map(|i| self.build(i)).collect::<Res<_>>()?))
            }
            (Body::Sequence(items), "omap" | "pairs") => {
                let mut out = Vec::new();
                for item in items.clone() {
                    let Body::Mapping(pairs) = &self.nodes[item].body else {
                        return Err(NotYaml);
                    };
                    let &[(k, v)] = pairs.as_slice() else {
                        return Err(NotYaml);
                    };
                    out.push(self.build(k)?);
                    out.push(self.build(v)?);
                }
                Ok(Value::Children(out))
            }
            (Body::Mapping(_), "map" | "set") => {
                let is_set = kind == "set";
                let merged_text = self.merged_text(id);
                self.flatten(id, 0)?;
                let Body::Mapping(pairs) = &self.nodes[id].body else {
                    return Err(NotYaml);
                };
                let mut index: HashMap<Key, usize> = HashMap::new();
                let mut out: Vec<usize> = Vec::new();
                for (k, v) in pairs.clone() {
                    let key = self.key(k)?;
                    let value = self.build(v)?;
                    let at = *index.entry(key).or_insert(out.len());
                    if at == out.len() {
                        out.push(value);
                    } else {
                        out[at] = value;
                    }
                }
                if let Some(text) = merged_text {
                    return self.build_new(text);
                }
                Ok(if is_set { Value::Other } else { Value::Children(out) })
            }
            _ => Err(NotYaml),
        }
    }

    fn key(&self, id: NodeId) -> Res<Key> {
        let node = &self.nodes[id];
        let Body::Scalar(text) = &node.body else {
            return Err(NotYaml); // unhashable
        };
        let kind = node.tag.strip_prefix("tag:yaml.org,2002:").ok_or(NotYaml)?;
        Ok(match kind {
            "str" => Key::Text(text.clone()),
            // In Python, `True == 1` and `1 == 1.0`.
            "bool" => {
                let on = matches!(text.to_lowercase().as_str(), "yes" | "true" | "on");
                Key::Number(f64::from(on as u8).to_bits())
            }
            "null" => Key::Other(kind.into(), "".into()),
            "int" | "float" => match text.replace('_', "").parse::<f64>() {
                Ok(n) => Key::Number((n + 0.0).to_bits()),
                _ => Key::Other("number".into(), text.clone()),
            },
            "binary" | "timestamp" => Key::Other(kind.into(), text.clone()),
            _ => return Err(NotYaml),
        })
    }

    /// The value of `<<: text`, if a mapping has that. It's an error in YAML, but the original
    /// turns text into mappings before merging, and so ends up with just the text.
    fn merged_text(&self, id: NodeId) -> Option<NodeId> {
        let Body::Mapping(pairs) = &self.nodes[id].body else { return None };
        let is_merge = |(k, _): &&(NodeId, NodeId)| {
            self.nodes[*k].tag == "tag:yaml.org,2002:merge" && !self.nodes[id].flattened
        };
        let (_, value) = pairs.iter().rev().find(is_merge)?;
        matches!(self.nodes[*value].body, Body::Tagged { .. }).then_some(*value)
    }

    /// Resolves `<<` merge keys.
    fn flatten(&mut self, id: NodeId, depth: usize) -> Res<()> {
        if self.nodes[id].flattened {
            return Ok(());
        }
        if depth > MAX_DEPTH {
            return Err(NotYaml);
        }
        let Body::Mapping(pairs) = &self.nodes[id].body else {
            return Err(NotYaml);
        };
        let pairs = pairs.clone();

        let mut merges: Vec<(Rc<str>, NodeId)> = Vec::new();
        let mut own = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            match &*self.nodes[k].tag {
                "tag:yaml.org,2002:value" => {
                    self.nodes[k].tag = Cow::Borrowed(STR);
                    own.push((k, v));
                }
                "tag:yaml.org,2002:merge" => {
                    let Body::Scalar(text) = self.nodes[k].body.clone() else {
                        return Err(NotYaml);
                    };
                    match merges.iter_mut().find(|(t, _)| *t == text) {
                        Some(m) => m.1 = v,
                        None => merges.push((text, v)),
                    }
                }
                _ => own.push((k, v)),
            }
        }
        if !merges.is_empty() {
            let mut sources = Vec::new();
            for (_, v) in merges {
                match &self.nodes[v].body {
                    Body::Mapping(_) => sources.push(v),
                    Body::Sequence(items) => sources.extend(items.iter().rev()),
                    Body::Tagged { .. } => {}
                    _ => return Err(NotYaml),
                }
            }
            let mut merged = Vec::new();
            let mut seen = HashSet::new();
            for source in sources {
                self.flatten(source, depth + 1)?;
                let Body::Mapping(pairs) = &self.nodes[source].body else {
                    return Err(NotYaml);
                };
                merged.extend(pairs.iter().filter(|(k, _)| seen.insert(*k)));
            }
            merged.extend(own);
            self.nodes[id].body = Body::Mapping(merged);
        }
        self.nodes[id].flattened = true;
        Ok(())
    }
}

/// Every string that is the value of a mapping entry, breadth first.
fn string_values(content: &str) -> Res<Vec<Item>> {
    let mut composer = Composer {
        parser: Parser {
            scan: Scanner::new(content)?,
            current: None,
            tag_handles: HashMap::new(),
            states: vec![],
            marks: vec![],
            state: State::StreamStart,
            inline_flow_key: false,
        },
        nodes: vec![],
        anchors: HashMap::new(),
    };
    let Some(root) = composer.single_document()? else {
        return Ok(vec![]);
    };

    let mut c = Constructor { nodes: composer.nodes, values: vec![], built: HashMap::new() };
    let root = c.build(root)?;

    let mut out = Vec::new();
    let mut queue = VecDeque::from([root]);
    let mut visited = 0;
    while let Some(v) = queue.pop_front() {
        visited += 1;
        if visited > MAX_VISITED {
            return Err(NotYaml);
        }
        match &c.values[v] {
            Value::Item(item) => out.push(item.clone()),
            Value::Children(children) => queue.extend(children),
            Value::Other => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_values_and_keeps_comments() {
        let got = transform("a: one # note\nb:\n  c: 'tw\"o'\n  d: 5\n").unwrap();
        assert_eq!(got, ["a: \"one\" # note", "", "c: \"tw\\\"o\""]);
    }

    #[test]
    fn rejects_what_pyyaml_rejects() {
        for bad in ["a: b\n---\nc: d\n", "a: !Ref x\n", "a: {{ x }}\n", "a: 'b\n", "\ta: b\n"] {
            assert!(transform(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sequences_of_scalars_are_not_values() {
        assert!(transform("a:\n- one\n- two\n").unwrap().is_empty());
    }

    #[test]
    fn inline_mappings_report_their_opening_line() {
        assert_eq!(transform("x: {a: b, c: d}\n").unwrap(), ["a: \"b\"", "c: \"d\""]);
    }

    #[test]
    fn binary_values_stay_encoded() {
        assert_eq!(transform("a: !!binary |\n  Zm9v\n  YmFy\n").unwrap(), ["a: \"Zm9vYmFy\""]);
    }
}
