//! Port of the INI transformer: CPython's `configparser` plus the way
//! detect-secrets recovers line numbers from its output.
//!
//! The original tries this on *every* file. Most fail on the first real line.

use crate::filters::is_ini_nextline_pragma;
use crate::pytext::{rstrip, splitlines, strip};
use std::collections::{HashMap, HashSet};

type Section = Vec<(String, String)>;

/// Any `configparser.Error`. The caller falls back to the raw lines.
#[derive(Debug)]
pub struct NotIni;

/// Returns the file rewritten as `key = "value"` lines, at their original line numbers.
/// `add_header` treats a section-less file (such as `.env`) as one `[global]` section.
pub fn transform(content: &str, add_header: bool) -> Result<Vec<String>, NotIni> {
    let (defaults, sections) = parse(content, add_header)?;
    if sections.is_empty() {
        return Err(NotIni);
    }

    let mut finder =
        LineFinder { lines: content.split_inclusive('\n').map(strip).collect(), start: 0 };
    let mut out: Vec<String> = Vec::new();

    for section in std::iter::once(None).chain(sections.iter().map(Some)) {
        let mut items = defaults.clone();
        let mut index: HashMap<String, usize> =
            items.iter().enumerate().map(|(i, (k, _))| (k.clone(), i)).collect();
        for (key, value) in section.into_iter().flatten() {
            match index.get(key) {
                Some(&i) => items[i].1 = value.clone(),
                None => {
                    index.insert(key.clone(), items.len());
                    items.push((key.clone(), value.clone()));
                }
            }
        }

        // `ConfigParser.items` interpolates the whole section before yielding anything.
        let mut resolved = Vec::with_capacity(items.len());
        for (key, value) in &items {
            let mut acc = String::new();
            interpolate(&mut acc, value, &items, &index, 1)?;
            resolved.push((key, acc));
        }

        for (key, value) in resolved {
            for (value, line_number) in finder.find(key, &value) {
                if value.is_empty() {
                    continue;
                }
                while out.len() + 1 < line_number {
                    out.push(String::new());
                }
                if is_ini_nextline_pragma(&value) {
                    out.push(value);
                    continue;
                }
                let mut v = value.as_str();
                let first = v.chars().next().unwrap();
                if matches!(first, '\'' | '"') && v.ends_with(first) {
                    v = if v.len() > 1 { &v[1..v.len() - 1] } else { "" };
                }
                out.push(format!("{key} = \"{}\"", v.replace('"', "\\\"")));
            }
        }
    }
    Ok(out)
}

/// `ConfigParser._read` with default settings and case-preserving option names.
/// Bails at the first error, since any error rejects the whole file.
fn parse(content: &str, add_header: bool) -> Result<(Section, Vec<Section>), NotIni> {
    const DEFAULT: &str = "DEFAULT";

    struct Raw<'a> {
        name: &'a str,
        options: Vec<(String, Vec<&'a str>)>,
    }
    let mut sections: Vec<Raw> = vec![Raw { name: DEFAULT, options: vec![] }];
    let mut names: HashSet<&str> = HashSet::new();
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    let mut current: Option<usize> = None;
    let mut in_option = false;
    let mut indent_level = 0;

    if add_header {
        sections.push(Raw { name: "global", options: vec![] });
        names.insert("global");
        current = Some(1);
    }

    for line in content.split_inclusive('\n') {
        let value = strip(line);
        let is_comment = value.starts_with(['#', ';']);
        if value.is_empty() || is_comment {
            if let (false, Some(cur), true) = (is_comment, current, in_option) {
                sections[cur].options.last_mut().unwrap().1.push("");
            }
            continue;
        }

        let indent = line.chars().take_while(|&c| crate::pytext::is_space(c)).count();
        if let (Some(cur), true, true) = (current, in_option, indent > indent_level) {
            sections[cur].options.last_mut().unwrap().1.push(value);
            continue;
        }
        indent_level = indent;

        if let Some(end) = value.rfind(']').filter(|&e| e >= 2 && value.starts_with('[')) {
            let name = &value[1..end];
            current = Some(if name == DEFAULT {
                0
            } else {
                if !names.insert(name) {
                    return Err(NotIni);
                }
                sections.push(Raw { name, options: vec![] });
                sections.len() - 1
            });
            in_option = false;
            continue;
        }

        let cur = current.ok_or(NotIni)?;
        let delim = value.find(['=', ':']).ok_or(NotIni)?;
        let key = rstrip(&value[..delim]);
        if key.is_empty() || !seen.insert((cur, key.to_string())) {
            return Err(NotIni);
        }
        sections[cur].options.push((key.to_string(), vec![strip(&value[delim + 1..])]));
        in_option = true;
    }

    debug_assert_eq!(sections[0].name, DEFAULT);
    let mut joined = sections.into_iter().map(|s| {
        s.options
            .into_iter()
            .map(|(k, v)| (k, rstrip(&v.join("\n")).to_string()))
            .collect::<Section>()
    });
    let defaults = joined.next().unwrap();
    Ok((defaults, joined.collect()))
}

/// `BasicInterpolation._interpolate_some`
fn interpolate(
    acc: &mut String,
    mut rest: &str,
    items: &Section,
    index: &HashMap<String, usize>,
    depth: usize,
) -> Result<(), NotIni> {
    if depth > 10 {
        return Err(NotIni);
    }
    while let Some(p) = rest.find('%') {
        acc.push_str(&rest[..p]);
        rest = &rest[p + 1..];
        if let Some(r) = rest.strip_prefix('%') {
            acc.push('%');
            rest = r;
        } else if let Some(r) = rest.strip_prefix('(') {
            let end = r.find(')').filter(|&e| e > 0).ok_or(NotIni)?;
            rest = r[end + 1..].strip_prefix('s').ok_or(NotIni)?;
            let value = &items[*index.get(&r[..end]).ok_or(NotIni)?].1;
            if value.contains('%') {
                interpolate(acc, value, items, index, depth + 1)?;
            } else {
                acc.push_str(value);
            }
        } else {
            return Err(NotIni);
        }
    }
    acc.push_str(rest);
    Ok(())
}

/// Walks the file alongside the parsed values to work out where each one came from.
/// This mirrors the original's heuristics exactly, including giving up on the rest of
/// the file once a key can't be located.
struct LineFinder<'a> {
    lines: Vec<&'a str>,
    start: usize,
}

impl LineFinder<'_> {
    fn find(&mut self, key: &str, values: &str) -> Vec<(String, usize)> {
        let wanted: Vec<&str> = splitlines(values)
            .into_iter()
            .enumerate()
            .filter(|(i, l)| *i == 0 || !l.is_empty())
            .map(|(_, l)| l)
            .collect();
        if wanted.is_empty() {
            return vec![];
        }

        let mut next = 0;
        let mut out = Vec::new();
        for offset in 0..self.lines.len() - self.start {
            let line = self.lines[self.start + offset];
            let line_number = self.start + offset + 1;
            if is_ini_nextline_pragma(line) {
                out.push((line.to_string(), line_number));
                continue;
            }
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if next == 0 {
                if is_assignment(line, key, wanted[0]) {
                    out.push((wanted[0].to_string(), line_number));
                    next = 1;
                }
                continue;
            }
            if next == wanted.len() {
                self.start += offset.max(1);
                return out;
            }
            out.push((wanted[next].to_string(), line_number));
            next += 1;
        }
        self.start = self.lines.len();
        out
    }
}

/// Matches `^\s*{key}[ :=]+{value}`.
fn is_assignment(line: &str, key: &str, value: &str) -> bool {
    let Some(rest) = line.strip_prefix(key) else {
        return false;
    };
    let seps = rest.bytes().take_while(|b| matches!(b, b' ' | b':' | b'=')).count();
    (1..=seps).any(|n| rest[n..].starts_with(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_line_numbers() {
        let got = transform("[a]\n# note\nkey = value\n\nmulti =\n  one\n  two\n", false).unwrap();
        assert_eq!(got, ["", "", "key = \"value\"", "", "", "multi = \"one\"", "multi = \"two\""]);
    }

    #[test]
    fn rejects_non_ini() {
        assert!(transform("import os\n", false).is_err());
        assert!(transform("[a]\nb = 1\nb = 2\n", false).is_err());
        assert!(transform("[a]\nb = 50%\n", false).is_err());
        assert!(transform("# only a comment\n", false).is_err());
    }

    #[test]
    fn interpolates() {
        let got = transform("[a]\nx = 1\ny = %(x)s0\n", false).unwrap();
        // The interpolated text no longer matches the source line, so `y` is not located.
        assert_eq!(got, ["", "x = \"1\""]);
    }

    #[test]
    fn env_files_need_a_header() {
        assert!(transform("A=b\n", false).is_err());
        assert_eq!(transform("A='b'\n", true).unwrap(), ["A = \"b\""]);
    }
}
