//! Selections: which fields must hold which values.

use crate::event::{value_text, Event, Gaps};
use anyhow::{bail, ensure, Context, Result};
use memchr::memmem::Finder;
use regex::Regex;
use serde_json::Value;
use serde_yaml_ng::Value as Yaml;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::net::IpAddr;

/// An event prepared for matching. Sigma ignores case, so every value is
/// lowercased once here instead of once per rule.
pub struct View<'a> {
    event: &'a Event,
    /// Fields in name order, lowercased when a rule first asks. Most rules
    /// look at one or two, and command lines can be long.
    fields: Vec<(&'a str, &'a Value, OnceCell<String>)>,
}

struct Text<'a> {
    raw: Cow<'a, str>,
    lower: &'a str,
}

impl<'a> View<'a> {
    pub fn new(event: &'a Event) -> Self {
        let fields = event.fields.iter().filter(|(_, v)| !v.is_null());
        View { event, fields: fields.map(|(k, v)| (k.as_str(), v, OnceCell::new())).collect() }
    }

    pub fn category(&self) -> &str {
        &self.event.category
    }

    /// Whether nobody can say what this field holds.
    pub(super) fn hidden(&self, field: &str) -> bool {
        self.event.gaps.hide(field) && !self.fields.iter().any(|(name, ..)| *name == field)
    }

    fn get(&self, field: &str) -> Option<Text<'_>> {
        let i = self.fields.binary_search_by_key(&field, |(name, ..)| name).ok()?;
        let (_, value, lower) = &self.fields[i];
        let raw = value_text(value)?;
        let lower = lower.get_or_init(|| raw.to_lowercase());
        Some(Text { raw, lower })
    }
}

/// The outcome of a test. `None`: the event's source could not tell.
pub type Verdict = Option<bool>;

/// True if all are, false as soon as one is.
pub fn all(verdicts: impl Iterator<Item = Verdict>) -> Verdict {
    let mut out = Some(true);
    for v in verdicts {
        match v {
            Some(false) => return Some(false),
            None => out = None,
            Some(true) => {}
        }
    }
    out
}

/// True as soon as one is.
pub fn any(verdicts: impl Iterator<Item = Verdict>) -> Verdict {
    all(verdicts.map(|v| v.map(|v| !v))).map(|v| !v)
}

#[derive(Debug)]
pub enum Selection {
    /// Map: every field must match.
    All(Vec<FieldMatch>),
    /// List: any entry may match.
    Any(Vec<Selection>),
}

impl Selection {
    pub fn compile(value: &Yaml) -> Result<Selection> {
        match value {
            Yaml::Mapping(m) => {
                ensure!(!m.is_empty(), "empty selection");
                let fields = m
                    .iter()
                    .map(|(k, v)| {
                        let key = k.as_str().context("field names must be strings")?;
                        FieldMatch::compile(key, v).with_context(|| format!("in field '{key}'"))
                    })
                    .collect::<Result<_>>()?;
                Ok(Selection::All(fields))
            }
            Yaml::Sequence(items) => {
                ensure!(!items.is_empty(), "empty selection");
                Ok(Selection::Any(items.iter().map(Selection::compile).collect::<Result<_>>()?))
            }
            Yaml::Null => bail!("null is not a valid keyword"),
            keyword => Ok(Selection::All(vec![FieldMatch::compile("", keyword)?])),
        }
    }

    pub fn eval(&self, view: &View) -> Verdict {
        match self {
            Selection::All(fields) => all(fields.iter().map(|f| f.eval(view))),
            Selection::Any(items) => any(items.iter().map(|s| s.eval(view))),
        }
    }

    /// What can come out for events with these gaps.
    pub fn outcomes(&self, gaps: Gaps) -> Outcomes {
        match self {
            Selection::All(fields) => Outcomes::all(fields.iter().map(|f| match &f.field {
                Some(name) if gaps.hide(name) => Outcomes::UNKNOWN,
                Some(_) if f.matchers.iter().all(|m| matches!(m, Matcher::Field(_, other) if gaps.hide(other))) => {
                    Outcomes::UNKNOWN
                }
                _ => Outcomes::KNOWN,
            })),
            Selection::Any(items) => Outcomes::any(items.iter().map(|s| s.outcomes(gaps))),
        }
    }

    /// Lists the field values behind a match.
    pub fn explain(&self, view: &View, out: &mut Vec<String>) {
        if self.eval(view) != Some(true) {
            return;
        }
        match self {
            Selection::All(fields) => fields.iter().for_each(|f| f.explain(view, out)),
            Selection::Any(items) => items.iter().for_each(|s| s.explain(view, out)),
        }
    }
}

/// Every way a test can come out, for telling whether a rule can fire at all.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Outcomes {
    pub yes: bool,
    pub no: bool,
    pub unknown: bool,
}

impl Outcomes {
    const YES: Outcomes = Outcomes { yes: true, no: false, unknown: false };
    const KNOWN: Outcomes = Outcomes { yes: true, no: true, unknown: false };
    const UNKNOWN: Outcomes = Outcomes { yes: false, no: false, unknown: true };

    pub fn not(self) -> Outcomes {
        Outcomes { yes: self.no, no: self.yes, unknown: self.unknown }
    }

    pub fn all(items: impl Iterator<Item = Outcomes>) -> Outcomes {
        items.fold(Outcomes::YES, |a, b| Outcomes {
            yes: a.yes && b.yes,
            no: a.no || b.no,
            unknown: (a.unknown && (b.yes || b.unknown)) || (a.yes && b.unknown),
        })
    }

    pub fn any(items: impl Iterator<Item = Outcomes>) -> Outcomes {
        Outcomes::all(items.map(Outcomes::not)).not()
    }

    /// At least `n` of them.
    pub fn at_least(n: usize, items: &[Outcomes]) -> Outcomes {
        match n {
            1 => Outcomes::any(items.iter().copied()),
            n if n == items.len() => Outcomes::all(items.iter().copied()),
            n => Outcomes { yes: items.iter().filter(|o| o.yes).count() >= n, no: true, unknown: true },
        }
    }
}

#[derive(Debug)]
pub struct FieldMatch {
    /// `None` is a keyword search across every field.
    field: Option<String>,
    require_all: bool,
    matchers: Vec<Matcher>,
}

#[derive(Debug)]
enum Matcher {
    /// Lowercase text without wildcards. Most values are this, and it is far
    /// cheaper than a regex.
    Literal(Anchor, Finder<'static>),
    CasedLiteral(Anchor, Finder<'static>),
    Regex(Regex),
    Field(Anchor, String),
    AnyOf(Vec<Matcher>),
    Null,
    Exists(bool),
    Compare(Cmp, f64),
    Cidr(IpAddr, u8),
}

#[derive(Debug, Clone, Copy)]
enum Cmp {
    Lt,
    Lte,
    Gt,
    Gte,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Anchor {
    Exact,
    Contains,
    Start,
    End,
}

#[derive(Clone, Copy)]
enum Mode {
    Text,
    Regex,
    Cidr,
    Compare(Cmp),
    Exists,
    FieldRef,
}

#[derive(Clone, Copy, PartialEq)]
enum Base64 {
    Plain,
    AnyOffset,
}

#[derive(Default, Clone, Copy)]
struct TextOptions {
    cased: bool,
    windash: bool,
    wide: bool,
    base64: Option<Base64>,
}

impl FieldMatch {
    fn compile(key: &str, value: &Yaml) -> Result<FieldMatch> {
        let mut parts = key.split('|');
        let field = parts.next().filter(|f| !f.is_empty()).map(str::to_string);

        // Keywords search inside values. Named fields compare the whole value.
        let mut anchor = if field.is_none() { Anchor::Contains } else { Anchor::Exact };
        let mut mode = Mode::Text;
        let mut options = TextOptions::default();
        let mut require_all = false;
        let mut re_flags = String::new();
        for modifier in parts {
            match modifier {
                "contains" => anchor = Anchor::Contains,
                "startswith" => anchor = Anchor::Start,
                "endswith" => anchor = Anchor::End,
                "re" => mode = Mode::Regex,
                "i" | "m" | "s" if matches!(mode, Mode::Regex) => re_flags.push_str(modifier),
                "cidr" => mode = Mode::Cidr,
                "lt" => mode = Mode::Compare(Cmp::Lt),
                "lte" => mode = Mode::Compare(Cmp::Lte),
                "gt" => mode = Mode::Compare(Cmp::Gt),
                "gte" => mode = Mode::Compare(Cmp::Gte),
                "exists" => mode = Mode::Exists,
                "fieldref" => mode = Mode::FieldRef,
                "all" => require_all = true,
                "cased" => options.cased = true,
                "windash" => options.windash = true,
                "wide" | "utf16le" => options.wide = true,
                "base64" => options.base64 = Some(Base64::Plain),
                "base64offset" => options.base64 = Some(Base64::AnyOffset),
                other => bail!("unsupported modifier '{other}'"),
            }
        }
        ensure!(!options.wide || options.base64.is_some(), "wide is only supported with base64");

        let values = match value {
            Yaml::Sequence(items) => items.iter().collect(),
            single => vec![single],
        };
        ensure!(!values.is_empty(), "empty value list");
        let matchers = values
            .into_iter()
            .map(|v| {
                if let Mode::Exists = mode {
                    return Ok(Matcher::Exists(v.as_bool().context("exists needs true or false")?));
                }
                let Some(text) = scalar_text(v)? else {
                    return Ok(Matcher::Null);
                };
                Ok(match mode {
                    Mode::Text => text_matcher(&text, anchor, options)?,
                    Mode::Regex if re_flags.is_empty() => Matcher::Regex(Regex::new(&text)?),
                    Mode::Regex => Matcher::Regex(Regex::new(&format!("(?{re_flags}){text}"))?),
                    Mode::Compare(op) => Matcher::Compare(op, text.parse()?),
                    Mode::FieldRef => Matcher::Field(anchor, text),
                    Mode::Cidr => {
                        let (ip, bits) = text.split_once('/').context("cidr needs address/bits")?;
                        let (ip, bits): (IpAddr, u8) = (ip.parse()?, bits.parse()?);
                        ensure!(bits <= if ip.is_ipv4() { 32 } else { 128 }, "bad cidr prefix");
                        Matcher::Cidr(ip, bits)
                    }
                    Mode::Exists => unreachable!("handled above"),
                })
            })
            .collect::<Result<_>>()?;
        Ok(FieldMatch { field, require_all, matchers })
    }

    fn eval(&self, view: &View) -> Verdict {
        if self.field.as_ref().is_some_and(|f| view.hidden(f)) {
            return None;
        }
        if self.field.as_ref().is_some_and(|f| view.event.is_cut(f)) {
            return self.holds_with_any_end(view);
        }
        let holds = self.holds(view);
        // A comparison with a field that the source cannot tell stays open,
        // unless another value of the list already fits. A search in all fields
        // cannot find what the server does not keep.
        let open = match &self.field {
            Some(_) => self.matchers.iter().any(|m| matches!(m, Matcher::Field(_, other) if view.hidden(other))),
            None => view.event.gaps.has(Gaps::UNKEPT),
        };
        if open && !(holds && !self.require_all) {
            return None;
        }
        Some(holds)
    }

    /// The same for a text whose end is missing: only what is certain counts.
    fn holds_with_any_end(&self, view: &View) -> Verdict {
        let text = self.field.as_ref().and_then(|f| view.get(f))?;
        let tests = self.matchers.iter().map(|m| m.test_beginning(&text));
        if self.require_all { all(tests) } else { any(tests) }
    }

    fn holds(&self, view: &View) -> bool {
        let test = |m: &Matcher| match &self.field {
            Some(f) => m.test(view.get(f).as_ref(), view),
            None => view.fields.iter().any(|(f, ..)| m.test(view.get(f).as_ref(), view)),
        };
        if self.require_all {
            self.matchers.iter().all(test)
        } else {
            self.matchers.iter().any(test)
        }
    }

    fn explain(&self, view: &View, out: &mut Vec<String>) {
        let mut add = |name: &str| {
            let value = view.event.text(name).unwrap_or("(missing)".into());
            let value = if value.is_empty() { "(empty)".into() } else { value };
            let line = format!("{name} = {value}");
            if !out.contains(&line) {
                out.push(line);
            }
        };
        match &self.field {
            Some(f) => add(f),
            None => {
                for name in view.event.fields.keys() {
                    if self.matchers.iter().any(|m| m.test(view.get(name).as_ref(), view)) {
                        add(name);
                    }
                }
            }
        }
    }
}

impl Matcher {
    fn test(&self, value: Option<&Text>, view: &View) -> bool {
        match (self, value) {
            (Matcher::Null, v) => v.is_none_or(|t| t.raw.is_empty()),
            (Matcher::Exists(want), v) => v.is_some() == *want,
            (_, None) => false,
            (Matcher::Literal(anchor, needle), Some(t)) => compare(*anchor, t.lower, needle),
            (Matcher::CasedLiteral(anchor, needle), Some(t)) => compare(*anchor, &t.raw, needle),
            (Matcher::Regex(re), Some(t)) => re.is_match(&t.raw),
            (Matcher::Field(anchor, other), Some(t)) => view
                .get(other)
                .is_some_and(|o| compare(*anchor, t.lower, &Finder::new(o.lower))),
            (Matcher::AnyOf(items), v) => items.iter().any(|m| m.test(v, view)),
            (Matcher::Compare(op, rhs), Some(t)) => {
                t.raw.trim().parse::<f64>().is_ok_and(|n| match op {
                    Cmp::Lt => n < *rhs,
                    Cmp::Lte => n <= *rhs,
                    Cmp::Gt => n > *rhs,
                    Cmp::Gte => n >= *rhs,
                })
            }
            (Matcher::Cidr(net, bits), Some(t)) => {
                t.raw.trim().parse().is_ok_and(|ip: IpAddr| in_cidr(ip, *net, *bits))
            }
        }
    }
}

impl Matcher {
    /// What a test says about a text of which only the beginning is known.
    fn test_beginning(&self, text: &Text) -> Verdict {
        let known = |anchor: Anchor, text: &str, needle: &Finder| {
            let (text, wanted) = (text.as_bytes(), needle.needle());
            match anchor {
                Anchor::Contains => needle.find(text).map(|_| true),
                Anchor::Start if text.starts_with(wanted) => Some(true),
                Anchor::Start | Anchor::Exact if !wanted.starts_with(text) => Some(false),
                _ => None,
            }
        };
        match self {
            Matcher::Null => Some(false),
            Matcher::Exists(want) => Some(*want),
            Matcher::Literal(anchor, needle) => known(*anchor, text.lower, needle),
            Matcher::CasedLiteral(anchor, needle) => known(*anchor, &text.raw, needle),
            Matcher::AnyOf(items) => any(items.iter().map(|m| m.test_beginning(text))),
            Matcher::Regex(_) | Matcher::Field(..) | Matcher::Compare(..) | Matcher::Cidr(..) => None,
        }
    }
}

fn compare(anchor: Anchor, text: &str, needle: &Finder) -> bool {
    let text = text.as_bytes();
    match anchor {
        Anchor::Exact => text == needle.needle(),
        Anchor::Start => text.starts_with(needle.needle()),
        Anchor::End => text.ends_with(needle.needle()),
        Anchor::Contains => needle.find(text).is_some(),
    }
}

fn scalar_text(value: &Yaml) -> Result<Option<String>> {
    Ok(match value {
        Yaml::Null => None,
        Yaml::String(s) => Some(s.clone()),
        Yaml::Bool(b) => Some(b.to_string()),
        Yaml::Number(n) => Some(n.to_string()),
        _ => bail!("expected a plain value"),
    })
}

fn in_cidr(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    // ::ffff:10.0.0.1 is 10.0.0.1 as far as the network is concerned.
    match (ip.to_canonical(), net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0);
            a.to_bits() & mask == b.to_bits() & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX.checked_shl(128 - bits as u32).unwrap_or(0);
            a.to_bits() & mask == b.to_bits() & mask
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Glob {
    Char(char),
    AnyText,
    AnyChar,
}

/// Reads a Sigma string: `*` and `?` are wildcards, `\*`, `\?` and `\\` are
/// escapes, and any other backslash is literal.
fn parse_glob(text: &str) -> Vec<Glob> {
    let mut out = Vec::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(match c {
            '\\' => match chars.next_if(|n| matches!(n, '*' | '?' | '\\')) {
                Some(escaped) => Glob::Char(escaped),
                None => Glob::Char('\\'),
            },
            '*' => Glob::AnyText,
            '?' => Glob::AnyChar,
            other => Glob::Char(other),
        });
    }
    out
}

fn literal(glob: &[Glob]) -> Option<String> {
    glob.iter().map(|g| if let Glob::Char(c) = g { Some(*c) } else { None }).collect()
}

fn text_matcher(text: &str, mut anchor: Anchor, options: TextOptions) -> Result<Matcher> {
    let mut glob = parse_glob(text);
    if let Some(kind) = options.base64 {
        let plain = literal(&glob).context("base64 values cannot contain wildcards")?;
        let bytes: Vec<u8> = if options.wide {
            plain.encode_utf16().flat_map(u16::to_le_bytes).collect()
        } else {
            plain.into_bytes()
        };
        let encoded = match kind {
            Base64::Plain => vec![base64(&bytes)],
            Base64::AnyOffset => base64_offsets(&bytes),
        };
        // Case carries meaning in base64, so these always compare exactly.
        let items = encoded.iter().map(|e| Matcher::CasedLiteral(anchor, finder(e))).collect();
        return Ok(Matcher::AnyOf(items));
    }

    // `*\x.exe` is just "ends with \x.exe".
    if glob.first() == Some(&Glob::AnyText) {
        glob.remove(0);
        anchor = match anchor {
            Anchor::Exact | Anchor::End => Anchor::End,
            Anchor::Start | Anchor::Contains => Anchor::Contains,
        };
    }
    if glob.last() == Some(&Glob::AnyText) {
        glob.pop();
        anchor = match anchor {
            Anchor::Exact | Anchor::Start => Anchor::Start,
            Anchor::End | Anchor::Contains => Anchor::Contains,
        };
    }
    let has_dash = options.windash && glob.iter().any(|g| matches!(g, Glob::Char('-' | '/')));
    match literal(&glob) {
        Some(plain) if !has_dash && options.cased => {
            Ok(Matcher::CasedLiteral(anchor, finder(&plain)))
        }
        Some(plain) if !has_dash => Ok(Matcher::Literal(anchor, finder(&plain.to_lowercase()))),
        _ => Ok(Matcher::Regex(glob_regex(&glob, anchor, options)?)),
    }
}

fn finder(text: &str) -> Finder<'static> {
    Finder::new(text).into_owned()
}

fn glob_regex(glob: &[Glob], anchor: Anchor, options: TextOptions) -> Result<Regex> {
    let word = |g: Option<&Glob>| matches!(g, Some(Glob::Char(c)) if c.is_alphanumeric());
    let mut out = String::from(if options.cased { "(?s)" } else { "(?is)" });
    if matches!(anchor, Anchor::Exact | Anchor::Start) {
        out.push_str(r"\A");
    }
    for (i, g) in glob.iter().enumerate() {
        match g {
            Glob::AnyText => out.push_str(".*"),
            Glob::AnyChar => out.push('.'),
            // Windows tools accept several dash characters and '/' for options.
            Glob::Char('-' | '/')
                if options.windash
                    && word(glob.get(i + 1))
                    && !word(i.checked_sub(1).and_then(|p| glob.get(p))) =>
            {
                out.push_str("[-/\u{2013}\u{2014}\u{2015}]")
            }
            Glob::Char(c) => out.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
    }
    if matches!(anchor, Anchor::Exact | Anchor::End) {
        out.push_str(r"\z");
    }
    Ok(Regex::new(&out)?)
}

/// Whether `name` matches a condition pattern such as `selection_*`.
pub fn name_matches(pattern: &str, name: &str) -> Result<bool> {
    let options = TextOptions { cased: true, ..Default::default() };
    Ok(glob_regex(&parse_glob(pattern), Anchor::Exact, options)?.is_match(name))
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let at = |i: usize| *chunk.get(i).unwrap_or(&0) as usize;
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            let c = if i <= chunk.len() { ALPHABET[bits >> (18 - 6 * i) & 63] } else { b'=' };
            out.push(c as char);
        }
    }
    out
}

/// The text's base64 form depends on its position modulo 3 in the encoded
/// data. Returns the stable middle part for each of the three positions.
fn base64_offsets(bytes: &[u8]) -> Vec<String> {
    (0..3)
        .map(|shift| {
            let mut padded = vec![b' '; shift];
            padded.extend_from_slice(bytes);
            let encoded = base64(&padded);
            let start = [0, 2, 3][shift];
            let end = encoded.len() - [0, 3, 2][padded.len() % 3];
            encoded[start..end.max(start)].to_string()
        })
        .collect()
}
