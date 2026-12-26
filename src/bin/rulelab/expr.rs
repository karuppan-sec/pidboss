//! What a query asks for, independent of the language it was written in, and
//! how to write that down as a Sigma detection.

use serde_yaml_ng::{Mapping, Value as Yaml};

/// Why a query cannot be converted.
pub type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Part {
    Char(char),
    /// Any text, also none.
    Any,
    /// Any single character.
    One,
}

pub type Pattern = Vec<Part>;

pub fn literal(text: &str) -> Pattern {
    text.chars().map(Part::Char).collect()
}

/// `text` with anything around it.
pub fn containing(text: &str) -> Pattern {
    let mut p = vec![Part::Any];
    p.extend(literal(text));
    p.push(Part::Any);
    p
}

#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    Like(Pattern),
    /// Ignores case, as Sigma does elsewhere.
    Regex(String),
    /// `lt`, `lte`, `gt` or `gte`.
    Compare(&'static str, String),
    Cidr(String),
    Exists(bool),
    /// Missing or empty.
    Empty,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    True,
    False,
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    /// An empty field name searches everywhere in the event.
    Test(String, Op),
}

impl Expr {
    pub fn test(field: &str, op: Op) -> Expr {
        Expr::Test(field.to_string(), op)
    }

    pub fn and(items: Vec<Expr>) -> Expr {
        let mut out = Vec::new();
        for item in items {
            match item {
                Expr::True => {}
                Expr::False => return Expr::False,
                Expr::And(inner) => out.extend(inner),
                other => out.push(other),
            }
        }
        match out.len() {
            0 => Expr::True,
            1 => out.remove(0),
            _ => Expr::And(out),
        }
    }

    pub fn or(items: Vec<Expr>) -> Expr {
        let mut out = Vec::new();
        for item in items {
            match item {
                Expr::False => {}
                Expr::True => return Expr::True,
                Expr::Or(inner) => out.extend(inner),
                other => out.push(other),
            }
        }
        match out.len() {
            0 => Expr::False,
            1 => out.remove(0),
            _ => Expr::Or(out),
        }
    }

    pub fn negate(self) -> Expr {
        match self {
            Expr::True => Expr::False,
            Expr::False => Expr::True,
            Expr::Not(inner) => *inner,
            other => Expr::Not(Box::new(other)),
        }
    }

    /// Replaces every test.
    pub fn map(self, f: &mut dyn FnMut(String, Op) -> Result<Expr>) -> Result<Expr> {
        let all = |items: Vec<Expr>, f: &mut dyn FnMut(String, Op) -> Result<Expr>| {
            items.into_iter().map(|e| e.map(f)).collect::<Result<Vec<_>>>()
        };
        Ok(match self {
            Expr::And(items) => Expr::and(all(items, f)?),
            Expr::Or(items) => Expr::or(all(items, f)?),
            Expr::Not(inner) => inner.map(f)?.negate(),
            Expr::Test(field, op) => f(field, op)?,
            other => other,
        })
    }

    /// The exact values that `field` is limited to, if all of `self` is.
    fn values_of(&self, fields: &[&str]) -> Option<Vec<String>> {
        match self {
            Expr::Test(f, Op::Like(p)) if fields.contains(&f.as_str()) => {
                p.iter().map(|c| if let Part::Char(c) = c { Some(*c) } else { None }).collect::<Option<String>>().map(|v| vec![v])
            }
            Expr::Or(items) => {
                let all: Option<Vec<_>> = items.iter().map(|e| e.values_of(fields)).collect();
                Some(all?.concat())
            }
            _ => None,
        }
    }

    /// Splits off which events a query is about, such as `EventCode=1`. A
    /// query that joins several kinds with "or" becomes several rules.
    pub fn split_on(self, fields: &[&str]) -> Vec<(Vec<String>, Expr)> {
        if let Some(values) = self.values_of(fields) {
            return vec![(values, Expr::True)];
        }
        match self {
            Expr::And(items) => {
                if let Some(i) = items.iter().position(|e| e.values_of(fields).is_some()) {
                    let values = items[i].values_of(fields).unwrap_or_default();
                    let rest = items.into_iter().enumerate().filter(|(j, _)| *j != i).map(|(_, e)| e);
                    return vec![(values, Expr::and(rest.collect()))];
                }
                let splits = |e: &Expr| matches!(e, Expr::Or(o) if o.iter().all(|b| {
                    b.clone().split_on(fields).iter().all(|(v, _)| !v.is_empty())
                }));
                if let Some(i) = items.iter().position(splits) {
                    let mut rest = items;
                    let branches = rest.remove(i).split_on(fields);
                    return branches
                        .into_iter()
                        .map(|(v, e)| {
                            let mut all = vec![e];
                            all.extend(rest.iter().cloned());
                            (v, Expr::and(all))
                        })
                        .collect();
                }
                vec![(Vec::new(), Expr::And(items))]
            }
            Expr::Or(items) => {
                let parts: Vec<_> = items.iter().cloned().flat_map(|e| e.split_on(fields)).collect();
                if parts.iter().all(|(v, _)| !v.is_empty()) {
                    parts
                } else {
                    vec![(Vec::new(), Expr::Or(items))]
                }
            }
            other => vec![(Vec::new(), other)],
        }
    }

    pub fn fields(&self, out: &mut Vec<String>) {
        match self {
            Expr::And(items) | Expr::Or(items) => items.iter().for_each(|e| e.fields(out)),
            Expr::Not(inner) => inner.fields(out),
            Expr::Test(f, _) => out.push(f.clone()),
            _ => {}
        }
    }

    /// Whether an event can match only through something it holds. A rule
    /// made of exclusions alone would fire on nearly everything.
    fn asks_for_something(&self) -> bool {
        match self {
            Expr::And(items) => items.iter().any(Expr::asks_for_something),
            Expr::Or(items) => items.iter().all(Expr::asks_for_something),
            Expr::Test(_, Op::Exists(_) | Op::Empty) => false,
            Expr::Test(..) => true,
            _ => false,
        }
    }
}

/// Writes a pattern the way Sigma reads it.
fn sigma_text(p: &[Part]) -> String {
    let mut out = String::new();
    for (i, part) in p.iter().enumerate() {
        match part {
            Part::Any => out.push('*'),
            Part::One => out.push('?'),
            Part::Char(c @ ('*' | '?')) => {
                out.push('\\');
                out.push(*c);
            }
            Part::Char('\\') => {
                let next = p.get(i + 1);
                let unclear = matches!(next, Some(Part::Any | Part::One | Part::Char('\\' | '*' | '?')));
                out.push_str(if unclear { r"\\" } else { r"\" });
            }
            Part::Char(c) => out.push(*c),
        }
    }
    out
}

/// A field with its modifiers, and the value.
fn entry(field: &str, op: &Op) -> (String, Yaml) {
    let text = |s: String| {
        let number = s.parse::<u64>().ok().filter(|n| field == "EventID" && n.to_string() == s);
        number.map_or(Yaml::String(s), Yaml::from)
    };
    match op {
        Op::Like(p) => {
            let mut p: &[Part] = p;
            let (mut before, mut after) = (false, false);
            while let [Part::Any, rest @ ..] = p {
                (p, before) = (rest, true);
            }
            while let [rest @ .., Part::Any] = p {
                (p, after) = (rest, true);
            }
            if p.is_empty() {
                return if before || after {
                    (format!("{field}|exists"), true.into())
                } else {
                    (field.to_string(), Yaml::Null)
                };
            }
            // A trailing backslash is clear only as an escape.
            let mut value = sigma_text(p);
            if after && matches!(p.last(), Some(Part::Char('\\'))) {
                value.push('\\');
            }
            let end = match (before, after) {
                _ if field.is_empty() => "",
                (true, true) => "|contains",
                (true, false) => "|endswith",
                (false, true) => "|startswith",
                (false, false) => "",
            };
            (format!("{field}{end}"), text(value))
        }
        Op::Regex(re) => (format!("{field}|re|i"), re.clone().into()),
        Op::Compare(how, n) => (format!("{field}|{how}"), text(n.clone())),
        Op::Cidr(net) => (format!("{field}|cidr"), net.clone().into()),
        Op::Exists(yes) => (format!("{field}|exists"), (*yes).into()),
        Op::Empty => (field.to_string(), Yaml::Null),
    }
}

/// One field with one or more alternative values.
fn leaf(e: &Expr) -> Option<(String, Vec<Yaml>)> {
    match e {
        Expr::Test(field, op) => {
            let (key, value) = entry(field, op);
            Some((key, vec![value]))
        }
        Expr::Or(items) => {
            let mut leaves = items.iter().map(leaf);
            let (key, mut values) = leaves.next()??;
            for l in leaves {
                let (k, v) = l?;
                if k != key {
                    return None;
                }
                values.extend(v.into_iter().filter(|v| !values.contains(v)).collect::<Vec<_>>());
            }
            Some((key, values))
        }
        _ => None,
    }
}

fn one_or_list(mut values: Vec<Yaml>) -> Yaml {
    if values.len() == 1 { values.remove(0) } else { Yaml::Sequence(values) }
}

/// Conditions that must all hold, as one selection. `None` if they need more.
fn all_of(items: &[Expr]) -> Option<Mapping> {
    let mut single: Vec<(String, Vec<Vec<Yaml>>)> = Vec::new();
    for item in items {
        let (key, values) = leaf(item).filter(|(key, _)| !key.is_empty())?;
        match single.iter_mut().find(|(k, _)| *k == key) {
            Some((_, all)) => all.push(values),
            None => single.push((key, vec![values])),
        }
    }
    let mut map = Mapping::new();
    for (key, mut all) in single {
        if all.len() == 1 {
            map.insert(key.into(), one_or_list(all.remove(0)));
        } else if all.iter().all(|v| v.len() == 1) {
            map.insert(format!("{key}|all").into(), Yaml::Sequence(all.concat()));
        } else {
            return None;
        }
    }
    Some(map)
}

fn selection(e: &Expr) -> Option<Yaml> {
    let one = |e: &Expr| match e {
        Expr::And(items) => all_of(items),
        other => all_of(std::slice::from_ref(other)),
    };
    if let Some(map) = one(e) {
        return Some(Yaml::Mapping(map));
    }
    if let Some((key, values)) = leaf(e) {
        return key.is_empty().then_some(Yaml::Sequence(values));
    }
    let Expr::Or(items) = e else { return None };
    // Alternatives for the same field belong in one list.
    let mut groups: Vec<(Option<String>, Vec<Expr>)> = Vec::new();
    for item in items {
        let key = leaf(item).map(|(key, _)| key);
        match groups.iter_mut().find(|(k, _)| key.is_some() && *k == key) {
            Some((_, same)) => same.push(item.clone()),
            None => groups.push((key, vec![item.clone()])),
        }
    }
    let maps: Option<Vec<Yaml>> =
        groups.into_iter().map(|(_, same)| one(&Expr::or(same)).map(Yaml::Mapping)).collect();
    maps.map(Yaml::Sequence)
}

struct Writer {
    detection: Mapping,
}

impl Writer {
    fn add(&mut self, kind: &str, value: Yaml) -> String {
        let name = (1..)
            .map(|n| if n == 1 { kind.to_string() } else { format!("{kind}_{n}") })
            .find(|name| !self.detection.contains_key(name.as_str()))
            .unwrap_or_default();
        self.detection.insert(name.clone().into(), value);
        name
    }

    fn write(&mut self, e: &Expr, kind: &str, inner: bool) -> Result<String> {
        if let Some(value) = selection(e) {
            return Ok(self.add(kind, value));
        }
        let parts: Vec<String> = match e {
            Expr::Not(x) => return Ok(format!("not {}", self.write(x, "filter", true)?)),
            Expr::And(items) => {
                // Whatever fits in one selection stays together.
                let (simple, complex): (Vec<_>, Vec<_>) =
                    items.iter().cloned().partition(|i| leaf(i).is_some_and(|(key, _)| !key.is_empty()));
                let mut parts = Vec::new();
                let mut groups: Vec<Vec<Expr>> = Vec::new();
                for item in simple {
                    let fits = |g: &Vec<Expr>| {
                        let mut all = g.clone();
                        all.push(item.clone());
                        all_of(&all).is_some()
                    };
                    match groups.iter_mut().find(|g| fits(g)) {
                        Some(group) => group.push(item),
                        None => groups.push(vec![item]),
                    }
                }
                for group in groups {
                    parts.push(self.write(&Expr::and(group), kind, true)?);
                }
                for item in &complex {
                    parts.push(self.write(item, kind, true)?);
                }
                parts
            }
            Expr::Or(items) => items.iter().map(|i| self.write(i, kind, true)).collect::<Result<_>>()?,
            _ => return Err("has no usable condition".into()),
        };
        let joined = parts.join(if matches!(e, Expr::And(_)) { " and " } else { " or " });
        Ok(if inner && parts.len() > 1 { format!("({joined})") } else { joined })
    }
}

/// The `detection` part of a Sigma rule.
pub fn detection(e: &Expr) -> Result<Mapping> {
    if !e.asks_for_something() {
        return Err("only says what to leave out, or matches everything".into());
    }
    let mut w = Writer { detection: Mapping::new() };
    let condition = w.write(e, "selection", false)?;
    w.detection.insert("condition".into(), condition.into());
    Ok(w.detection)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn like(field: &str, text: &str) -> Expr {
        let p = text.chars().map(|c| if c == '*' { Part::Any } else { Part::Char(c) });
        Expr::test(field, Op::Like(p.collect()))
    }

    #[test]
    fn detection_reads_like_a_handwritten_rule() {
        let e = Expr::and(vec![
            Expr::or(vec![like("Image", r"*\a.exe"), like("Image", r"*\b.exe")]),
            like("CommandLine", "*x*"),
            like("CommandLine", r"*\\srv\*"),
            like("ParentImage", "*p").negate(),
        ]);
        let yaml = serde_yaml_ng::to_string(&detection(&e).unwrap()).unwrap();
        let expected = "selection:\n  Image|endswith:\n  - \\a.exe\n  - \\b.exe\n  CommandLine|contains|all:\n  \
                        - x\n  - \\\\\\srv\\\\\nfilter:\n  ParentImage|endswith: p\ncondition: selection and not filter\n";
        assert_eq!(yaml, expected);
    }

    #[test]
    fn kinds_of_events_become_separate_rules() {
        let e = Expr::and(vec![
            Expr::or(vec![
                Expr::and(vec![like("Id", "1"), like("a", "x")]),
                Expr::and(vec![like("Id", "3"), like("b", "y")]),
            ]),
            like("c", "z"),
        ]);
        let parts = e.split_on(&["Id"]);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1], (vec!["3".to_string()], Expr::and(vec![like("b", "y"), like("c", "z")])));
    }

    #[test]
    fn exclusions_alone_are_refused() {
        assert!(detection(&like("a", "x").negate()).is_err());
        assert!(detection(&Expr::or(vec![like("a", "x"), like("b", "y").negate()])).is_err());
    }
}
