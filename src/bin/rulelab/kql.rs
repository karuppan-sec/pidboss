//! Reads Microsoft Sentinel and Defender queries (KQL).

use super::expr::{literal, Expr, Op, Part, Result};
use std::collections::HashMap;

/// One table and what its rows must hold. A query over several tables gives
/// several of these.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub table: String,
    pub expr: Expr,
}

/// How a pattern says that a word starts or ends.
pub const WORD_START: &str = "(?:^|[^0-9a-z])";
pub const WORD_END: &str = "(?:$|[^0-9a-z])";

const COUNTS: &str = "counts or compares many events";
const JOINS: &str = "combines several searches";
const LOOKUP: &str = "needs a lookup list";
const COMPUTED: &str = "tests a calculated value";
const ODD: &str = "is not written as we expect";

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    Text(String),
    Number(String),
    /// `7d`, `1h`
    Span,
    Sign(&'static str),
}

#[derive(Debug, Clone)]
enum Value {
    Field(String),
    Text(String),
    Number(String),
    List(Vec<String>),
    Truth(Expr),
    /// A point in time or a duration.
    Time,
    Lost(&'static str),
}

#[derive(Debug, Clone)]
enum Name {
    Value(Value),
    Table(Vec<Token>),
}

type Names = HashMap<String, Name>;

pub fn parse(text: &str) -> Result<Vec<Query>> {
    let tokens = tokens(text)?;
    let mut names = Names::new();
    let mut result = None;
    for statement in split(&tokens, ";") {
        match statement {
            [] => {}
            [Token::Word(l), Token::Word(name), Token::Sign("="), value @ ..] if l == "let" => {
                names.insert(name.clone(), constant(value, &names));
            }
            [Token::Word(l), ..] if l == "let" => {}
            query => result = Some(pipeline(query, &names, 0)?),
        }
    }
    result.ok_or_else(|| "is empty".into())
}

/// Every name a query mentions.
pub fn words(text: &str) -> Vec<String> {
    let words = tokens(text).unwrap_or_default().into_iter();
    words.filter_map(|t| if let Token::Word(w) = t { Some(w) } else { None }).collect()
}

/// A `let` gives a name to a value or to a whole query.
fn constant(tokens: &[Token], names: &Names) -> Name {
    if let [Token::Sign("("), Token::Sign(")"), ..] = tokens {
        return Name::Value(Value::Lost(COMPUTED));
    }
    if tokens.contains(&Token::Sign("|")) || matches!(tokens, [Token::Word(w), ..] if w == "union" || w == "materialize") {
        return Name::Table(tokens.to_vec());
    }
    if let [Token::Word(w), ..] = tokens {
        if ["externaldata", "_GetWatchlist", "datatable", "ThreatIntelligenceIndicator"].contains(&w.as_str()) {
            return Name::Value(Value::Lost(LOOKUP));
        }
        if tokens.len() == 1 && w.starts_with(|c: char| c.is_ascii_uppercase()) && !names.contains_key(w) {
            return Name::Table(tokens.to_vec());
        }
    }
    let mut p = Parser { tokens, at: 0, names };
    match p.or() {
        Ok(v) if p.at == tokens.len() => Name::Value(v),
        _ => Name::Value(Value::Lost(COMPUTED)),
    }
}

fn tokens(text: &str) -> Result<Vec<Token>> {
    const SIGNS: [&str; 26] = [
        "!=", "==", "=~", "!~", "<=", ">=", "<>", "..", "=>", "<", ">", "=", "(", ")", "[", "]", "{", "}", ",", ";", "|",
        ":", "+", "*", "/", "%",
    ];
    let mut out = Vec::new();
    let mut rest = text.trim_start();
    'next: while let Some(c) = rest.chars().next() {
        if rest.starts_with("//") {
            rest = rest.split_once('\n').map_or("", |(_, after)| after).trim_start();
            continue;
        }
        if let Some(raw) = rest.strip_prefix("```") {
            let (inside, after) = raw.split_once("```").ok_or("has an unfinished text")?;
            out.push(Token::Text(inside.into()));
            rest = after.trim_start();
            continue;
        }
        let quote = rest.trim_start_matches(['h', 'H', '@']);
        if rest.len() - quote.len() <= 2 && quote.starts_with(['"', '\'']) {
            let verbatim = rest[..rest.len() - quote.len()].contains('@');
            let (text, after) = quoted(quote, verbatim)?;
            out.push(Token::Text(text));
            rest = after.trim_start();
            continue;
        }
        if c.is_alphabetic() || c == '_' || c == '$' {
            let end = rest.find(|x: char| !x.is_alphanumeric() && x != '_' && x != '$').unwrap_or(rest.len());
            // "in~", "has_any", "!in" and so on are read as words.
            let tilde = usize::from(rest[end..].starts_with('~'));
            // "mv-expand", but not "a-b".
            let dashed = ["mv-", "project-", "make-", "top-", "sample-"].iter().any(|p| rest[..end].to_string() + "-" == **p)
                && rest[end..].starts_with('-');
            let end = if dashed {
                rest[end + 1..].find(|x: char| !x.is_alphanumeric() && x != '-').map_or(rest.len(), |e| end + 1 + e)
            } else {
                end + tilde
            };
            out.push(Token::Word(rest[..end].to_string()));
            rest = rest[end..].trim_start();
            continue;
        }
        if c.is_ascii_digit() {
            let end = rest
                .char_indices()
                .find(|(i, x)| !(x.is_alphanumeric() || *x == '.' && !rest[*i..].starts_with("..")))
                .map_or(rest.len(), |(i, _)| i);
            let n = &rest[..end];
            let hex = n.starts_with("0x");
            let number = hex || n.chars().all(|c| c.is_ascii_digit() || c == '.');
            out.push(if number { Token::Number(n.to_string()) } else { Token::Span });
            rest = rest[end..].trim_start();
            continue;
        }
        if let Some(after) = rest.strip_prefix('!').filter(|r| r.starts_with(|c: char| c.is_alphabetic())) {
            let end = after.find(|x: char| !x.is_alphanumeric() && x != '_' && x != '~').unwrap_or(after.len());
            out.push(Token::Word(format!("!{}", &after[..end])));
            rest = after[end..].trim_start();
            continue;
        }
        for s in SIGNS.iter().chain(&["-", ".", "?", "&", "#", "@"]) {
            if let Some(after) = rest.strip_prefix(s) {
                out.push(Token::Sign(s));
                rest = after.trim_start();
                continue 'next;
            }
        }
        return Err("has a sign we cannot read".into());
    }
    Ok(out)
}

fn quoted(text: &str, verbatim: bool) -> Result<(String, &str)> {
    let quote = text.chars().next().unwrap_or('"');
    let mut out = String::new();
    let mut chars = text.char_indices().skip(1).peekable();
    while let Some((i, c)) = chars.next() {
        if c == quote {
            if verbatim && chars.peek().is_some_and(|(_, n)| *n == quote) {
                chars.next();
                out.push(quote);
                continue;
            }
            return Ok((out, &text[i + 1..]));
        }
        if c == '\\' && !verbatim {
            match chars.next() {
                Some((_, 't')) => out.push('\t'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, x @ ('\\' | '"' | '\''))) => out.push(x),
                Some((_, x)) => out.extend(['\\', x]),
                None => break,
            }
            continue;
        }
        out.push(c);
    }
    Err("has an unfinished text".into())
}

/// Splits at a sign outside brackets.
fn split<'a>(tokens: &'a [Token], sign: &str) -> Vec<&'a [Token]> {
    let mut depth = 0;
    let mut out = Vec::new();
    let mut start = 0;
    for (i, t) in tokens.iter().enumerate() {
        match t {
            Token::Sign("(" | "[" | "{") => depth += 1,
            Token::Sign(")" | "]" | "}") => depth -= 1,
            Token::Sign(s) if *s == sign && depth == 0 => {
                out.push(&tokens[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&tokens[start..]);
    out
}

/// The inside of `( ... )` if that is all there is.
fn unwrapped(tokens: &[Token]) -> Option<&[Token]> {
    let [Token::Sign("("), inner @ .., Token::Sign(")")] = tokens else { return None };
    let mut depth = 0;
    for t in inner {
        match t {
            Token::Sign("(") => depth += 1,
            Token::Sign(")") => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return None;
        }
    }
    Some(inner)
}

fn pipeline(tokens: &[Token], outer: &Names, depth: usize) -> Result<Vec<Query>> {
    if depth > 8 {
        return Err(ODD.into());
    }
    if let Some(inner) = unwrapped(tokens) {
        return pipeline(inner, outer, depth + 1);
    }
    let mut stages = split(tokens, "|").into_iter();
    let mut queries = source(stages.next().unwrap_or(&[]), outer, depth)?;
    let mut names = outer.clone();
    for stage in stages {
        let [Token::Word(command), rest @ ..] = stage else {
            if stage.is_empty() {
                continue;
            }
            return Err(ODD.into());
        };
        match command.as_str() {
            "where" | "filter" => {
                let e = truth(Parser::whole(rest, &names)?)?;
                for q in &mut queries {
                    q.expr = Expr::and(vec![std::mem::replace(&mut q.expr, Expr::True), e.clone()]);
                }
            }
            "extend" | "project" | "project-rename" => assign(rest, &mut names),
            "summarize" => summarize(rest, &mut names),
            "parse" | "parse-where" => parse_command(rest, &mut names),
            "mv-expand" | "mvexpand" | "mv-apply" => {
                for t in rest {
                    if let Token::Word(w) = t {
                        names.insert(w.clone(), Name::Value(Value::Lost(COMPUTED)));
                    }
                }
            }
            "project-away" | "project-reorder" | "project-keep" | "order" | "sort" | "top" | "take" | "limit"
            | "distinct" | "serialize" | "render" | "evaluate" | "as" | "getschema" | "count" => {}
            "join" | "union" | "lookup" => return Err(JOINS.into()),
            "invoke" => return Err("asks Microsoft's cloud".into()),
            "make-series" | "top-nested" | "partition" | "scan" | "reduce" | "sample" | "sample-distinct" | "facet" => {
                return Err(COUNTS.into())
            }
            other => return Err(format!("uses the command {other}")),
        }
    }
    Ok(queries)
}

fn source(tokens: &[Token], names: &Names, depth: usize) -> Result<Vec<Query>> {
    if let Some(inner) = unwrapped(tokens) {
        return pipeline(inner, names, depth + 1);
    }
    match tokens {
        [Token::Word(u), rest @ ..] if u == "union" => {
            let mut rest = rest;
            // union isfuzzy=true kind=outer A, B
            while let [Token::Word(_), Token::Sign("="), Token::Word(_) | Token::Text(_), after @ ..] = rest {
                rest = after;
            }
            let parts = split(rest, ",").into_iter().map(|p| pipeline(p, names, depth + 1));
            Ok(parts.collect::<Result<Vec<_>>>()?.concat())
        }
        [Token::Word(m), rest @ ..] if m == "materialize" => source(rest, names, depth + 1),
        [Token::Word(t)] => match names.get(t) {
            Some(Name::Table(query)) => pipeline(query, names, depth + 1),
            Some(Name::Value(Value::Lost(why))) => Err((*why).into()),
            Some(_) => Err(ODD.into()),
            None => Ok(vec![Query { table: t.clone(), expr: Expr::True }]),
        },
        // _Im_ProcessCreate(starttime=ago(1d))
        [Token::Word(t), Token::Sign("("), arguments @ .., Token::Sign(")")] => {
            let filters = arguments.iter().any(|t| matches!(t, Token::Word(w) if w.contains("_has") || w.contains("_in")));
            if filters || t.starts_with("externaldata") || t.starts_with("_GetWatchlist") {
                Err(LOOKUP.into())
            } else {
                Ok(vec![Query { table: t.clone(), expr: Expr::True }])
            }
        }
        [Token::Word(t), ..] if t == "externaldata" || t == "datatable" || t == "_GetWatchlist" => Err(LOOKUP.into()),
        [Token::Word(t), ..] if t == "search" || t == "find" => Err("searches all tables".into()),
        _ => Err(ODD.into()),
    }
}

fn truth(v: Value) -> Result<Expr> {
    match v {
        Value::Truth(e) => Ok(e),
        Value::Lost(why) => Err(why.into()),
        Value::Field(f) => Ok(Expr::test(&f, Op::Like(literal("true")))),
        _ => Err(ODD.into()),
    }
}

/// `a = b, c = d`
fn assign(tokens: &[Token], names: &mut Names) {
    let before = names.clone();
    for part in split(tokens, ",") {
        let [Token::Word(name), Token::Sign("="), value @ ..] = part else { continue };
        let value = Parser::whole(value, &before).unwrap_or(Value::Lost(COMPUTED));
        // "Image = Image" and the like must not lead back to itself.
        if !matches!(&value, Value::Field(f) if f == name) {
            names.insert(name.clone(), Name::Value(value));
        }
    }
}

fn summarize(tokens: &[Token], names: &mut Names) {
    names.insert("count_".into(), Name::Value(Value::Lost(COUNTS)));
    let by = tokens.iter().position(|t| matches!(t, Token::Word(w) if w == "by")).unwrap_or(tokens.len());
    if by < tokens.len() {
        assign(&tokens[by + 1..], names);
    }
    for part in split(&tokens[..by], ",") {
        let (name, call) = match part {
            [Token::Word(name), Token::Sign("="), call @ ..] => (Some(name.clone()), call),
            call => (None, call),
        };
        let [Token::Word(f), Token::Sign("("), inner @ .., Token::Sign(")")] = call else {
            if let Some(name) = name {
                names.insert(name, Name::Value(Value::Lost(COUNTS)));
            }
            continue;
        };
        let kept = ["make_set", "make_list", "makeset", "makelist", "any", "take_any", "anyif", "set_union"];
        let binding = match inner {
            [Token::Word(x), ..] if kept.contains(&f.as_str()) => match names.get(x) {
                Some(Name::Value(v)) => v.clone(),
                _ => Value::Field(x.clone()),
            },
            [Token::Word(x), ..] if matches!(f.as_str(), "min" | "max" | "arg_max" | "arg_min") && is_time(x) => Value::Time,
            _ => Value::Lost(COUNTS),
        };
        let name = name.unwrap_or_else(|| match inner {
            [Token::Word(x), ..] => format!("{f}_{x}"),
            _ => format!("{f}_"),
        });
        names.insert(name, Name::Value(binding));
    }
}

/// `parse EventData with * 'Image">' Image "<" *`: the names are those of the
/// event's own fields, or else no rule will accept them.
fn parse_command(tokens: &[Token], names: &mut Names) {
    let with = tokens.iter().position(|t| matches!(t, Token::Word(w) if w == "with")).unwrap_or(tokens.len());
    let from_event = matches!(tokens, [Token::Word(w), ..] if w == "EventData");
    let mut parts = tokens[with..].iter().skip(1).peekable();
    while let Some(t) = parts.next() {
        if let Token::Word(w) = t {
            let value = if from_event { Value::Field(w.clone()) } else { Value::Lost(COMPUTED) };
            names.insert(w.clone(), Name::Value(value));
        }
        // name:type
        if parts.peek() == Some(&&Token::Sign(":")) {
            parts.nth(1);
        }
    }
}

fn is_time(name: &str) -> bool {
    matches!(name, "Timestamp" | "TimeGenerated" | "EventTime" | "StartTime" | "EndTime" | "EventStartTime" | "ingestion_time")
}

struct Parser<'a> {
    tokens: &'a [Token],
    at: usize,
    names: &'a Names,
}

/// Whether `text` stands on its own, as a whole word or several.
fn has(text: &str) -> Op {
    let edge = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let (before, after) = (edge(text.chars().next()), edge(text.chars().last()));
    if !before && !after {
        return Op::Like(super::expr::containing(text));
    }
    let mut re = String::new();
    if before {
        re.push_str(WORD_START);
    }
    re.push_str(&regex_escape(text));
    if after {
        re.push_str(WORD_END);
    }
    Op::Regex(re)
}

fn regex_escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if !c.is_alphanumeric() && c.is_ascii() && !matches!(c, ' ' | '_' | '-' | '/' | ':' | '=' | ',' | '"' | '\'' | '@' | '%' | '!' | '<' | '>' | ';') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn around(before: bool, text: &str, after: bool) -> Op {
    let mut p = literal(text);
    if before {
        p.insert(0, Part::Any);
    }
    if after {
        p.push(Part::Any);
    }
    Op::Like(p)
}

impl<'a> Parser<'a> {
    fn whole(tokens: &'a [Token], names: &'a Names) -> Result<Value> {
        let mut p = Parser { tokens, at: 0, names };
        let v = p.or()?;
        if p.at < tokens.len() { Err(ODD.into()) } else { Ok(v) }
    }

    fn sign(&mut self, sign: &str) -> bool {
        let is = matches!(self.tokens.get(self.at), Some(Token::Sign(s)) if *s == sign);
        self.at += usize::from(is);
        is
    }

    fn word(&mut self, word: &str) -> bool {
        let is = matches!(self.tokens.get(self.at), Some(Token::Word(w)) if w == word);
        self.at += usize::from(is);
        is
    }

    fn or(&mut self) -> Result<Value> {
        let first = self.and()?;
        if !matches!(self.tokens.get(self.at), Some(Token::Word(w)) if w.eq_ignore_ascii_case("or")) {
            return Ok(first);
        }
        let mut items = vec![truth(first)?];
        while self.word("or") || self.word("OR") {
            items.push(truth(self.and()?)?);
        }
        Ok(Value::Truth(Expr::or(items)))
    }

    fn and(&mut self) -> Result<Value> {
        let first = self.comparison()?;
        if !matches!(self.tokens.get(self.at), Some(Token::Word(w)) if w.eq_ignore_ascii_case("and")) {
            return Ok(first);
        }
        let mut items = vec![truth(first)?];
        while self.word("and") || self.word("AND") {
            items.push(truth(self.comparison()?)?);
        }
        Ok(Value::Truth(Expr::and(items)))
    }

    fn comparison(&mut self) -> Result<Value> {
        let left = self.sum()?;
        let operator = match self.tokens.get(self.at) {
            Some(Token::Sign(s)) if ["==", "!=", "=~", "!~", "<", ">", "<=", ">=", "<>"].contains(s) => s.to_string(),
            Some(Token::Word(w)) => w.to_lowercase(),
            _ => return Ok(left),
        };
        let (negated, name) = match operator.as_str() {
            "!=" | "<>" | "!~" => (true, "=="),
            "=~" => (false, "=="),
            o => o.strip_prefix('!').map_or((false, o), |o| (true, o)),
        };
        let name = name.trim_end_matches('~').trim_end_matches("_cs");
        let known = [
            "==", "<", ">", "<=", ">=", "contains", "has", "has_any", "has_all", "startswith", "endswith", "in", "matches",
            "between", "hasprefix", "hassuffix", "contains_any", "has_any_index",
        ];
        if !known.contains(&name) {
            return Ok(left);
        }
        self.at += 1;
        if name == "matches" && !self.word("regex") {
            return Err(ODD.into());
        }
        if name == "between" {
            if !self.sign("(") {
                return Err(ODD.into());
            }
            let from = self.sum()?;
            if !self.sign("..") {
                return Err(ODD.into());
            }
            let to = self.sum()?;
            self.sign(")");
            return Ok(match (left, from, to) {
                (Value::Time, ..) | (_, Value::Time, _) => Value::Truth(Expr::True),
                (Value::Field(f), Value::Number(a), Value::Number(b)) => {
                    let e = Expr::and(vec![Expr::test(&f, Op::Compare("gte", a)), Expr::test(&f, Op::Compare("lte", b))]);
                    Value::Truth(if negated { e.negate() } else { e })
                }
                (Value::Lost(why), ..) => Value::Lost(why),
                _ => Value::Lost(COMPUTED),
            });
        }
        let right = if ["in", "has_any", "has_all"].contains(&name) { self.list()? } else { self.sum()? };
        let e = compare(left, name, right)?;
        Ok(Value::Truth(if negated { e.negate() } else { e }))
    }

    fn list(&mut self) -> Result<Value> {
        if !self.sign("(") {
            return self.atom();
        }
        // A list may be the result of another query.
        let mut depth = 1;
        let inside = self.tokens[self.at..].iter().take_while(|t| {
            depth += i32::from(**t == Token::Sign("(")) - i32::from(**t == Token::Sign(")"));
            depth > 0
        });
        if inside.into_iter().any(|t| *t == Token::Sign("|")) {
            return Err(JOINS.into());
        }
        let mut out = Vec::new();
        while !self.sign(")") {
            if self.sign(",") {
                continue;
            }
            match self.sum()? {
                Value::Text(t) | Value::Number(t) => out.push(t),
                Value::List(l) => out.extend(l),
                Value::Lost(why) => return Ok(Value::Lost(why)),
                _ => return Ok(Value::Lost(COMPUTED)),
            }
        }
        Ok(Value::List(out))
    }

    fn sum(&mut self) -> Result<Value> {
        let mut value = self.atom()?;
        while let Some(Token::Sign("+" | "-" | "/" | "*" | "%")) = self.tokens.get(self.at) {
            self.at += 1;
            let other = self.atom()?;
            value = if matches!((&value, &other), (Value::Time, _) | (_, Value::Time)) {
                Value::Time
            } else {
                Value::Lost(COMPUTED)
            };
        }
        Ok(value)
    }

    fn arguments(&mut self) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        if self.sign(")") {
            return Ok(out);
        }
        loop {
            out.push(self.or()?);
            if self.sign(")") {
                return Ok(out);
            }
            if !self.sign(",") {
                return Err(ODD.into());
            }
        }
    }

    fn atom(&mut self) -> Result<Value> {
        let token = self.tokens.get(self.at).cloned().ok_or("ends too early")?;
        self.at += 1;
        let value = match token {
            Token::Text(t) => Value::Text(t),
            Token::Number(n) => Value::Number(n),
            Token::Span => Value::Time,
            Token::Sign("-") => match self.atom()? {
                Value::Number(n) => Value::Number(format!("-{n}")),
                Value::Time => Value::Time,
                _ => Value::Lost(COMPUTED),
            },
            Token::Sign("(") => {
                let v = self.or()?;
                if !self.sign(")") {
                    return Err(ODD.into());
                }
                v
            }
            Token::Sign("[") => {
                let mut out = Vec::new();
                while !self.sign("]") {
                    match self.tokens.get(self.at) {
                        Some(Token::Text(t) | Token::Number(t)) => out.push(t.clone()),
                        Some(Token::Sign(",")) => {}
                        _ => return Err(ODD.into()),
                    }
                    self.at += 1;
                }
                Value::List(out)
            }
            Token::Word(w) if w == "true" => Value::Truth(Expr::True),
            Token::Word(w) if w == "false" => Value::Truth(Expr::False),
            Token::Word(w) if self.sign("(") => {
                if w == "datetime" || w == "timespan" {
                    while !self.sign(")") {
                        self.at += 1;
                        if self.at > self.tokens.len() {
                            return Err(ODD.into());
                        }
                    }
                    Value::Time
                } else {
                    let args = self.arguments()?;
                    call(&w, args)?
                }
            }
            Token::Word(w) if is_time(&w) => Value::Time,
            Token::Word(w) => match self.names.get(&w) {
                Some(Name::Value(v)) => v.clone(),
                Some(Name::Table(_)) => Value::Lost(JOINS),
                None => Value::Field(w),
            },
            _ => return Err(ODD.into()),
        };
        self.path(value)
    }

    /// `EventData.Image` and `EventData["Image"]` are the field `Image`.
    fn path(&mut self, mut value: Value) -> Result<Value> {
        loop {
            let name = match &self.tokens[self.at.min(self.tokens.len())..] {
                [Token::Sign("."), Token::Word(w), ..] => {
                    self.at += 2;
                    w.clone()
                }
                [Token::Sign("["), Token::Text(t), Token::Sign("]"), ..] => {
                    self.at += 3;
                    t.clone()
                }
                [Token::Sign("["), Token::Number(_), Token::Sign("]"), ..] => {
                    self.at += 3;
                    value = Value::Lost(COMPUTED);
                    continue;
                }
                _ => return Ok(value),
            };
            value = match value {
                Value::Field(f) if f == "EventData" => Value::Field(name),
                Value::Field(f) => Value::Field(format!("{f}.{name}")),
                other => other,
            };
        }
    }
}

fn call(name: &str, args: Vec<Value>) -> Result<Value> {
    let mut args = args.into_iter();
    let first = args.next();
    let second = args.next();
    Ok(match (name, first, second) {
        ("not", Some(v), None) => Value::Truth(truth(v)?.negate()),
        (
            "tolower" | "toupper" | "tostring" | "toint" | "tolong" | "trim" | "todynamic" | "parse_json" | "dynamic"
            | "parse_xml" | "url_decode" | "materialize" | "toscalar" | "todatetime" | "column_ifexists",
            Some(v),
            _,
        ) if name != "trim" => match (name, v) {
            ("column_ifexists", Value::Text(f)) => Value::Field(f),
            ("url_decode" | "toscalar", _) => Value::Lost(COMPUTED),
            (_, v) => v,
        },
        ("isnotempty" | "isnotnull", Some(Value::Field(f)), None) => Value::Truth(Expr::test(&f, Op::Empty).negate()),
        ("isempty" | "isnull", Some(Value::Field(f)), None) => Value::Truth(Expr::test(&f, Op::Empty)),
        ("isnotempty" | "isnotnull" | "isempty" | "isnull", Some(Value::Lost(why)), None) => Value::Lost(why),
        ("ago" | "now" | "startofday" | "endofday" | "bin" | "startofweek" | "datetime_add", ..) => Value::Time,
        ("ingestion_time", ..) => Value::Time,
        ("ipv4_is_private", Some(Value::Field(f)), None) => {
            let nets = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
            Value::Truth(Expr::or(nets.map(|n| Expr::test(&f, Op::Cidr(n.into()))).into()))
        }
        ("ipv4_is_in_range" | "ipv4_is_match", Some(Value::Field(f)), Some(Value::Text(net))) if net.contains('/') => {
            Value::Truth(Expr::test(&f, Op::Cidr(net)))
        }
        ("pack_array", Some(Value::Text(a)), second) => {
            let mut all = vec![a];
            for v in second.into_iter().chain(args) {
                let Value::Text(t) = v else { return Ok(Value::Lost(COMPUTED)) };
                all.push(t);
            }
            Value::List(all)
        }
        ("FileProfile" | "DeviceFromIP" | "geo_info_from_ip_address", ..) => return Err("asks Microsoft's cloud".into()),
        ("_GetWatchlist" | "externaldata", ..) => return Err(LOOKUP.into()),
        ("count" | "dcount" | "sum" | "avg" | "countif" | "prev" | "next" | "row_number", ..) => Value::Lost(COUNTS),
        _ => Value::Lost(COMPUTED),
    })
}

fn compare(left: Value, name: &str, right: Value) -> Result<Expr> {
    let field = match (&left, &right) {
        (Value::Time, _) | (_, Value::Time) => return Ok(Expr::True),
        (Value::Lost(why), _) | (_, Value::Lost(why)) => return Err((*why).into()),
        (Value::Truth(e), Value::Truth(Expr::True)) if name == "==" => return Ok(e.clone()),
        (Value::Truth(e), Value::Truth(Expr::False)) if name == "==" => return Ok(e.clone().negate()),
        (Value::Field(f), Value::Truth(e)) if name == "==" => {
            let word = if *e == Expr::True { "true" } else { "false" };
            return Ok(Expr::test(f, Op::Like(literal(word))));
        }
        (Value::Field(_), Value::Field(_)) => return Err("compares two fields".into()),
        (Value::Field(f), _) => f.clone(),
        _ => return Err(COMPUTED.into()),
    };
    let values = match right {
        Value::Text(t) | Value::Number(t) => vec![t],
        Value::List(l) if !l.is_empty() => l,
        _ => return Err(COMPUTED.into()),
    };
    if values.iter().any(|v| v.is_empty()) && name != "==" {
        return Err("compares with an empty text".into());
    }
    let op = |v: &str| -> Result<Op> {
        Ok(match name {
            "==" if v.is_empty() => Op::Empty,
            "==" | "in" => Op::Like(literal(v)),
            "contains" => around(true, v, true),
            "startswith" => around(false, v, true),
            "endswith" => around(true, v, false),
            "has" | "has_any" | "has_all" => has(v),
            "hasprefix" => Op::Regex(format!("{WORD_START}{}", regex_escape(v))),
            "hassuffix" => Op::Regex(format!("{}{WORD_END}", regex_escape(v))),
            "matches" => Op::Regex(v.to_string()),
            "<" => Op::Compare("lt", v.into()),
            "<=" => Op::Compare("lte", v.into()),
            ">" => Op::Compare("gt", v.into()),
            ">=" => Op::Compare("gte", v.into()),
            _ => return Err(ODD.into()),
        })
    };
    let tests = values.iter().map(|v| Ok(Expr::test(&field, op(v)?))).collect::<Result<Vec<_>>>()?;
    Ok(if name == "has_all" { Expr::and(tests) } else { Expr::or(tests) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::containing;

    fn one(text: &str) -> Query {
        let mut all = parse(text).unwrap();
        assert_eq!(all.len(), 1);
        all.remove(0)
    }

    fn is(field: &str, text: &str) -> Expr {
        Expr::test(field, Op::Like(literal(text)))
    }

    #[test]
    fn defender_query_with_constants_and_comments() {
        let q = one(
            "// intro\nlet tools = dynamic(['a.exe', \"b.exe\"]);\nlet back = 7d;\nDeviceProcessEvents\n\
             | where Timestamp > ago(back) and FileName in~ (tools) // why\n\
             | where ProcessCommandLine contains @'C:\\x' or not(AccountName =~ \"system\")\n\
             | project Timestamp, DeviceName | top 100 by Timestamp",
        );
        assert_eq!(q.table, "DeviceProcessEvents");
        let tools = Expr::Or(vec![is("FileName", "a.exe"), is("FileName", "b.exe")]);
        let path = Expr::test("ProcessCommandLine", Op::Like(containing(r"C:\x")));
        assert_eq!(q.expr, Expr::And(vec![tools, Expr::Or(vec![path, is("AccountName", "system").negate()])]));
    }

    #[test]
    fn has_means_a_whole_word() {
        let q = one("T | where a has 'iex' | where b has '.tmp\\\\'");
        let Expr::And(items) = q.expr else { panic!() };
        assert_eq!(items[0], Expr::test("a", Op::Regex("(?:^|[^0-9a-z])iex(?:$|[^0-9a-z])".into())));
        assert_eq!(items[1], Expr::test("b", Op::Like(containing(r".tmp\"))));
    }

    #[test]
    fn named_queries_and_unions() {
        let all = parse("let a = T | where x == 1; union isfuzzy=true a, (U | where y == 2) | where z == 3").unwrap();
        let expected = |t: &str, f: &str, v: &str| Query { table: t.into(), expr: Expr::And(vec![is(f, v), is("z", "3")]) };
        assert_eq!(all, [expected("T", "x", "1"), expected("U", "y", "2")]);
    }

    #[test]
    fn event_data_fields_are_found_behind_new_names() {
        let q = one("SecurityEvent | extend Prog = tostring(EventData.Image) | where Prog endswith 'x' and EventData['Y'] == ''");
        let x = Expr::test("Image", around(true, "x", false));
        assert_eq!(q.expr, Expr::And(vec![x, Expr::test("Y", Op::Empty)]));
    }

    #[test]
    fn what_one_event_cannot_answer_is_refused() {
        let why = |s: &str| parse(s).unwrap_err();
        assert_eq!(why("T | where a == 1 | summarize n = count() by b | where n > 5"), COUNTS);
        assert_eq!(why("T | join (U) on a"), JOINS);
        assert_eq!(why("T | where a in ((U | project a))"), JOINS);
        assert_eq!(why("let l = externaldata(x:string)[@'u'] with (format='csv'); T | where a in (l)"), LOOKUP);
        assert_eq!(why("T | where strlen(a) > 5"), COMPUTED);
        assert_eq!(why("T | invoke FileProfile(SHA1, 1000)"), "asks Microsoft's cloud");
    }
}
