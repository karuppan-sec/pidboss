//! Reads Splunk searches (SPL).

use super::expr::{literal, Expr, Op, Part, Pattern, Result};
use std::collections::HashMap;

/// Macros with their arguments, as in Splunk's `macros` folder.
pub type Macros = HashMap<String, (Vec<String>, String)>;

/// Where a search looks: a data model such as `Endpoint.Processes`, or the
/// macro that stands for a log.
#[derive(Debug, PartialEq)]
pub struct Search {
    pub source: String,
    pub expr: Expr,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    Text(String),
    /// `'name'`, a field in expressions.
    Name(String),
    Sign(&'static str),
}

/// What a name stands for after renames and calculations.
#[derive(Debug, Clone)]
enum Binding {
    Field(String),
    /// `if(condition, a, b)`
    Choice(Expr, String, String),
    /// Not found in a single event, with the reason.
    Lost(&'static str),
}

const COUNTS: &str = "counts or compares many events";
const JOINS: &str = "combines several searches";
const LOOKUP: &str = "needs a lookup list";
const COMPUTED: &str = "tests a calculated value";

pub fn parse(search: &str, macros: &Macros) -> Result<Search> {
    let text = strip_comments(search);
    let mut source = None;
    let text = expand(&text, macros, &mut source, 0)?;
    let mut stages = stages(&text)?.into_iter().filter(|s| !s.is_empty());
    let first = stages.next().ok_or("is empty")?;
    let mut names: HashMap<String, Binding> = HashMap::new();
    let (command, rest) = split_command(&first);
    let mut all = Vec::new();
    let source = match command.as_str() {
        "tstats" => {
            let (model, condition) = tstats(rest, &mut names)?;
            all.push(condition);
            model
        }
        "from" | "inputlookup" | "makeresults" | "rest" | "multisearch" | "union" | "mstats" => {
            return Err(JOINS.into())
        }
        _ => {
            let source = source.ok_or("looks at a source we do not know")?;
            all.push(SearchParser::parse(&first, &names)?);
            source
        }
    };
    for stage in stages {
        let (command, rest) = split_command(&stage);
        match command.as_str() {
            "search" => all.push(SearchParser::parse(rest, &names)?),
            "where" => all.push(EvalParser::condition(rest, &names)?),
            "regex" => all.push(regex_command(rest, &names)?),
            "stats" | "tstats" | "chart" | "timechart" => stats(rest, &mut names),
            "eventstats" | "streamstats" => stats(rest, &mut names),
            "rename" => rename(rest, &mut names)?,
            "eval" => eval(rest, &mut names),
            "rex" | "spath" | "xmlkv" | "extract" => extracted(rest, &mut names),
            "lookup" => looked_up(rest, &mut names),
            "join" | "append" | "appendcols" | "appendpipe" | "map" | "transaction" | "union" | "multisearch"
            | "inputlookup" | "selfjoin" | "set" | "return" | "foreach" => return Err(JOINS.into()),
            "rare" | "top" | "anomalydetection" | "predict" | "cluster" | "outlier" | "apply" | "fit" => {
                return Err(COUNTS.into())
            }
            "table" | "fields" | "sort" | "dedup" | "fillnull" | "convert" | "bin" | "bucket" | "head" | "tail"
            | "iplocation" | "makemv" | "mvexpand" | "mvcombine" | "nomv" | "reverse" | "outputlookup"
            | "addinfo" | "collect" | "tags" | "typer" | "abstract" | "replace" | "filldown" | "eventcount" => {}
            other => return Err(format!("uses the command {other}")),
        }
    }
    Ok(Search { source, expr: Expr::and(all) })
}

fn strip_comments(text: &str) -> String {
    let mut out = String::new();
    for (i, part) in text.split("```").enumerate() {
        if i % 2 == 0 {
            out.push_str(part);
        }
    }
    while let Some(start) = out.find("/* ") {
        let end = out[start..].find("*/").map_or(out.len(), |e| start + e + 2);
        out.replace_range(start..end, " ");
    }
    out
}

/// Macros that stand for a log.
const SOURCES: [&str; 30] = [
    "sysmon", "powershell", "wineventlog_security", "wineventlog_system", "wineventlog_application", "ms_defender",
    "ntlm_audit", "applocker", "wineventlog_appxdeploymentserver", "wineventlog_appxpackaging", "printservice",
    "capi2_operational", "certificateservices_lifecycle", "wineventlog_task_scheduler", "bitscheduler", "wmi",
    "wineventlog_rdp", "remoteconnectionmanager", "wineventlog_appmodel_runtime", "driverinventory", "admon",
    "msexchange_management", "subjectinterfacepackage", "wineventlog_wmi", "linux_auditd", "linux_syslog",
    "sysmon_linux", "windows_exchange_iis", "iis_operational_logs", "osquery_macro",
];

/// Replaces macros. Those that only format output vanish.
fn expand(text: &str, macros: &Macros, source: &mut Option<String>, depth: usize) -> Result<String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('`') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let end = after.find('`').ok_or("has an unfinished macro")?;
        let call = after[..end].trim();
        rest = &after[end + 1..];
        let (name, args) = match call.split_once('(') {
            Some((name, args)) => (name.trim(), args.trim_end().trim_end_matches(')')),
            None => (call, ""),
        };
        if name.starts_with("security_content_") || name == "drop_dm_object_name" || name.ends_with("_filter") {
            // At the start of a stage, this leaves the stage empty.
        } else if SOURCES.contains(&name) || (depth == 0 && out.trim().is_empty() && !macros.contains_key(name)) {
            *source = Some(name.to_string());
        } else {
            let (parameters, body) = macros.get(name).ok_or("uses a macro that is not published")?;
            if depth > 5 {
                return Err("uses macros without end".into());
            }
            // A log we do not collect, named by its source type.
            if depth == 0 && out.trim().is_empty() && (body.contains("sourcetype") || body.contains("source=")) {
                *source = Some(name.to_string());
                continue;
            }
            let mut body = body.clone();
            for (p, a) in parameters.iter().zip(args.split(',')) {
                body = body.replace(&format!("${p}$"), a.trim().trim_matches('"'));
            }
            out.push_str(&expand(&strip_comments(&body), macros, source, depth + 1)?);
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// Splits at `|` outside quotes. Subsearches in brackets are not supported.
fn stages(text: &str) -> Result<Vec<String>> {
    let mut out = vec![String::new()];
    let mut chars = text.chars();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                out.last_mut().unwrap().push(c);
                out.last_mut().unwrap().extend(chars.next());
                continue;
            }
            '"' => quoted = !quoted,
            '[' if !quoted => return Err(JOINS.into()),
            '|' if !quoted => {
                out.push(String::new());
                continue;
            }
            _ => {}
        }
        out.last_mut().unwrap().push(c);
    }
    Ok(out.into_iter().map(|s| s.trim().to_string()).collect())
}

fn split_command(stage: &str) -> (String, &str) {
    let end = stage.find(|c: char| !c.is_alphanumeric() && c != '_').unwrap_or(stage.len());
    (stage[..end].to_lowercase(), &stage[end..])
}

/// `code` reads expressions, where signs such as `+` count.
fn tokens(text: &str, code: bool) -> Result<Vec<Token>> {
    const SIGNS: [&str; 10] = ["!=", "<=", ">=", "==", "=", "<", ">", "(", ")", ","];
    const MORE: [&str; 6] = ["+", "-", "/", "%", "*", "."];
    let mut out = Vec::new();
    let mut rest = text.trim_start();
    'next: while let Some(c) = rest.chars().next() {
        for s in SIGNS.iter().chain(MORE.iter().filter(|_| code)) {
            if let Some(after) = rest.strip_prefix(s) {
                out.push(Token::Sign(s));
                rest = after.trim_start();
                continue 'next;
            }
        }
        if c == '"' || (c == '\'' && code) {
            let mut escaped = false;
            let end = rest[1..]
                .find(|x: char| {
                    let end = x == c && !escaped;
                    escaped = x == '\\' && !escaped;
                    end
                })
                .ok_or("has an unfinished text")?;
            let text = rest[1..1 + end].to_string();
            out.push(if c == '"' { Token::Text(text) } else { Token::Name(text) });
            rest = rest[end + 2..].trim_start();
            continue;
        }
        let stop = |x: char| {
            x.is_whitespace() || matches!(x, '"' | '=' | '!' | '<' | '>' | '(' | ')' | ',') || (code && "+-/%*".contains(x))
        };
        let end = rest.find(stop).unwrap_or(rest.len());
        if end == 0 {
            return Err("has a sign we cannot read".into());
        }
        out.push(Token::Word(rest[..end].to_string()));
        rest = rest[end..].trim_start();
    }
    Ok(out)
}

/// `\\` is a backslash and `\"` a quote. Other backslashes stand for themselves.
/// Some queries were saved with `<` written as `&lt;`, which no event has.
fn unescape(text: &str) -> String {
    let text = text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\\\"").replace("&amp;", "&");
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', Some(n @ ('\\' | '"'))) => {
                out.push(*n);
                chars.next();
            }
            _ => out.push(c),
        }
    }
    out
}

/// Some authors write a text pattern as it is, others double each backslash
/// because it stands in quotes. It is doubled if four stand in a row, or two
/// before a letter such as the `w` in `\w+`.
fn plain_regex(text: &str) -> String {
    let sign = |rest: &str| rest.starts_with(['w', 'd', 's']) && rest[1..].starts_with(['+', '*', '?', '{', '[', ']', ')', '\\']);
    let doubled = text.contains(r"\\\\") || text.split(r"\\").skip(1).any(sign);
    if doubled { text.replace(r"\\", r"\") } else { text.to_string() }
}

fn pattern(text: &str) -> Pattern {
    unescape(text).chars().map(|c| if c == '*' { Part::Any } else { Part::Char(c) }).collect()
}

/// `Processes.process_name` is `process_name` later on.
fn plain_name(name: &str) -> String {
    let name = name.trim().trim_matches(['"', '\'']);
    match name.split_once('.') {
        Some((model, field)) if model.starts_with(|c: char| c.is_ascii_uppercase()) => field.to_string(),
        _ => name.to_string(),
    }
}

/// Resolves a test on a name to one on a field of the event.
fn test(name: &str, op: Op, names: &HashMap<String, Binding>) -> Result<Expr> {
    let name = plain_name(name);
    // Windows writes a line break after each kind of access in this list.
    let op = match op {
        Op::Like(p) if name.eq_ignore_ascii_case("AccessList") && !p.contains(&Part::Any) => {
            Op::Like([vec![Part::Any], p, vec![Part::Any]].concat())
        }
        other => other,
    };
    match names.get(&name) {
        None => Ok(Expr::test(&name, op)),
        Some(Binding::Field(f)) => Ok(Expr::test(f, op)),
        Some(Binding::Lost(why)) => {
            // "At least one" is what any match means.
            let once = matches!(&op, Op::Compare("gt", n) if n == "0") || matches!(&op, Op::Compare("gte", n) if n == "1");
            if once && *why == COUNTS { Ok(Expr::True) } else { Err((*why).into()) }
        }
        Some(Binding::Choice(e, yes, no)) => {
            let Op::Like(p) = &op else { return Err(COMPUTED.into()) };
            Ok(if *p == literal(yes) {
                e.clone()
            } else if *p == literal(no) {
                e.clone().negate()
            } else {
                Expr::False
            })
        }
    }
}

fn compare(sign: &str) -> Option<&'static str> {
    Some(match sign {
        "<" => "lt",
        "<=" => "lte",
        ">" => "gt",
        ">=" => "gte",
        _ => return None,
    })
}

/// The search language: `a=b c=d OR e=f`. "Or" binds tighter than "and".
struct SearchParser<'a> {
    tokens: Vec<Token>,
    at: usize,
    names: &'a HashMap<String, Binding>,
}

impl<'a> SearchParser<'a> {
    fn parse(text: &str, names: &'a HashMap<String, Binding>) -> Result<Expr> {
        Self::parse_tokens(tokens(text, false)?, names)
    }

    fn parse_tokens(tokens: Vec<Token>, names: &'a HashMap<String, Binding>) -> Result<Expr> {
        let mut p = SearchParser { tokens, at: 0, names };
        let e = p.all()?;
        if p.at < p.tokens.len() { Err("is not written as we expect".into()) } else { Ok(e) }
    }

    fn word(&self, word: &str) -> bool {
        matches!(self.tokens.get(self.at), Some(Token::Word(w)) if w.eq_ignore_ascii_case(word))
    }

    fn sign(&mut self, sign: &str) -> bool {
        let is = matches!(self.tokens.get(self.at), Some(Token::Sign(s)) if *s == sign);
        self.at += usize::from(is);
        is
    }

    fn all(&mut self) -> Result<Expr> {
        let mut items = Vec::new();
        while self.at < self.tokens.len() && self.tokens[self.at] != Token::Sign(")") {
            if self.word("AND") {
                self.at += 1;
                continue;
            }
            let mut any = vec![self.one()?];
            while self.word("OR") {
                self.at += 1;
                any.push(self.one()?);
            }
            items.push(Expr::or(any));
        }
        Ok(Expr::and(items))
    }

    fn one(&mut self) -> Result<Expr> {
        if self.word("NOT") {
            self.at += 1;
            return Ok(self.one()?.negate());
        }
        if self.sign("(") {
            let e = self.all()?;
            return if self.sign(")") { Ok(e) } else { Err("has an unclosed bracket".into()) };
        }
        let name = match self.tokens.get(self.at) {
            Some(Token::Word(w) | Token::Text(w)) => w.clone(),
            _ => return Err("is not written as we expect".into()),
        };
        self.at += 1;
        if self.word("IN") {
            self.at += 1;
            let values = self.list()?;
            let tests = values.iter().map(|v| self.equals(&name, v)).collect::<Result<_>>()?;
            return Ok(Expr::or(tests));
        }
        let Some(Token::Sign(sign)) = self.tokens.get(self.at).cloned() else {
            // A word on its own is looked for anywhere in the event.
            let mut p = vec![Part::Any];
            p.extend(pattern(&name));
            p.push(Part::Any);
            return Ok(Expr::test("", Op::Like(p)));
        };
        if sign == ")" || sign == "," {
            return Err("is not written as we expect".into());
        }
        self.at += 1;
        let value = match self.tokens.get(self.at) {
            Some(Token::Word(w) | Token::Text(w)) => w.clone(),
            _ => return Err("is not written as we expect".into()),
        };
        self.at += 1;
        match sign {
            "=" | "==" => self.equals(&name, &value),
            "!=" => Ok(self.equals(&name, &value)?.negate()),
            other => {
                let how = compare(other).ok_or("is not written as we expect")?;
                test(&name, Op::Compare(how, value), self.names)
            }
        }
    }

    fn equals(&self, name: &str, value: &str) -> Result<Expr> {
        let network = value.split_once('/').is_some_and(|(ip, bits)| {
            ip.parse::<std::net::IpAddr>().is_ok() && bits.parse::<u8>().is_ok()
        });
        let op = if network { Op::Cidr(value.to_string()) } else { Op::Like(pattern(value)) };
        test(name, op, self.names)
    }

    fn list(&mut self) -> Result<Vec<String>> {
        if !self.sign("(") {
            return Err("is not written as we expect".into());
        }
        let mut out = Vec::new();
        while !self.sign(")") {
            match self.tokens.get(self.at) {
                Some(Token::Word(w) | Token::Text(w)) => out.push(w.clone()),
                Some(Token::Sign(",")) => {}
                _ => return Err("has an unclosed list".into()),
            }
            self.at += 1;
        }
        Ok(out)
    }
}

/// The expression language of `where` and `eval`. "And" binds tighter.
struct EvalParser<'a> {
    tokens: Vec<Token>,
    at: usize,
    names: &'a HashMap<String, Binding>,
}

#[derive(Debug, Clone)]
enum Value {
    Field(String),
    Text(String),
    Truth(Expr),
    Lost(&'static str),
}

impl<'a> EvalParser<'a> {
    fn value(text: &str, names: &'a HashMap<String, Binding>) -> Result<Value> {
        let mut p = EvalParser { tokens: tokens(text, true)?, at: 0, names };
        let v = p.or()?;
        if p.at < p.tokens.len() { Err("is not written as we expect".into()) } else { Ok(v) }
    }

    fn condition(text: &str, names: &'a HashMap<String, Binding>) -> Result<Expr> {
        truth(Self::value(text, names)?)
    }

    fn word(&mut self, word: &str) -> bool {
        let is = matches!(self.tokens.get(self.at), Some(Token::Word(w)) if w.eq_ignore_ascii_case(word));
        self.at += usize::from(is);
        is
    }

    fn sign(&mut self, sign: &str) -> bool {
        let is = matches!(self.tokens.get(self.at), Some(Token::Sign(s)) if *s == sign);
        self.at += usize::from(is);
        is
    }

    fn or(&mut self) -> Result<Value> {
        let first = self.and()?;
        if !self.word("OR") {
            return Ok(first);
        }
        let mut items = vec![truth(first)?, truth(self.and()?)?];
        while self.word("OR") {
            items.push(truth(self.and()?)?);
        }
        Ok(Value::Truth(Expr::or(items)))
    }

    fn and(&mut self) -> Result<Value> {
        let first = self.not()?;
        if !self.word("AND") {
            return Ok(first);
        }
        let mut items = vec![truth(first)?, truth(self.not()?)?];
        while self.word("AND") {
            items.push(truth(self.not()?)?);
        }
        Ok(Value::Truth(Expr::and(items)))
    }

    fn not(&mut self) -> Result<Value> {
        if self.word("NOT") {
            return Ok(Value::Truth(truth(self.not()?)?.negate()));
        }
        let left = self.sum()?;
        for sign in ["!=", "<=", ">=", "==", "=", "<", ">"] {
            if self.sign(sign) {
                let right = self.sum()?;
                return self.compare(left, sign, right).map(Value::Truth);
            }
        }
        if self.word("LIKE") {
            let right = self.sum()?;
            return self.like(left, right).map(Value::Truth);
        }
        let negated = matches!(self.tokens.get(self.at), Some(Token::Word(w)) if w.eq_ignore_ascii_case("NOT"));
        self.at += usize::from(negated);
        if self.word("IN") {
            if !self.sign("(") {
                return Err("is not written as we expect".into());
            }
            let values = self.arguments()?;
            let e = self.is_any(left, values)?;
            return Ok(Value::Truth(if negated { e.negate() } else { e }));
        }
        Ok(left)
    }

    fn sum(&mut self) -> Result<Value> {
        let mut value = self.atom()?;
        while matches!(self.tokens.get(self.at), Some(Token::Sign("+" | "-" | "/" | "%" | "*" | "."))) {
            self.at += 1;
            self.atom()?;
            value = Value::Lost(COMPUTED);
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
                return Err("has an unclosed bracket".into());
            }
        }
    }

    fn atom(&mut self) -> Result<Value> {
        let token = self.tokens.get(self.at).cloned().ok_or("ends too early")?;
        self.at += 1;
        match token {
            Token::Sign("(") => {
                let v = self.or()?;
                if self.sign(")") { Ok(v) } else { Err("has an unclosed bracket".into()) }
            }
            Token::Sign("-") => self.atom().map(|v| match v {
                Value::Text(t) => Value::Text(format!("-{t}")),
                _ => Value::Lost(COMPUTED),
            }),
            Token::Text(t) => Ok(Value::Text(unescape(&t))),
            Token::Word(w) if w.starts_with(|c: char| c.is_ascii_digit()) => Ok(Value::Text(w)),
            Token::Word(w) if self.sign("(") => {
                let args = self.arguments()?;
                self.call(&w.to_lowercase(), args)
            }
            Token::Word(w) | Token::Name(w) => Ok(Value::Field(w)),
            _ => Err("is not written as we expect".into()),
        }
    }

    fn call(&self, name: &str, mut args: Vec<Value>) -> Result<Value> {
        let second = args.get(1).cloned();
        let first = if args.is_empty() { None } else { Some(args.remove(0)) };
        let field = |v: Option<Value>| match v {
            Some(Value::Field(f)) => Ok(f),
            Some(Value::Lost(why)) => Err(why.to_string()),
            _ => Err(COMPUTED.to_string()),
        };
        Ok(match (name, second) {
            ("lower" | "upper" | "tostring" | "trim" | "ltrim" | "rtrim" | "tonumber", None) => {
                first.unwrap_or(Value::Lost(COMPUTED))
            }
            ("like", Some(p)) => Value::Truth(self.like(first.ok_or("is not written as we expect")?, p)?),
            ("match", Some(Value::Text(re))) => Value::Truth(test(&field(first)?, Op::Regex(plain_regex(&re)), self.names)?),
            ("cidrmatch", Some(ip)) => match first {
                Some(Value::Text(net)) => Value::Truth(test(&field(Some(ip))?, Op::Cidr(net), self.names)?),
                _ => Value::Lost(COMPUTED),
            },
            ("in", Some(_)) => Value::Truth(self.is_any(first.ok_or("is not written as we expect")?, args)?),
            ("isnull", None) => Value::Truth(test(&field(first)?, Op::Exists(false), self.names)?),
            ("isnotnull", None) => Value::Truth(test(&field(first)?, Op::Exists(true), self.names)?),
            ("true", None) => Value::Truth(Expr::True),
            ("false", None) => Value::Truth(Expr::False),
            _ => Value::Lost(COMPUTED),
        })
    }

    fn like(&self, field: Value, p: Value) -> Result<Expr> {
        let (Value::Field(f), Value::Text(p)) = (field, p) else { return Err(COMPUTED.into()) };
        let part = |c| match c {
            '%' => Part::Any,
            '_' => Part::One,
            c => Part::Char(c),
        };
        test(&f, Op::Like(p.chars().map(part).collect()), self.names)
    }

    fn is_any(&self, field: Value, values: Vec<Value>) -> Result<Expr> {
        values.into_iter().map(|v| self.compare(field.clone(), "=", v)).collect::<Result<_>>().map(Expr::or)
    }

    fn compare(&self, left: Value, sign: &str, right: Value) -> Result<Expr> {
        let (f, v) = match (left, right) {
            (Value::Lost(why), _) | (_, Value::Lost(why)) => return Err(why.into()),
            (Value::Field(f), Value::Text(v)) => (f, v),
            (Value::Field(a), Value::Field(b)) => {
                // Unquoted "true" and the like name a field that is not there.
                let lost = [&a, &b].into_iter().find_map(|n| match self.names.get(&plain_name(n)) {
                    Some(Binding::Lost(why)) => Some(*why),
                    _ => None,
                });
                return Err(lost.unwrap_or("compares two fields").into());
            }
            _ => return Err(COMPUTED.into()),
        };
        match sign {
            "=" | "==" => test(&f, Op::Like(literal(&v)), self.names),
            "!=" => Ok(test(&f, Op::Like(literal(&v)), self.names)?.negate()),
            other => test(&f, Op::Compare(compare(other).unwrap_or("gt"), v), self.names),
        }
    }
}

fn truth(v: Value) -> Result<Expr> {
    match v {
        Value::Truth(e) => Ok(e),
        Value::Lost(why) => Err(why.into()),
        _ => Err("is not written as we expect".into()),
    }
}

fn tstats(text: &str, names: &mut HashMap<String, Binding>) -> Result<(String, Expr)> {
    let tokens = tokens(text, false)?;
    let is = |t: &Token, words: &[&str]| matches!(t, Token::Word(w) if words.iter().any(|x| w.eq_ignore_ascii_case(x)));
    let model = tokens
        .windows(3)
        .find_map(|w| match w {
            [Token::Word(d), Token::Sign("="), Token::Word(m) | Token::Text(m)] if d.eq_ignore_ascii_case("datamodel") => {
                Some(m.clone())
            }
            _ => None,
        })
        .ok_or("looks at a source we do not know")?;
    let mut condition = Vec::new();
    let mut where_at = None;
    for (i, t) in tokens.iter().enumerate() {
        if is(t, &["where"]) {
            where_at = Some(i);
        } else if is(t, &["by", "groupby"]) {
            if let Some(start) = where_at.take() {
                condition = tokens[start + 1..i].to_vec();
            }
        }
    }
    if let Some(start) = where_at {
        condition = tokens[start + 1..].to_vec();
    }
    let e = SearchParser::parse_tokens(condition, names)?;
    // The condition sees the events; later stages see the totals.
    stats(text, names);
    // "nodename" picks a part of the data model.
    let e = e.map(&mut |f, op| Ok(if f == "nodename" { Expr::True } else { Expr::Test(f, op) }))?;
    Ok((model, e))
}

/// Notes which names hold totals from now on.
fn stats(text: &str, names: &mut HashMap<String, Binding>) {
    let Ok(tokens) = tokens(text, false) else { return };
    names.insert("count".into(), Binding::Lost(COUNTS));
    for w in 0..tokens.len() {
        // values(x) as y
        let [Token::Word(f), Token::Sign("("), rest @ ..] = &tokens[w..] else { continue };
        let Some(close) = rest.iter().position(|t| *t == Token::Sign(")")) else { continue };
        let inner = match &rest[..close] {
            [Token::Word(x) | Token::Text(x)] => plain_name(x),
            _ => String::new(),
        };
        let kept = ["values", "first", "last", "earliest", "latest", "list", "mode"];
        let binding = if kept.contains(&f.to_lowercase().as_str()) && !inner.is_empty() {
            names.get(&inner).cloned().unwrap_or(Binding::Field(inner.clone()))
        } else {
            Binding::Lost(COUNTS)
        };
        match &rest[close + 1..] {
            [Token::Word(a), Token::Word(n) | Token::Text(n), ..] if a.eq_ignore_ascii_case("as") => {
                names.insert(plain_name(n), binding);
            }
            _ => {
                names.insert(format!("{f}({inner})"), binding);
            }
        }
    }
    for w in tokens.windows(3) {
        if let [Token::Word(c), Token::Word(a), Token::Word(n) | Token::Text(n)] = w {
            if c.eq_ignore_ascii_case("count") && a.eq_ignore_ascii_case("as") {
                names.insert(n.clone(), Binding::Lost(COUNTS));
            }
        }
    }
}

fn rename(text: &str, names: &mut HashMap<String, Binding>) -> Result<()> {
    let tokens = tokens(text, false)?;
    for w in tokens.windows(3) {
        if let [Token::Word(from) | Token::Text(from), Token::Word(a), Token::Word(to) | Token::Text(to)] = w {
            if a.eq_ignore_ascii_case("as") && !from.contains('*') {
                let from = plain_name(from);
                let binding = names.get(&from).cloned().unwrap_or(Binding::Field(from));
                names.insert(plain_name(to), binding);
            }
        }
    }
    Ok(())
}

fn eval(text: &str, names: &mut HashMap<String, Binding>) {
    let mut depth = 0;
    let (mut quoted, mut escaped) = (false, false);
    let assignments = text.split(|c: char| {
        match c {
            '"' if !escaped => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth -= 1,
            _ => {}
        }
        escaped = c == '\\' && !escaped;
        c == ',' && depth == 0 && !quoted
    });
    for a in assignments.collect::<Vec<_>>() {
        let Some((name, value)) = a.split_once('=') else { continue };
        let binding = match EvalParser::value(value, names) {
            Ok(Value::Field(f)) => names.get(&plain_name(&f)).cloned().unwrap_or(Binding::Field(plain_name(&f))),
            Ok(Value::Lost(why)) => choice(value, names).unwrap_or(Binding::Lost(why)),
            Ok(Value::Truth(e)) => Binding::Choice(e, "true".into(), "false".into()),
            _ => Binding::Lost(COMPUTED),
        };
        names.insert(plain_name(name), binding);
    }
}

/// `if(condition, "a", "b")`
fn choice(text: &str, names: &HashMap<String, Binding>) -> Option<Binding> {
    let inner = text.trim().strip_prefix("if")?.trim_start().strip_prefix('(')?.strip_suffix(')')?;
    let mut p = EvalParser { tokens: tokens(inner, true).ok()?, at: 0, names };
    let mut args = Vec::new();
    loop {
        args.push(p.or().ok()?);
        if p.at == p.tokens.len() {
            break;
        }
        p.sign(",").then_some(())?;
    }
    match <[Value; 3]>::try_from(args).ok()? {
        [Value::Truth(e), Value::Text(a), Value::Text(b)] => Some(Binding::Choice(e, a, b)),
        _ => None,
    }
}

/// Fields cut out of a text are not fields of the event.
fn extracted(text: &str, names: &mut HashMap<String, Binding>) {
    for start in ["(?<", "(?P<", "output="] {
        for part in text.split(start).skip(1) {
            let name: String = part.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            names.insert(name, Binding::Lost(COMPUTED));
        }
    }
}

fn looked_up(text: &str, names: &mut HashMap<String, Binding>) {
    let words: Vec<&str> = text.split(|c: char| c.is_whitespace() || c == ',').filter(|w| !w.is_empty()).collect();
    let output = words.iter().position(|w| w.to_uppercase().starts_with("OUTPUT"));
    for w in output.map_or(&words[..], |i| &words[i + 1..]) {
        names.insert(plain_name(w), Binding::Lost(LOOKUP));
    }
}

/// `regex field="..."` keeps what matches, `!=` what does not.
fn regex_command(text: &str, names: &HashMap<String, Binding>) -> Result<Expr> {
    let (name, rest) = text.split_once('=').ok_or("is not written as we expect")?;
    let re = rest.trim().trim_matches('"').replace("\\\"", "\"");
    let negated = name.trim_end().ends_with('!');
    let e = test(name.trim_end().trim_end_matches('!'), Op::Regex(plain_regex(&re)), names)?;
    Ok(if negated { e.negate() } else { e })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::containing;

    fn read(text: &str) -> Result<Search> {
        let mut macros = Macros::new();
        macros.insert("shells".into(), (vec![], "(Processes.process_name IN (cmd.exe, \"pw*.exe\"))".into()));
        parse(text, &macros)
    }

    fn is(field: &str, p: &str) -> Expr {
        Expr::test(field, Op::Like(pattern(p)))
    }

    #[test]
    fn data_model_search_with_macro() {
        let s = read(
            "| tstats `security_content_summariesonly` count min(_time) as firstTime FROM datamodel=Endpoint.Processes \
             WHERE `shells` Processes.process=\"*\\\\Temp\\\\*\" by Processes.dest | `drop_dm_object_name(Processes)` | `x_filter`",
        );
        let s = s.unwrap();
        assert_eq!(s.source, "Endpoint.Processes");
        let shells = Expr::Or(vec![is("process_name", "cmd.exe"), is("process_name", "pw*.exe")]);
        let temp = Expr::test("process", Op::Like(containing(r"\Temp\")));
        assert_eq!(s.expr, Expr::And(vec![shells, temp]));
    }

    #[test]
    fn or_binds_tighter_than_and_in_searches_only() {
        let s = read("`sysmon` a=1 b=2 OR c=3").unwrap();
        assert_eq!((s.source.as_str(), s.expr), ("sysmon", Expr::And(vec![is("a", "1"), Expr::Or(vec![is("b", "2"), is("c", "3")])])));
        let s = read("`sysmon` x=0 | where a=1 AND b=2 OR like(c,\"%z\")").unwrap();
        let either = Expr::Or(vec![Expr::And(vec![is("a", "1"), is("b", "2")]), is("c", "*z")]);
        assert_eq!(s.expr, Expr::And(vec![is("x", "0"), either]));
    }

    #[test]
    fn what_one_event_cannot_answer_is_refused() {
        let why = |s: &str| read(s).unwrap_err();
        assert_eq!(why("`sysmon` a=1 | stats count by b | where count > 5"), COUNTS);
        assert_eq!(why("`sysmon` a=1 | stats dc(x) as many by b | search many>=3"), COUNTS);
        assert_eq!(why("`sysmon` a=1 | lookup l a OUTPUT bad | search bad=true"), LOOKUP);
        assert_eq!(why("`sysmon` a=1 | join b [ search c=2 ]"), JOINS);
        assert_eq!(why("`sysmon` a=1 | eval n=len(a) | where n > 9"), COMPUTED);
        assert!(read("`sysmon` a=1 | stats count values(c) as d by b | where count > 0").is_ok());
    }

    #[test]
    fn renames_and_choices_lead_back_to_the_field() {
        let s = read("`sysmon` a=1 | rename b as c | eval d=if(match(c,\"^x\"),\"yes\",\"no\") | where d=\"yes\"").unwrap();
        assert_eq!(s.expr, Expr::And(vec![is("a", "1"), Expr::test("b", Op::Regex("^x".into()))]));
    }

    #[test]
    fn queries_are_mended_where_no_event_could_match_them() {
        // Doubled backslashes in text patterns, but not in paths.
        for (written, meant) in [
            (r"^\\w+\\:\\\\(?:[^\\\\]+\\\\){2,3}$", r"^\w+\:\\(?:[^\\]+\\){2,3}$"),
            (r"Windows\s+\\\\System32", r"Windows\s+\\System32"),
            (r"(?:\\d{1,3}[;\\s,]){12,}", r"(?:\d{1,3}[;\s,]){12,}"),
            (r"^c:\\windows\\system32\\[^\\]+\.dll$", r"^c:\\windows\\system32\\[^\\]+\.dll$"),
        ] {
            assert_eq!(plain_regex(written), meant);
            let s = read(&format!("`sysmon` b=1 | regex a=\"{written}\"")).unwrap();
            assert_eq!(s.expr, Expr::And(vec![is("b", "1"), Expr::test("a", Op::Regex(meant.into()))]));
        }
        let s = read("`sysmon` a=\"*&lt;Hidden&gt;true*\"").unwrap();
        assert_eq!(s.expr, Expr::test("a", Op::Like(containing("<Hidden>true"))));
        let s = read("`sysmon` AccessList=\"%%4416\"").unwrap();
        assert_eq!(s.expr, Expr::test("AccessList", Op::Like(containing("%%4416"))));
    }
}
