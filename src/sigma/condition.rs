//! Conditions: how a rule's selections combine.

use super::selection::{all, any, name_matches, Outcomes, Selection, Verdict, View};
use crate::event::Gaps;
use anyhow::{bail, ensure, Context, Result};

#[derive(Debug)]
pub enum Expr {
    Selection(usize),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    AtLeast(usize, Vec<usize>),
}

impl Expr {
    /// Parses a condition. `names` holds the selection names, in the order the
    /// resulting indexes refer to.
    pub fn parse(text: &str, names: &[String]) -> Result<Expr> {
        let spaced = text.replace('(', " ( ").replace(')', " ) ");
        let tokens = spaced.split_whitespace().map(str::to_string).collect();
        let mut p = Parser { tokens, pos: 0, names };
        let expr = p.or()?;
        if let Some(extra) = p.tokens.get(p.pos) {
            bail!("unexpected '{extra}'");
        }
        Ok(expr)
    }

    pub fn eval(&self, sels: &[Selection], view: &View) -> Verdict {
        match self {
            Expr::Selection(i) => sels[*i].eval(view),
            Expr::Not(e) => e.eval(sels, view).map(|v| !v),
            Expr::And(es) => all(es.iter().map(|e| e.eval(sels, view))),
            Expr::Or(es) => any(es.iter().map(|e| e.eval(sels, view))),
            Expr::AtLeast(n, ids) => {
                let (mut hits, mut unknown) = (0, 0);
                for i in ids {
                    match sels[*i].eval(view) {
                        Some(true) => hits += 1,
                        Some(false) => {}
                        None => unknown += 1,
                    }
                    if hits == *n {
                        return Some(true);
                    }
                }
                if hits + unknown < *n { Some(false) } else { None }
            }
        }
    }

    /// What can come out for events with these gaps.
    pub fn outcomes(&self, sels: &[Selection], gaps: Gaps) -> Outcomes {
        match self {
            Expr::Selection(i) => sels[*i].outcomes(gaps),
            Expr::Not(e) => e.outcomes(sels, gaps).not(),
            Expr::And(es) => Outcomes::all(es.iter().map(|e| e.outcomes(sels, gaps))),
            Expr::Or(es) => Outcomes::any(es.iter().map(|e| e.outcomes(sels, gaps))),
            Expr::AtLeast(n, ids) => {
                let each: Vec<_> = ids.iter().map(|i| sels[*i].outcomes(gaps)).collect();
                Outcomes::at_least(*n, &each)
            }
        }
    }

    /// Exclusions (`not ...`) are left out: they are not why a rule fired.
    pub fn explain(&self, sels: &[Selection], view: &View, out: &mut Vec<String>) {
        match self {
            Expr::Selection(i) => sels[*i].explain(view, out),
            Expr::Not(_) => {}
            Expr::And(es) | Expr::Or(es) => {
                es.iter().filter(|e| e.eval(sels, view) == Some(true)).for_each(|e| e.explain(sels, view, out))
            }
            Expr::AtLeast(_, ids) => ids.iter().for_each(|i| sels[*i].explain(view, out)),
        }
    }
}

struct Parser<'a> {
    tokens: Vec<String>,
    pos: usize,
    names: &'a [String],
}

impl Parser<'_> {
    fn accept(&mut self, word: &str) -> bool {
        let hit = self.tokens.get(self.pos).is_some_and(|t| t.eq_ignore_ascii_case(word));
        self.pos += hit as usize;
        hit
    }

    fn or(&mut self) -> Result<Expr> {
        let mut items = vec![self.and()?];
        while self.accept("or") {
            items.push(self.and()?);
        }
        Ok(if items.len() == 1 { items.remove(0) } else { Expr::Or(items) })
    }

    fn and(&mut self) -> Result<Expr> {
        let mut items = vec![self.not()?];
        while self.accept("and") {
            items.push(self.not()?);
        }
        Ok(if items.len() == 1 { items.remove(0) } else { Expr::And(items) })
    }

    fn not(&mut self) -> Result<Expr> {
        if self.accept("not") {
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        if self.accept("(") {
            let inner = self.or()?;
            ensure!(self.accept(")"), "missing ')'");
            return Ok(inner);
        }
        let token = self.tokens.get(self.pos).context("unexpected end")?.clone();
        self.pos += 1;
        if self.accept("of") {
            return self.quantifier(&token);
        }
        let i = self.names.iter().position(|n| *n == token);
        Ok(Expr::Selection(i.with_context(|| format!("unknown selection '{token}'"))?))
    }

    fn quantifier(&mut self, count: &str) -> Result<Expr> {
        let target = self.tokens.get(self.pos).context("nothing after 'of'")?.clone();
        self.pos += 1;
        let them = target.eq_ignore_ascii_case("them");
        let mut ids = Vec::new();
        for (i, name) in self.names.iter().enumerate() {
            if if them { !name.starts_with('_') } else { name_matches(&target, name)? } {
                ids.push(i);
            }
        }
        ensure!(!ids.is_empty(), "'{target}' matches no selections");
        let n = match count.to_ascii_lowercase().as_str() {
            "all" => ids.len(),
            "any" => 1,
            n => n.parse().with_context(|| format!("bad quantifier '{count}'"))?,
        };
        ensure!((1..=ids.len()).contains(&n), "'{count} of {target}' can never be meaningful");
        Ok(Expr::AtLeast(n, ids))
    }
}
