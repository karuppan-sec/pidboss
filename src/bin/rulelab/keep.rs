//! Carries our corrections of public rules over to newer copies of them.

use anyhow::{Context, Result};
use edr::sigma;
use serde_yaml_ng::Value as Yaml;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// The text of each corrected rule, by the rule's id. Its key `changed` says why
/// we corrected it, and `was` in there is the fingerprint of the original
/// detection. A new correction needs no `was`, it gets one here.
#[derive(Default)]
pub struct Corrections(BTreeMap<String, String>);

impl Corrections {
    pub fn load(dir: &Path) -> Result<Self> {
        let mut out = Self::default();
        for path in sigma::rule_files(dir)? {
            let text = fs::read_to_string(&path)?;
            let rule: Yaml = serde_yaml_ng::from_str(&text).with_context(|| path.display().to_string())?;
            if let (Some(id), Some(_)) = (id(&rule), rule.get("changed")) {
                out.0.insert(id, text);
            }
        }
        Ok(out)
    }

    pub fn has(&self, id: &str) -> bool {
        self.0.contains_key(id)
    }

    /// Puts our correction into a fresh copy of the rule, if we have one. The
    /// rest of the text stays as it is, with its comments.
    pub fn apply(&self, fresh: String) -> Result<String> {
        let Ok(rule) = serde_yaml_ng::from_str::<Yaml>(&fresh) else { return Ok(fresh) };
        let Some(ours) = id(&rule).and_then(|id| self.0.get(&id)) else { return Ok(fresh) };
        let now = fingerprint(&rule["detection"])?;
        let corrected: Yaml = serde_yaml_ng::from_str(ours)?;
        let was = corrected["changed"]["was"].as_str();
        if was.is_some_and(|was| was != now) {
            println!("look at our change again, its source is different now: {}", rule["title"].as_str().unwrap_or("?"));
        }

        let ours: BTreeMap<_, _> = parts(ours).into_iter().collect();
        let mut out = String::new();
        for (key, text) in parts(&fresh) {
            out += match key {
                "detection" | "level" => ours.get(key).with_context(|| format!("our change has no {key}"))?,
                "changed" | "tests" => "",
                _ => text,
            };
            end_line(&mut out);
        }
        for key in ["changed", "tests"] {
            out += ours.get(key).copied().unwrap_or_default();
            end_line(&mut out);
            if key == "changed" && was.is_none() {
                out += &format!("  was: '{now}'\n");
            }
        }
        Ok(out)
    }
}

/// Some authors number their rules.
fn id(rule: &Yaml) -> Option<String> {
    let id = &rule["id"];
    id.as_str().map(str::to_string).or_else(|| id.as_u64().map(|n| n.to_string()))
}

fn end_line(text: &mut String) {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
}

/// Splits a rule's text at its outermost keys. What stands before the first has
/// an empty key.
fn parts(text: &str) -> Vec<(&str, &str)> {
    let mut starts = vec![(0, "")];
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if line.starts_with(|c: char| c.is_ascii_alphabetic()) {
            if let Some((key, _)) = line.split_once(':') {
                starts.push((at, key));
            }
        }
        at += line.len();
    }
    let ends = starts.iter().skip(1).map(|(at, _)| *at).chain([text.len()]);
    starts.iter().zip(ends).map(|((from, key), to)| (*key, &text[*from..to])).collect()
}

/// Short and the same everywhere, unlike the hashes of the standard library.
fn fingerprint(detection: &Yaml) -> Result<String> {
    let text = serde_yaml_ng::to_string(detection)?;
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
    Ok(format!("{hash:016x}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRESH: &str = "\
# source
title: t
id: a
detection:
    s: # note
        Image|endswith: '\\x.exe'
    condition: s
falsepositives:
- Unknown
# more
level: high";

    #[test]
    fn our_corrections_survive_a_new_copy() {
        let ours = "id: a\ndetection:\n    s: {Image|endswith: '\\y.exe'}\n    condition: s\nlevel: medium\n\
                    changed:\n  why: too loose\ntests:\n  match: [{Image: '\\y.exe'}]\n";
        let with = |ours: &str| Corrections(BTreeMap::from([("a".to_string(), ours.to_string())]));
        let once = with(ours).apply(FRESH.into()).unwrap();
        let was = fingerprint(&serde_yaml_ng::from_str::<Yaml>(FRESH).unwrap()["detection"]).unwrap();
        assert_eq!(
            once,
            format!(
                "# source\ntitle: t\nid: a\ndetection:\n    s: {{Image|endswith: '\\y.exe'}}\n    condition: s\n\
                 falsepositives:\n- Unknown\n# more\nlevel: medium\nchanged:\n  why: too loose\n  was: '{was}'\n\
                 tests:\n  match: [{{Image: '\\y.exe'}}]\n"
            )
        );
        assert_eq!(with(&once).apply(FRESH.into()).unwrap(), once, "a second time changes nothing");
        assert_eq!(with(&once).apply(once.clone()).unwrap(), once);
    }

    #[test]
    fn an_id_can_be_a_number() {
        assert_eq!(id(&serde_yaml_ng::from_str("id: 200043").unwrap()).as_deref(), Some("200043"));
        assert_eq!(id(&serde_yaml_ng::from_str("id: a").unwrap()).as_deref(), Some("a"));
        assert_eq!(id(&serde_yaml_ng::from_str("title: a").unwrap()), None);
    }

    #[test]
    fn other_rules_stay_as_they_are() {
        assert_eq!(Corrections::default().apply(FRESH.into()).unwrap(), FRESH);
    }
}
