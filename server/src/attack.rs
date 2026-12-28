//! MITRE ATT&CK: which techniques exist, and which of them a rule looks for.

use crate::rules::Entry;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const MATRIX: &str = include_str!("../attack/attack.json");
/// Our own reading of rules whose authors named no technique. The rules
/// themselves stay as their authors wrote them.
const PLACED: &str = include_str!("../attack/placed.json");

#[derive(Deserialize)]
struct Known {
    names: BTreeMap<String, String>,
    /// Numbers that MITRE retired, and what took their place.
    moved: BTreeMap<String, String>,
}

static KNOWN: LazyLock<Known> = LazyLock::new(|| serde_json::from_str(MATRIX).expect("our own file"));
static OURS: LazyLock<BTreeMap<String, Vec<String>>> =
    LazyLock::new(|| serde_json::from_str(PLACED).expect("our own file"));

/// The tactics with their techniques, for the portal.
pub fn matrix() -> Value {
    serde_json::from_str(MATRIX).expect("our own file")
}

/// The technique as it is numbered today, or nothing if there is none.
fn current(tag: &str) -> Option<&'static str> {
    let id = tag.trim().to_ascii_uppercase();
    let id = id.strip_prefix("ATTACK.")?;
    let known = |id: &str| KNOWN.names.get_key_value(id).map(|(id, _)| id.as_str());
    let moved = || KNOWN.moved.get(id).map(String::as_str);
    // Of a part that is not known, at least the whole is.
    known(id).or_else(moved).or_else(|| known(id.split_once('.')?.0))
}

/// The techniques that a rule's own tags name.
pub fn named(tags: &[String]) -> Vec<String> {
    tags.iter().filter_map(|tag| current(tag)).map(String::from).collect()
}

/// What a rule looks for, and whether that is our reading of it.
pub fn techniques(id: &str, rule: &Entry) -> (Vec<&'static str>, bool) {
    let mut found: Vec<_> = rule.tags.iter().filter_map(|tag| current(tag)).collect();
    found.sort_unstable();
    found.dedup();
    match OURS.get(id) {
        Some(ours) if found.is_empty() => (ours.iter().map(String::as_str).collect(), true),
        _ => (found, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Catalog;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn old_and_misspelt_numbers_find_their_technique() {
        assert_eq!(current("attack.t1055.001"), Some("T1055.001"));
        assert_eq!(current("attack.T1562.001"), Some("T1685"));
        assert_eq!(current("attack.t1055.999"), Some("T1055"));
        for nothing in ["attack.stealth", "attack.g0016", "attack.t9999", "cve.2024-1", "t1055", ""] {
            assert_eq!(current(nothing), None, "{nothing}");
        }
    }

    #[test]
    fn matrix_and_placements_fit_together() {
        let matrix = matrix();
        let tactics = matrix["tactics"].as_array().unwrap();
        assert_eq!(tactics.len(), 15);
        let shown: BTreeSet<&str> = tactics
            .iter()
            .flat_map(|t| t["techniques"].as_array().unwrap())
            .map(|t| t.as_str().unwrap())
            .collect();
        for id in KNOWN.names.keys() {
            assert!(shown.contains(&id[..5]), "{id} has no place in the matrix");
        }
        assert!(shown.iter().all(|id| KNOWN.names.contains_key(*id)));
        let named = KNOWN.moved.values().chain(OURS.values().flatten());
        for id in named {
            assert!(KNOWN.names.contains_key(id), "{id} is not a technique");
        }
        assert!(KNOWN.moved.keys().all(|old| !KNOWN.names.contains_key(old)));
    }

    #[test]
    fn nearly_every_rule_has_a_technique() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let catalog = Catalog::load(&folder).unwrap();
        let without = catalog.rules.iter().filter(|(id, rule)| techniques(id, rule).0.is_empty()).count();
        assert!(without * 50 < catalog.rules.len(), "{without} rules have no technique");
        // One that names its technique itself needs no help from us.
        for id in OURS.keys() {
            if let Some(rule) = catalog.rules.get(id) {
                assert!(techniques(id, rule).1, "{} is placed twice", rule.title);
            }
        }
    }
}
