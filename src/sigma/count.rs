//! Rules that ask how many events there are, not only what each one is. In
//! Sigma's older notation: `condition: selection | count(User) by Address >= 10`
//! together with `timeframe: 5m`.

use crate::event::Event;
use anyhow::{bail, ensure, Context, Result};
use std::collections::{HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};

const MAX_COUNT: usize = 1_000;
const SECOND: u64 = 1_000;
const HOUR: u64 = 3_600 * SECOND;
const MAX_TIME: u64 = 24 * HOUR;
/// Groups that are counted at once for one rule.
const MAX_GROUPS: usize = 2_000;
/// Events are never this much late, unless somebody set the clock.
const CLOCK: u64 = 600 * SECOND;
/// Not a field of Windows: everything that one program set off, however many
/// shells are in between. The engine fills it in.
pub const TREE: &str = "ProcessTree";
const EXAMPLES: usize = 5;
const EXAMPLE_CHARS: usize = 80;

#[derive(Debug, Clone, PartialEq)]
pub struct Count {
    /// Only different values of this field count. `None`: every event does.
    pub of: Option<String>,
    /// Events that agree in these fields are counted together.
    pub by: Vec<String>,
    pub at_least: usize,
    pub within: u64,
}

impl Count {
    pub fn parse(text: &str, timeframe: &str) -> Result<Count> {
        let wrong = || format!("'{}' is not 'count(Field) by Field >= Number'", text.trim());
        let rest = text.trim().strip_prefix("count(").with_context(wrong)?;
        let (of, rest) = rest.split_once(')').with_context(wrong)?;
        let (by, number) = rest.split_once('>').with_context(wrong)?;
        let by = by.trim();
        let by = if by.is_empty() { "" } else { by.strip_prefix("by ").with_context(wrong)? };
        let name = |field: &str| -> Result<String> {
            let field = field.trim();
            ensure!(!field.is_empty() && field.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'), wrong());
            Ok(field.to_string())
        };
        let more = usize::from(!number.starts_with('='));
        let number: usize = number.trim_start_matches('=').trim().parse().with_context(wrong)?;
        let count = Count {
            of: if of.trim().is_empty() { None } else { Some(name(of)?) },
            by: if by.is_empty() { Vec::new() } else { by.split(',').map(name).collect::<Result<_>>()? },
            at_least: number.saturating_add(more),
            within: time(timeframe)?,
        };
        ensure!((2..=MAX_COUNT).contains(&count.at_least), "a count must be between 2 and {MAX_COUNT}");
        Ok(count)
    }

    /// The fields that every counted event must have.
    pub fn fields(&self) -> impl Iterator<Item = &String> {
        self.by.iter().chain(&self.of)
    }

    /// For people.
    pub fn describe(&self) -> String {
        let what = self.of.as_ref().map_or("events".into(), |f| format!("different values of {f}"));
        let by = if self.by.is_empty() { String::new() } else { format!(" with the same {}", self.by.join(" and ")) };
        format!("at least {} {what}{by} within {}", self.at_least, words(self.within))
    }
}

/// `30s`, `5m`, `2h` or `1d`.
fn time(text: &str) -> Result<u64> {
    let unit = match text.trim().chars().last() {
        Some('s') => SECOND,
        Some('m') => 60 * SECOND,
        Some('h') => HOUR,
        Some('d') => 24 * HOUR,
        _ => bail!("timeframe '{text}' is not like 30s, 5m or 2h"),
    };
    let number = text.trim();
    let number: u64 = number[..number.len() - 1].parse().with_context(|| format!("timeframe '{text}'"))?;
    let time = number.saturating_mul(unit);
    ensure!((SECOND..=MAX_TIME).contains(&time), "a timeframe must be between 1s and 24h");
    Ok(time)
}

fn words(ms: u64) -> String {
    let (number, unit) = match ms {
        ms if ms % HOUR == 0 => (ms / HOUR, "hour"),
        ms if ms % (60 * SECOND) == 0 => (ms / 60 / SECOND, "minute"),
        ms => (ms / SECOND, "second"),
    };
    format!("{number} {unit}{}", if number == 1 { "" } else { "s" })
}

/// What tells one event from another that happened in the same moment.
const IDENTITY: [&str; 8] = [
    "ProcessId", "CommandLine", "ImageLoaded", "TargetFilename", "TargetObject", "TargetImage", "SourcePort", "DestinationIp",
];

#[derive(Default)]
struct Tally {
    /// When, and which one.
    seen: VecDeque<(u64, u64)>,
    /// Some of the values that `seen` still has.
    examples: Vec<(u64, String)>,
    /// It was told, and is not told again before.
    quiet_until: u64,
    last: u64,
    within: u64,
}

impl Tally {
    fn matters(&self, now: u64) -> bool {
        self.last.saturating_add(self.within).max(self.quiet_until) >= now
    }
}

/// What was counted lately, for each rule and group.
#[derive(Default)]
pub struct Tallies(HashMap<String, HashMap<u64, Tally>>);

impl Tallies {
    /// Counts an event that a rule matches. Once there are enough, tells what
    /// was counted, and then nothing about the same for at least an hour.
    pub fn add(&mut self, rule: &str, count: &Count, event: &Event) -> Option<Vec<String>> {
        let value = |field: &String| {
            let text = event.text(field)?.trim().to_string();
            // This is how Windows writes that it does not know.
            (!text.is_empty() && text != "-").then_some(text)
        };
        let by: Vec<String> = count.by.iter().map(value).collect::<Option<_>>()?;
        let of = match &count.of {
            Some(field) => Some(value(field)?),
            None => None,
        };
        let mark = match &of {
            Some(v) => hash(&v.to_lowercase()),
            // The same event can come twice, once more is known about it.
            None => hash(&(event.ts, IDENTITY.map(|f| event.text(f)))),
        };
        let once = of.is_some() || !event.category.starts_with("service:");
        let key = hash(&by.iter().map(|v| v.to_lowercase()).collect::<Vec<_>>());

        if !self.0.contains_key(rule) {
            self.0.insert(rule.to_string(), HashMap::new());
        }
        let groups = self.0.get_mut(rule)?;
        if groups.len() >= MAX_GROUPS && !groups.contains_key(&key) {
            make_room(groups, event.ts);
        }
        let tally = groups.entry(key).or_default();
        // Records do not always come in order. But if the last one was from far
        // in the future, the clock was wrong then, and must not blind the rule.
        if event.ts.saturating_add(count.within.max(CLOCK)) < tally.last {
            *tally = Tally::default();
        }
        let now = event.ts.max(tally.last);
        (tally.last, tally.within) = (now, count.within);
        if now < tally.quiet_until {
            return None;
        }
        tally.seen.retain(|(ts, m)| ts.saturating_add(count.within) >= now && !(once && *m == mark));
        tally.seen.push_back((event.ts, mark));
        if let Some(v) = of {
            let seen = &tally.seen;
            tally.examples.retain(|(m, _)| *m != mark && seen.iter().any(|(_, s)| s == m));
            if tally.examples.len() < EXAMPLES {
                tally.examples.push((mark, v.chars().take(EXAMPLE_CHARS).collect()));
            }
        }
        if tally.seen.len() < count.at_least {
            return None;
        }
        let number = tally.seen.len();
        let within = words(count.within);
        let mut why = vec![match &count.of {
            Some(field) => {
                let some: Vec<&str> = tally.examples.iter().map(|(_, v)| v.as_str()).collect();
                format!("{number} different values of {field} within {within}, such as {}", some.join(", "))
            }
            None => format!("{number} times within {within}"),
        }];
        why.extend(count.by.iter().zip(&by).map(|(field, v)| format!("{field} = {v}")));
        tally.seen = VecDeque::new();
        tally.examples = Vec::new();
        tally.quiet_until = now.saturating_add(count.within.max(HOUR));
        Some(why)
    }

    /// Keeps only what was counted for some rules.
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        self.0.retain(|rule, _| keep(rule));
    }

    /// Forgets what is too old to matter.
    pub fn prune(&mut self, now: u64) {
        self.0.values_mut().for_each(|groups| groups.retain(|_, t| t.matters(now)));
        self.0.retain(|_, groups| !groups.is_empty());
    }
}

fn hash(what: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    what.hash(&mut hasher);
    hasher.finish()
}

/// Somebody may produce new groups faster than old ones end. Then half of them
/// go: first those that are far from an alert, and of these the oldest. What
/// was told goes last, or it would be told again.
fn make_room(groups: &mut HashMap<u64, Tally>, now: u64) {
    groups.retain(|_, t| t.matters(now));
    if groups.len() < MAX_GROUPS {
        return;
    }
    let mut order: Vec<_> = groups.iter().map(|(key, t)| (t.quiet_until > now, t.seen.len(), t.last, *key)).collect();
    order.sort_unstable();
    for (.., key) in &order[..order.len() / 2] {
        groups.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(ts: u64, address: &str, user: &str) -> Event {
        serde_json::from_value(json!({"ts": ts, "category": "c", "Address": address, "User": user})).unwrap()
    }

    #[test]
    fn only_clear_counts_are_read() {
        let c = Count::parse(" count(User) by Address, Port >= 10", "5m").unwrap();
        assert_eq!(c, Count { of: Some("User".into()), by: vec!["Address".into(), "Port".into()], at_least: 10, within: 300_000 });
        assert_eq!(c.describe(), "at least 10 different values of User with the same Address and Port within 5 minutes");
        let c = Count::parse("count() > 3", "1h").unwrap();
        assert_eq!((c.of.as_ref(), c.by.len(), c.at_least, c.within), (None, 0, 4, HOUR));
        for (text, time) in [
            ("count(User) by Address < 10", "5m"), ("count(User) by Address = 10", "5m"), ("sum(User) > 3", "5m"),
            ("count(User) Address > 3", "5m"), ("count(User|x) > 3", "5m"), ("count() by > 3", "5m"), ("count() > 3 or a", "5m"),
            ("count() > 0", "5m"), ("count() >= 1001", "5m"), ("count() > 3", ""), ("count() > 3", "5"), ("count() > 3", "0s"),
            ("count() > 3", "25h"), ("count() > 3", "-1m"), ("count() > 3", "ü"), ("count() by a,, b > 3", "5m"),
        ] {
            assert!(Count::parse(text, time).is_err(), "{text} {time}");
        }
    }

    #[test]
    fn different_values_count_within_the_time() {
        let c = Count::parse("count(User) by Address >= 3", "10s").unwrap();
        let mut t = Tallies::default();
        let mut add = |ts, address: &str, user: &str| t.add("r", &c, &event(ts, address, user));
        assert!(add(1_000, "a", "u1").is_none() && add(2_000, "a", "U1").is_none(), "the same user twice");
        assert!(add(3_000, "b", "u2").is_none() && add(3_500, "a", "-").is_none() && add(3_600, "", "u9").is_none());
        assert!(add(4_000, "a", "u2").is_none());
        let why = add(5_000, "A", "u3").unwrap();
        assert_eq!(why, ["3 different values of User within 10 seconds, such as U1, u2, u3", "Address = A"]);
        // Told once, although it goes on.
        assert!((4..99).all(|i| add(5_000 + i, "a", &format!("u{i}")).is_none()));
        let later = 5_000 + HOUR;
        assert!(add(later, "a", "u1").is_none() && add(later + 1, "a", "u2").is_none() && add(later + 2, "a", "u3").is_some());
        // Slowly is not enough.
        assert!((0..50).all(|i| add(20_000 + i * 6_000, "slow", &format!("u{i}")).is_none()));
    }

    #[test]
    fn events_count_also_out_of_order() {
        let c = Count::parse("count() by Address > 2", "10s").unwrap();
        let mut t = Tallies::default();
        let mut add = |ts| t.add("r", &c, &event(ts, "a", "u")).is_some();
        assert_eq!([add(9_000), add(8_000), add(30_000), add(29_000), add(31_000)], [false, false, false, false, true]);
    }

    #[test]
    fn a_wrong_clock_does_not_blind_a_rule() {
        let c = Count::parse("count(User) by Address >= 3", "10m").unwrap();
        let mut t = Tallies::default();
        let mut add = |ts, user: &str| t.add("r", &c, &event(ts, "a", user)).is_some();
        let (now, year) = (10 * HOUR, 9_000 * HOUR);
        assert!(!add(now, "u1") && !add(now + year, "u2"));
        assert!(!add(now + 1, "u1") && !add(now + 2, "u2") && add(now + 3, "u3"));
        // It was told in the future, and is told again now.
        assert!(!add(now + year, "u1") && !add(now + year + 1, "u2") && add(now + year + 2, "u3"));
        assert!(!add(now + 4, "u1") && !add(now + 5, "u2") && add(now + 6, "u3"));
        assert!(!add(u64::MAX, "u1") && !add(now + 7, "u1"), "no overflow");
    }

    #[test]
    fn examples_are_from_the_time_that_counts() {
        let c = Count::parse("count(User) by Address >= 4", "10s").unwrap();
        let mut t = Tallies::default();
        let mut add = |ts, user: &str| t.add("r", &c, &event(ts, "a", user));
        assert!((0..9).all(|i| add(i * 9_000, &format!("morning{i}")).is_none()));
        assert!(add(100_000, "u1").is_none() && add(100_001, "u2").is_none() && add(100_002, "u1").is_none());
        assert!(add(100_003, "u3").is_none());
        assert_eq!(add(100_004, "u4").unwrap()[0], "4 different values of User within 10 seconds, such as u2, u1, u3, u4");
    }

    #[test]
    fn an_event_that_comes_twice_counts_once() {
        let c = Count::parse("count() by User >= 3", "10s").unwrap();
        let load = |category: &str, ts: u64, library: &str| -> Event {
            serde_json::from_value(json!({"ts": ts, "category": category, "User": "u", "ProcessId": 7, "ImageLoaded": library})).unwrap()
        };
        let mut t = Tallies::default();
        for (ts, library) in [(1, "a.dll"), (1, "b.dll"), (1, "a.dll"), (1, "b.dll")] {
            assert!(t.add("r", &c, &load("image_load", ts, library)).is_none());
        }
        assert!(t.add("r", &c, &load("image_load", 2, "a.dll")).is_some());
        // Records of a log come once, and many look the same.
        assert!(t.add("s", &c, &load("service:security", 1, "")).is_none() && t.add("s", &c, &load("service:security", 1, "")).is_none());
        assert!(t.add("s", &c, &load("service:security", 1, "")).is_some());
    }

    #[test]
    fn a_flood_of_groups_is_bounded() {
        let c = Count::parse("count() by Address > 2", "1h").unwrap();
        let mut t = Tallies::default();
        let add = |t: &mut Tallies, rule: &str, ts: u64, address: &str| t.add(rule, &c, &event(ts, address, "u")).is_some();
        assert!(!add(&mut t, "other", 0, "slow") && !add(&mut t, "other", 1, "slow"), "one short of an alert");
        assert!(!add(&mut t, "r", 0, "close") && !add(&mut t, "r", 1, "close"));
        assert!(!add(&mut t, "r", 0, "told") && !add(&mut t, "r", 1, "told") && add(&mut t, "r", 2, "told"));
        for i in 0..5 * MAX_GROUPS as u64 {
            add(&mut t, "r", 10 + i, &format!("a{i}"));
            assert!(t.0["r"].len() <= MAX_GROUPS);
        }
        assert!((0..3).all(|i| !add(&mut t, "r", 50_000 + i, "told")), "not told twice");
        assert!(add(&mut t, "r", 50_000, "close") && add(&mut t, "other", 50_000, "slow"), "what is close is kept");
        t.prune(9 * HOUR);
        assert!(t.0.is_empty());
    }
}
