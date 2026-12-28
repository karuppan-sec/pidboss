use super::*;
use serde_json::json;

fn rule(detection: &str) -> Result<Rule> {
    let body: String = detection.lines().map(|l| format!("  {}\n", l.trim_end())).collect();
    Rule::parse(&format!(
        "id: t\ntitle: t\nlevel: low\nlogsource: {{category: c, product: windows}}\ndetection:\n{body}"
    ))
}

fn hit(detection: &str, fields: serde_json::Value) -> bool {
    let mut v = json!({"ts": 1, "category": "c"});
    v.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
    let event: Event = serde_json::from_value(v).unwrap();
    rule(detection).unwrap().matches(&View::new(&event))
}

#[test]
fn strings_ignore_case_and_support_wildcards() {
    let d = "s: {A: 'C:\\*\\evil?.exe'}\ncondition: s";
    // `\*` is an escaped star, so this pattern has no wildcard before "evil".
    assert!(!hit(d, json!({"A": r"C:\x\evil1.exe"})));
    let d = "s: {A: 'C:\\\\*\\evil?.exe'}\ncondition: s";
    assert!(hit(d, json!({"A": r"c:\x\EVIL1.exe"})));
    assert!(!hit(d, json!({"A": r"c:\x\evil12.exe"})));
}

#[test]
fn modifiers() {
    let all = "s: {A|contains|all: [foo, bar]}\ncondition: s";
    assert!(hit(all, json!({"A": "bar foo"})));
    assert!(!hit(all, json!({"A": "foo"})));
    let dash = "s: {A|contains|windash: ' -enc'}\ncondition: s";
    assert!(hit(dash, json!({"A": "x /enc"})));
    assert!(hit(dash, json!({"A": "x \u{2013}enc"})));
    assert!(!hit(dash, json!({"A": "x enc"})));
    let cased = "s: {A|contains|cased: Foo}\ncondition: s";
    assert!(!hit(cased, json!({"A": "foo"})));
    let re = "s: {A|re|i: 'ab+c$'}\ncondition: s";
    assert!(hit(re, json!({"A": "xABBC"})));
    let gt = "s: {A|gt: 5}\ncondition: s";
    assert!(hit(gt, json!({"A": 6})) && !hit(gt, json!({"A": 5})));
}

#[test]
fn cidr_covers_mapped_addresses_and_edges() {
    let d = "s: {A|cidr: [10.0.0.0/8, 'fc00::/7', 1.2.3.4/32]}\ncondition: s";
    for ip in ["10.9.9.9", "::ffff:10.0.0.1", "fd00::1", "1.2.3.4"] {
        assert!(hit(d, json!({"A": ip})), "{ip}");
    }
    for ip in ["11.0.0.1", "1.2.3.5", "2001:db8::1", "junk"] {
        assert!(!hit(d, json!({"A": ip})), "{ip}");
    }
    assert!(hit("s: {A|cidr: 0.0.0.0/0}\ncondition: s", json!({"A": "8.8.8.8"})));
}

#[test]
fn missing_fields() {
    let null = "s: {A: null}\ncondition: s";
    assert!(hit(null, json!({})) && hit(null, json!({"A": ""})));
    assert!(!hit(null, json!({"A": "x"})));
    assert!(!hit("s: {A|contains: ''}\ncondition: s", json!({})));
    assert!(hit("s: {A|exists: false}\ncondition: s", json!({})));
}

#[test]
fn condition_precedence_and_quantifiers() {
    let sels = "a: {A: 1}\nb: {B: 1}\nc: {C: 1}\n";
    let f = |cond: &str, v| hit(&format!("{sels}condition: {cond}"), v);
    assert!(f("a or b and c", json!({"A": 1})));
    assert!(!f("(a or b) and c", json!({"A": 1})));
    assert!(!f("a and not b", json!({"A": 1, "B": 1})));
    assert!(f("2 of them", json!({"A": 1, "C": 1})));
    assert!(!f("all of them", json!({"A": 1, "C": 1})));
    let star = "sel_a: {A: 1}\nsel_b: {B: 1}\nother: {C: 1}\ncondition: 1 of sel_*";
    assert!(hit(star, json!({"B": 1})) && !hit(star, json!({"C": 1})));
}

#[test]
fn lists_of_maps_and_keywords() {
    let maps = "s:\n  - {A: 1}\n  - {B: 1, C: 1}\ncondition: s";
    assert!(hit(maps, json!({"A": 1})) && !hit(maps, json!({"B": 1})));
    assert!(hit("k: [needle]\ncondition: k", json!({"Z": "a needle here"})));
}

#[test]
fn a_rule_that_fails_its_own_test_does_not_load() {
    let with = |tests: &str| {
        Rule::parse(&format!(
            "id: t\ntitle: t\nlevel: low\nlogsource: {{category: c}}\ndetection: {{s: {{A: x}}, condition: s}}\ntests: {tests}"
        ))
    };
    assert!(with("{match: [{A: x}], ignore: [{A: y}]}").unwrap().tested);
    assert!(with("{match: [{A: y}]}").is_err());
    assert!(with("{ignore: [{A: x}]}").is_err());
    assert!(with("{matches: [{A: x}]}").is_err());
}

#[test]
fn explanation_names_the_fields_but_not_the_exclusions() {
    let r = rule("a: {A: 1}\nb: {B: 1}\nf: {C: 1}\ncondition: (a or b) and not f").unwrap();
    let e: Event = serde_json::from_value(json!({"ts": 1, "category": "c", "A": 1, "C": 2})).unwrap();
    assert_eq!(r.explain(&View::new(&e)), ["A = 1"]);
}

#[test]
fn unsupported_or_broken_rules_are_rejected() {
    for d in [
        "s: {A|expand: x}\ncondition: s",
        "s: {A|base64offset|contains: 'x*'}\ncondition: s",
        "s: {A: x}\ncondition: s | count() > 5",
        "s: {A: x}\ncondition: missing",
        "s: {A: x}\ncondition: (s",
        "s: {A: x}\ncondition: s s",
        "s: {A: x}\ncondition: 1 of nope_*",
        "s: {A: x}\ncondition: 0 of them",
        "s: {A: x}",
        "s: {A|i: x}\ncondition: s",
        "s: {A: []}\ncondition: s",
    ] {
        assert!(rule(d).is_err(), "{d}");
    }
}

#[test]
fn base64_is_found_at_any_offset() {
    let d = "s: {A|base64offset|contains: '::FromBase64String'}\ncondition: s";
    // base64 of "x", "xx" and "xxx" followed by "::FromBase64String(".
    for text in ["eDo6RnJvbUJhc2U2NFN0cmluZyg=", "eHg6OkZyb21CYXNlNjRTdHJpbmco", "eHh4OjpGcm9tQmFzZTY0U3RyaW5nKA=="] {
        assert!(hit(d, json!({"A": text})), "{text}");
        assert!(!hit(d, json!({"A": text.to_lowercase()})), "case matters");
    }
    let wide = "s: {A|wide|base64offset|contains: 'iex'}\ncondition: s";
    assert!(hit(wide, json!({"A": "aQBlAHgA"})));
}

#[test]
fn fields_can_be_compared_with_each_other() {
    let same = "s: {A|fieldref: B}\ncondition: s";
    assert!(hit(same, json!({"A": "Me", "B": "me"})));
    assert!(!hit(same, json!({"A": "me", "B": "you"})) && !hit(same, json!({"A": "me"})));
}

#[test]
fn keyword_lists_can_require_every_word() {
    let d = "k:\n  '|all': [foo, bar]\ncondition: k";
    assert!(hit(d, json!({"X": "foo", "Y": "a bar"})) && !hit(d, json!({"X": "foo"})));
}

#[test]
fn wildcards_at_the_ends() {
    for (pattern, good, bad) in [
        (r"*\a.exe", r"C:\x\A.exe", r"C:\x\a.exe.txt"),
        ("a*", "abc", "ba"),
        ("*b*", "abc", "ac"),
        ("a*c", "abc", "abcd"),
    ] {
        let d = format!("s: {{A: '{pattern}'}}\ncondition: s");
        assert!(hit(&d, json!({"A": good})) && !hit(&d, json!({"A": bad})), "{pattern}");
    }
    assert!(hit("s: {A: '*'}\ncondition: s", json!({"A": "x"})));
}

#[test]
fn registry_event_covers_every_registry_change() {
    let r = Rule::parse("id: t\ntitle: t\nlevel: low\nlogsource: {category: registry_event}\ndetection: {s: {A: x}, condition: s}").unwrap();
    let set = RuleSet::new(vec![r]);
    let event = |c: &str| serde_json::from_value(json!({"ts": 1, "category": c, "A": "x"})).unwrap();
    assert_eq!(set.matching(&event("registry_set")).len(), 1);
    assert_eq!(set.matching(&event("file_event")).len(), 0);
}

#[test]
fn exceptions_silence_only_what_they_describe() {
    let mut rules = vec![rule("s: {A|contains: stop}\ncondition: s").unwrap()];
    let bad = [
        "- {rule: nope, reason: r, when: {A: x}}",
        "- {rule: t, reason: '', when: {A: x}}",
        "- {rule: t, reason: r, when: {}}",
        "- {rule: t, when: {A: x}}",
    ];
    for text in bad {
        assert!(apply_exceptions(text, &mut rules).is_err(), "{text}");
    }
    apply_exceptions("- {rule: t, reason: r, when: {A|contains: viewer}}", &mut rules).unwrap();
    let hit = |a: &str| {
        let e: Event = serde_json::from_value(json!({"ts": 1, "category": "c", "A": a})).unwrap();
        rules[0].matches(&View::new(&e))
    };
    assert!(hit("stop backup") && !hit("stop viewer"));
}

/// A library of which nobody has said yet who signed it.
fn library(gaps: Gaps, more: &[(&str, &str)]) -> Event {
    let fields = [("Image", r"C:\Windows\System32\rundll32.exe"), ("ImageLoaded", r"C:\a\x.dll")];
    let fields = fields.iter().chain(more).map(|(k, v)| (k.to_string(), json!(v))).collect();
    Event { ts: 0, category: "image_load".into(), gaps, fields }
}

#[test]
fn what_nobody_knows_neither_matches_nor_excludes() {
    let rule = |detection: &str| {
        let head = "{title: t, id: x, level: high, logsource: {product: windows, category: image_load}, detection: ";
        let mut rule = Rule::parse(&format!("{head}{detection}}}")).unwrap();
        rule.id = "x".into();
        rule
    };
    let judge = |detection: &str, event: &Event| {
        let rules = RuleSet::new(vec![rule(detection)]);
        let (hits, open) = rules.judge(event);
        (!hits.is_empty(), open)
    };
    let unknown = Gaps::SIGNATURE.with(Gaps::HASHES);
    let (unsigned, not_signed) =
        ("{s: {ImageLoaded|endswith: '.dll', Signed: 'false'}, condition: s}",
         "{s: {ImageLoaded|endswith: '.dll'}, f: {Signed: 'true'}, condition: s and not f}");
    for detection in [unsigned, not_signed, "{s: {ImageLoaded|endswith: .dll}, f: {Signed: null}, condition: s and not f}"] {
        assert_eq!(judge(detection, &library(unknown, &[])), (false, true), "{detection}");
    }
    // Once it is known, or was never in question, the rule decides as always.
    for detection in [unsigned, not_signed] {
        assert_eq!(judge(detection, &library(Gaps::HASHES, &[("Signed", "false")])), (true, false));
        assert_eq!(judge(detection, &library(unknown, &[("Signed", "true")])), (false, false));
    }
    assert_eq!(judge(not_signed, &library(Gaps::NONE, &[])), (true, false));
    // The same goes for a comparison with a field that nobody knows.
    let renamed = "{s: {ImageLoaded|endswith: .dll}, f: {Image|endswith|fieldref: OriginalFileName}, condition: s and not f}";
    assert_eq!(judge(renamed, &library(Gaps::VERSION, &[])), (false, true));
    assert_eq!(judge(renamed, &library(Gaps::NONE, &[("OriginalFileName", "rundll32.exe")])), (false, false));
    assert_eq!(judge(renamed, &library(Gaps::NONE, &[("OriginalFileName", "other.exe")])), (true, false));

    // Where the answer cannot change the outcome, nobody needs to look.
    for (detection, hit) in [
        ("{s: {ImageLoaded|endswith: '.exe', Signed: 'false'}, condition: s}", false),
        ("{s: [{Signed: 'false'}, {ImageLoaded|endswith: '.dll'}], condition: s}", true),
        ("{a: {Signed: 'false'}, b: {Image|endswith: '32.exe'}, condition: 1 of them}", true),
        ("{a: {Signed: 'false'}, b: {Image|endswith: no}, condition: all of them}", false),
        ("{a: {Signed: 'false'}, b: {Image|endswith: no}, c: {Image: no}, condition: 2 of them}", false),
    ] {
        assert_eq!(judge(detection, &library(unknown, &[])), (hit, false), "{detection}");
    }
    let two = "{a: {Signed: 'false'}, b: {Image|endswith: '32.exe'}, c: {Image: no}, condition: 2 of them}";
    assert_eq!(judge(two, &library(unknown, &[])), (false, true));

    // Nobody needs to look for what will never be known.
    let hashes = "{s: {Hashes|contains: abc}, condition: s}";
    assert_eq!(judge(hashes, &library(unknown, &[])), (false, false));
    assert_eq!(judge("{s: {Hashes: a}, t: {Signed: 'false'}, condition: s or t}", &library(unknown, &[])), (false, true));
    assert_eq!(judge("{s: {Hashes: a}, t: {Signed: 'false'}, condition: s and t}", &library(unknown, &[])), (false, false));

    // A known harmless match that hinges on it is not ruled out either.
    let mut rules = [rule("{s: {ImageLoaded|endswith: '.dll'}, condition: s}")];
    super::apply_exceptions("- {rule: x, reason: r, when: {Signature: Us}}", &mut rules).unwrap();
    let rules = RuleSet::new(rules.into());
    assert!(matches!(rules.judge(&library(unknown, &[])), (hits, true) if hits.is_empty()));
}

#[test]
fn tells_which_rules_can_never_fire() {
    let can = |detection: &str| rule(detection).unwrap().can_fire(Gaps::CALL_TRACE);
    assert!(can("{s: {TargetImage: x}, condition: s}"));
    assert!(!can("{s: {TargetImage: x, CallTrace|contains: ntdll}, condition: s}"));
    assert!(!can("{s: {CallTrace|contains: a}, t: {CallTrace|contains: b}, condition: 1 of them}"));
    assert!(can("{s: {CallTrace|contains: a}, t: {TargetImage: b}, condition: 1 of them}"));
    assert!(!can("{s: {CallTrace|contains: a}, t: {TargetImage: b}, condition: all of them}"));
    assert!(can("{s: {TargetImage: x}, f: {CallTrace|contains: a, SourceImage: b}, condition: s and not f}"));
    assert!(!can("{s: {TargetImage: x}, f: {CallTrace|contains: a}, condition: s and not f}"));
    assert!(!can("{a: {CallTrace: a}, b: {CallTrace: b}, c: {Image: c}, condition: 2 of them}"));
    assert!(rule("{s: {CallTrace: a}, condition: s}").unwrap().can_fire(Gaps::NONE));
}
