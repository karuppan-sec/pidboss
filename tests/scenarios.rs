use edr::engine::{Alert, Engine, Kind};
use edr::event::Event;
use edr::sigma::{self, Level, Rule, RuleSet};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

fn shipped_rules() -> Vec<Rule> {
    rules_in("rules/core")
}

fn rules_in(dir: &str) -> Vec<Rule> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
    let (rules, errors) = sigma::load_dir(&dir).unwrap();
    assert!(errors.is_empty(), "{errors:#?}");
    rules
}

fn replay(file: &str, rules: Vec<Rule>) -> Vec<Alert> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(file);
    let mut engine = engine(rules);
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .flat_map(|l| engine.process(serde_json::from_str(l).unwrap()))
        .collect()
}

fn engine(rules: Vec<Rule>) -> Engine {
    Engine::new(Arc::new(RuleSet::new(rules)))
}

fn event(value: serde_json::Value) -> Event {
    serde_json::from_value(value).unwrap()
}

#[test]
fn every_shipped_rule_has_passing_tests() {
    let rules = shipped_rules();
    assert!(rules.len() >= 49, "only {} rules loaded", rules.len());
    let untested: Vec<_> = rules.iter().filter(|r| !r.tested).map(|r| &r.id).collect();
    assert!(untested.is_empty(), "{untested:?}");
}

#[test]
fn every_public_rule_loads_and_can_receive_events() {
    for (dir, at_least) in [("rules/sigmahq", 2_300), ("rules/community", 500), ("rules-trial", 1_850)] {
        let rules = rules_in(dir);
        assert!(rules.len() >= at_least, "{dir} holds only {} rules", rules.len());
        for r in &rules {
            let supplied = edr::winlog::supplies(&r.category) || edr::live::supplies(&r.category);
            assert!(supplied, "{} would never fire", r.id);
            assert!(r.author.is_some(), "{} lost its author", r.id);
        }
    }
}

#[test]
fn repeated_log_record_alerts_once_a_minute() {
    let text = "{title: t, id: x, level: high, logsource: {product: windows, service: windefend},
                detection: {s: {EventID: 1116}, condition: s}}";
    let rules = RuleSet::new(vec![edr::sigma::Rule::parse(text).unwrap()]);
    let mut engine = Engine::new(std::sync::Arc::new(rules));
    let mut alerts = |ts: u64, threat: &str| {
        let detection = format!("{{00000000-0000-0000-0000-{ts:012}}}");
        let event = json!({
            "ts": ts, "category": "service:windefend", "EventID": 1116, "Channel": "Defender",
            "ThreatName": threat, "DetectionID": detection, "DetectionTime": "2026-12-25T08:00:00.123Z",
            "ActionName": "None", "SubjectLogonId": format!("{ts:#x}")
        });
        let found = engine.process(serde_json::from_value(event).unwrap());
        for alert in &found {
            let threat = format!("ThreatName = {threat}");
            assert_eq!(alert.record, [threat.as_str(), "ActionName = None", "EventID = 1116"]);
        }
        found.len()
    };
    assert_eq!(alerts(1_000, "a1"), 1);
    assert_eq!(alerts(2_000, "a1"), 0, "same record again");
    assert_eq!(alerts(3_000, "a2"), 1, "another threat");
    assert_eq!(alerts(70_000, "a1"), 1, "a minute later");
}

#[test]
fn phishing_chain_is_detected_and_grouped() {
    let alerts = replay("phishing.jsonl", shipped_rules());
    let ids: BTreeSet<_> = alerts.iter().map(|a| a.rule_id.as_str()).collect();
    let expected = BTreeSet::from([
        "office-script-host",
        "powershell-encoded",
        "program-in-drop-folder",
        "certutil-download",
        "lolbin-network",
        "run-key-suspicious",
        "lsass-read",
        "recovery-disabled",
        "event-log-cleared",
        "incident",
    ]);
    assert_eq!(ids, expected);

    let incidents: Vec<_> = alerts.iter().filter(|a| a.kind == Kind::Incident).collect();
    assert_eq!(incidents.len(), 1);
    assert!(incidents[0].image.ends_with("WINWORD.EXE"));

    // The connection event carried only a PID. The tree supplied the rest.
    let net = alerts.iter().find(|a| a.rule_id == "lolbin-network").unwrap();
    assert!(net.image.ends_with("certutil.exe"));
    assert!(alerts.iter().all(|a| !a.why.is_empty()));
}

#[test]
fn portal_can_silence_and_tame_rules() {
    let rules = || RuleSet::new(shipped_rules());
    let count = |tuning: serde_json::Value| {
        let mut engine = Engine::new(Arc::new(rules()));
        engine.set_tuning(serde_json::from_value(tuning).unwrap());
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/phishing.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let alerts: Vec<Alert> =
            text.lines().flat_map(|l| engine.process(serde_json::from_str(l).unwrap())).collect();
        (alerts, engine.excepted)
    };
    let (all, _) = count(json!({}));
    let lolbin = |alerts: &[Alert]| alerts.iter().find(|a| a.rule_id == "lolbin-network").cloned();
    assert!(lolbin(&all).is_some_and(|a| !a.quiet && a.level != sigma::Level::Low));

    let (tamed, _) = count(json!({"levels": {"lolbin-network": "low"}}));
    assert_eq!(lolbin(&tamed).unwrap().level, sigma::Level::Low);

    let everything: Vec<&str> = all.iter().map(|a| a.rule_id.as_str()).collect();
    let (quiet, _) = count(json!({"quiet": everything}));
    assert!(quiet.iter().all(|a| a.quiet), "{quiet:#?}");
    assert_eq!(quiet.len(), all.len() - 1, "all recorded, and no incident from them");

    let when = json!([{"field": "program", "how": "ends", "value": r"\CERTUTIL.exe"}]);
    let (rest, hidden) = count(json!({"exceptions": [{"id": 7, "rule": "lolbin-network", "when": when}]}));
    assert!(lolbin(&rest).is_none());
    assert_eq!((rest.len(), hidden.get(&7)), (all.len() - 1, Some(&1)));
}

#[test]
fn a_rule_off_trial_alerts_at_once() {
    let mut engine = engine(shipped_rules());
    let start = |engine: &mut Engine, pid: u32| {
        let alerts = engine.process(event(json!({
            "ts": u64::from(pid) * 100_000, "category": "process_creation", "ProcessId": pid,
            "ParentProcessId": 4, "ParentImage": r"C:\Windows\System32\cmd.exe",
            "Image": r"C:\Windows\System32\vssadmin.exe", "CommandLine": "vssadmin delete shadows /all",
        })));
        alerts.iter().filter(|a| a.rule_id == "recovery-disabled").map(|a| a.quiet).collect::<Vec<_>>()
    };
    let trial = json!({"quiet": ["recovery-disabled"]});
    engine.set_tuning(serde_json::from_value(trial.clone()).unwrap());
    assert_eq!(start(&mut engine, 10), [true]);
    engine.set_tuning(serde_json::from_value(trial).unwrap());
    assert!(start(&mut engine, 11).is_empty(), "recorded once an hour while on trial");
    engine.set_tuning(Default::default());
    assert_eq!(start(&mut engine, 12), [false]);
}

#[test]
fn rules_survive_being_shortened_for_sensors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for folder in ["rules", "rules-trial"] {
        for file in sigma::rule_files(&dir.join(folder)).unwrap() {
            if file.ends_with(sigma::EXCEPTIONS_FILE) {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            let sent = sigma::essential(&text).unwrap();
            let mut original = Rule::parse(&text).unwrap();
            original.tested = false;
            let received = Rule::parse(&sent).unwrap();
            assert_eq!(format!("{original:?}"), format!("{received:?}"), "{}", file.display());
        }
    }
}

#[test]
fn everyday_activity_is_quiet() {
    // Includes a PID that belonged to Word and is then reused by a terminal.
    // Runs every active rule, public ones included, as the shipped program does.
    let alerts = replay("everyday.jsonl", rules_in("rules"));
    assert!(alerts.is_empty(), "{alerts:#?}");
}

#[test]
fn converted_rules_stay_quiet_on_ordinary_work() {
    // Events of developers, homes and offices, written without looking at the
    // rules. Only what a person should look at may raise an alert.
    let rules = ["rules/community/splunk", "rules/community/microsoft"].map(rules_in);
    let rules = RuleSet::new(rules.into_iter().flatten().collect());
    let mut fired = BTreeSet::new();
    for file in ["ordinary-developer.jsonl", "ordinary-home-office.jsonl"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(file);
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let event = serde_json::from_str(line).unwrap();
            fired.extend(rules.matching(&event).iter().map(|(rule, _)| rule.title.clone()));
        }
    }
    let wanted = [
        "Clear Unallocated Sector Using Cipher App",
        "Create or delete windows shares using net exe",
        "Domain Controller Discovery with Nltest",
        // Running a script straight from the web.
        "File Download or Read to Pipe Execution",
        "Remote System Discovery with Dsquery",
        "Remote WMI Command Attempt",
    ];
    assert_eq!(fired, wanted.map(String::from).into());
}

#[test]
fn ordinary_work_raises_few_high_alerts() {
    let rules = RuleSet::new(rules_in("rules"));
    let mut fired = BTreeSet::new();
    for file in ["ordinary-developer.jsonl", "ordinary-home-office.jsonl"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(file);
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let event = serde_json::from_str(line).unwrap();
            let high = rules.matching(&event).into_iter().filter(|(rule, _)| rule.level >= Level::High);
            fired.extend(high.map(|(rule, _)| rule.title.clone()));
        }
    }
    let wanted = [
        // Three rules about running a script straight from the web.
        "File Download or Read to Pipe Execution",
        "PowerShell Download and Execution Cradles",
        "PowerShell downloads and runs code in one command",
        // An export of a website's settings, which can hold passwords.
        "Microsoft IIS Service Account Password Dumped",
    ];
    assert_eq!(fired, wanted.map(String::from).into());
}

#[test]
fn every_rule_we_changed_says_why_and_is_tested() {
    let mut changed = 0;
    for dir in ["rules", "rules-trial"] {
        for file in sigma::rule_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join(dir)).unwrap() {
            let text = std::fs::read_to_string(&file).unwrap();
            let rule: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text).unwrap();
            let Some(change) = rule.get("changed") else { continue };
            assert!(change["why"].as_str().is_some_and(|why| why.len() > 20), "{}", file.display());
            assert!(change["was"].as_str().is_some_and(|was| was.len() == 16), "{}", file.display());
            assert!(Rule::parse(&text).unwrap().tested, "{}", file.display());
            changed += 1;
        }
    }
    assert!(changed >= 250, "only {changed} changed rules");
}

/// What a fresh engine says about these renames, made `gap_ms` apart.
fn moves(gap_ms: u64, moves: impl IntoIterator<Item = (String, String)>) -> Vec<Alert> {
    let mut engine = engine(Vec::new());
    (moves.into_iter().enumerate())
        .flat_map(|(i, (from, to))| {
            engine.process(event(json!({
                "ts": 1_000 + i as u64 * gap_ms,
                "category": "file_rename",
                "ProcessId": 10,
                "Image": r"C:\Temp\x.exe",
                "SourceFilename": from,
                "TargetFilename": to,
            })))
        })
        .collect()
}

/// Gives `count` files, spread over `dirs` folders, another ending.
fn renames(count: usize, gap_ms: u64, dirs: usize, from: &str, to: &str) -> Vec<Alert> {
    let base = |i| format!(r"C:\Users\a\d{}\f{i}", i % dirs);
    moves(gap_ms, (0..count).map(|i| (format!("{}.{from}", base(i)), format!("{}.{to}", base(i)))))
}

#[test]
fn mass_rename() {
    let hit = renames(60, 50, 5, "docx", "docx.locked");
    let kinds: Vec<_> = hit.iter().map(|a| a.kind).collect();
    assert_eq!(kinds, [Kind::Behavior, Kind::Incident], "one alert, then one incident");

    assert_eq!(renames(60, 50, 5, "docx.tmp", "docx.locked").len(), 2, "encrypted under a temporary name");

    assert!(renames(60, 50, 5, "tmp", "docx").is_empty(), "programs saving files");
    assert!(renames(60, 50, 1, "jpeg", "jpg").is_empty(), "one folder tidied up");
    assert!(renames(60, 2_000, 5, "txt", "md").is_empty(), "slow, human pace");
}

#[test]
fn programs_renaming_their_own_files_are_not_ransomware() {
    let quiet = |what: &str, alerts: Vec<Alert>| assert!(alerts.is_empty(), "{what}: {alerts:#?}");
    quiet("Python's first start", renames(60, 50, 5, "cpython-313.pyc.2048", "cpython-313.pyc"));
    quiet("finished files", renames(60, 50, 5, "js.map.4711", "js.map"));

    let log = |i| format!(r"C:\Users\a\{i}\LOG");
    quiet("browser start", moves(50, (0..60).map(|i| (log(i), log(i) + ".old"))));

    let page = |i| format!(r"C:\Program Files\App\{}\{i}.html", i % 5);
    quiet("uninstalling", moves(50, (0..60).map(|i| (page(i), format!(r"C:\Config.Msi\{i:x}.rbf")))));

    // Windows moves the old version aside, and the new one takes its name.
    let code = |i| format!(r"C:\src\{}\{i}.cs", i % 5);
    let replace = |i| [(code(i), code(i) + "~RF1f.TMP"), (format!(r"C:\src\{i}.new"), code(i))];
    quiet("replacing in many files", moves(50, (0..60).flat_map(replace)));
}

#[test]
fn repeats_are_suppressed_then_reported_again() {
    let mut engine = engine(shipped_rules());
    let mut count = |ts: u64| {
        engine
            .process(event(json!({
                "ts": ts, "category": "process_access", "SourceProcessId": 10,
                "SourceImage": r"C:\Temp\x.exe",
                "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1010",
            })))
            .len()
    };
    assert_eq!([count(1_000), count(2_000), count(70_000)], [1, 0, 1]);
}
