use edr::engine::{Alert, Engine, Kind};
use edr::event::{Event, Gaps};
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
fn harmless_events_do_not_use_up_a_count() {
    let mut engine = engine(shipped_rules());
    let mut ts = 1_700_000_000_000_u64;
    let mut stop = |engine: &mut Engine, what: &str| {
        ts += 1_000;
        let alerts = engine.process(event(json!({
            "ts": ts, "category": "process_creation", "ProcessId": ts % 100_000, "ParentProcessId": 4711,
            "ParentImage": r"C:\Users\Public\x.exe", "Image": r"C:\Windows\System32\net.exe", "CommandLine": format!("net stop {what}"),
        })));
        alerts.into_iter().filter(|a| a.rule_id == "stops-many-programs").collect::<Vec<_>>()
    };
    let when = json!([{"field": "command", "how": "contains", "value": "our-own"}]);
    let tuning = json!({"exceptions": [{"id": 3, "rule": "stops-many-programs", "when": when}], "quiet": ["stops-many-programs"]});
    engine.set_tuning(serde_json::from_value(tuning).unwrap());
    assert!((0..20).all(|i| stop(&mut engine, &format!("our-own-backup-{i}")).is_empty()));
    assert_eq!(engine.excepted.get(&3), Some(&20));
    assert!((0..3).all(|i| stop(&mut engine, &format!("backup-{i}")).is_empty()));
    let alerts = stop(&mut engine, "backup-3");
    assert!(alerts.len() == 1 && alerts[0].quiet, "{alerts:?}");
    assert!(alerts[0].why[0].starts_with("4 different values of CommandLine within 5 minutes, such as net stop backup-0"));
    assert!(alerts[0].why.iter().all(|w| !w.contains("ProcessTree")), "{:?}", alerts[0].why);
    // Off trial, it tells at the next chance.
    engine.set_tuning(Default::default());
    assert!((0..3).all(|i| stop(&mut engine, &format!("sql-{i}")).is_empty()));
    assert!(stop(&mut engine, "sql-3").iter().any(|a| !a.quiet));
}

#[test]
fn exceptions_on_a_log_record_hold_before_counting() {
    let mut engine = engine(shipped_rules());
    let when = json!([{"field": "detail", "how": "is", "value": "TargetUserName = kiosk"}]);
    let tuning = json!({"exceptions": [{"id": 5, "rule": "accounts-locked", "when": when}]});
    engine.set_tuning(serde_json::from_value(tuning).unwrap());
    let mut locked = |user: &str, ts: u64| {
        let alerts = engine.process(event(json!({
            "ts": 1_700_000_000_000 + ts, "category": "service:security", "EventID": 4740, "TargetUserName": user,
        })));
        alerts.iter().filter(|a| a.rule_id == "accounts-locked").count()
    };
    let fired: Vec<usize> = ["anna", "bert", "carl", "dora", "kiosk", "kiosk", "emil"].iter().zip(1..).map(|(u, i)| locked(u, i * 1_000)).collect();
    assert_eq!(fired, [0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(engine.excepted.get(&5), Some(&2));
}

/// All incoming connections belong to the same service, but not to the same
/// attacker.
#[test]
fn each_group_that_was_counted_is_told() {
    let mut engine = engine(shipped_rules());
    let mut connect = |ts: u64, address: &str| {
        let alerts = engine.process(event(json!({
            "ts": 1_700_000_000_000 + ts, "category": "network_connection", "ProcessId": 900, "ParentProcessId": 700,
            "Image": r"C:\Windows\System32\svchost.exe", "Initiated": "false", "SourceIp": address, "SourcePort": 40_000 + ts,
            "DestinationIp": "192.0.2.1", "DestinationPort": 3389,
        })));
        let told = alerts.iter().filter(|a| a.rule_id == "rdp-guessing");
        told.map(|a| a.why.join("\n")).collect::<Vec<_>>()
    };
    let mut told = Vec::new();
    for i in 0..60 {
        told.extend(connect(i * 100, "203.0.113.9"));
        told.extend(connect(i * 100 + 50, "198.51.100.7"));
    }
    assert_eq!(told.len(), 2, "{told:#?}");
    assert!(told[0].contains("SourceIp = 203.0.113.9") && told[1].contains("SourceIp = 198.51.100.7"));
}

#[test]
fn a_changed_rule_counts_anew() {
    let rule = |count: &str| {
        let text = format!(
            "title: T\nid: t\nlevel: low\nlogsource: {{service: security}}\ndetection: {{s: {{EventID: 4625}}, timeframe: 10m, condition: s | {count}}}"
        );
        Arc::new(RuleSet::new(vec![Rule::parse(&text).unwrap()]))
    };
    let mut engine = Engine::new(rule("count() by IpAddress >= 20"));
    let mut ts = 1_700_000_000_000_u64;
    let mut fail = |engine: &mut Engine| {
        ts += 1_000;
        engine.process(event(json!({"ts": ts, "category": "service:security", "EventID": 4625, "IpAddress": "192.0.2.7", "TargetUserName": "anna"}))).len()
    };
    assert!((0..12).all(|_| fail(&mut engine) == 0));
    engine.set_rules(rule("count() by IpAddress >= 20"));
    assert!((0..7).all(|_| fail(&mut engine) == 0) && fail(&mut engine) == 1, "the same rule goes on");
    engine.set_rules(rule("count() by IpAddress >= 3"));
    assert!((0..2).all(|_| fail(&mut engine) == 0) && fail(&mut engine) == 1, "another one starts at zero");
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
            let hits = rules.matching(&event).into_iter().filter(|(rule, _)| rule.count.is_none());
            fired.extend(hits.map(|(rule, _)| rule.title.clone()));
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
            let high = rules.matching(&event).into_iter().filter(|(rule, _)| rule.level >= Level::High && rule.count.is_none());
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
    let text = "{title: t, id: x, level: high, logsource: {product: windows, category: file_event},
                detection: {s: {TargetFilename|endswith: .x}, condition: s}}";
    let mut engine = engine(vec![Rule::parse(text).unwrap()]);
    let mut count = |ts: u64| {
        let event = event(json!({
            "ts": ts, "category": "file_event", "ProcessId": 10, "Image": r"C:\Temp\x.exe", "TargetFilename": "a.x",
        }));
        engine.process(event).len()
    };
    assert_eq!([count(1_000), count(2_000), count(70_000)], [1, 0, 1]);
}

#[test]
fn ordinary_work_never_adds_up_to_an_alert() {
    let rules: Vec<_> = rules_in("rules").into_iter().filter(|r| r.count.is_some()).collect();
    assert!(rules.len() >= 15);
    let mut engine = engine(rules);
    for file in ["everyday.jsonl", "ordinary-developer.jsonl", "ordinary-home-office.jsonl"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(file);
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let alerts = engine.process(serde_json::from_str(line).unwrap());
            assert!(alerts.is_empty(), "{alerts:?}");
        }
    }
}

/// Examples in a rule are single events. This plays as many as it takes.
#[test]
fn rules_that_count_fire_once_there_are_enough() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/core");
    let mut counting = 0;
    for path in sigma::rule_files(&dir).unwrap() {
        let text = std::fs::read_to_string(&path).unwrap();
        let rule = Rule::parse(&text).unwrap();
        let Some(count) = rule.count.clone() else { continue };
        counting += 1;
        let raw: serde_json::Value = serde_yaml_ng::from_str(&text).unwrap();
        let play = |number: usize, pause: u64, same: bool| -> usize {
            let mut engine = engine(vec![Rule::parse(&text).unwrap()]);
            let play_one = |i: usize| {
                let mut e = raw["tests"]["match"][0].clone();
                e["ts"] = json!(1_700_000_000_000 + i as u64 * pause);
                e["category"] = json!(rule.category);
                if let Some(of) = count.of.as_ref().filter(|_| !same) {
                    // Rules look at endings, so another beginning is another value.
                    e[of] = json!(format!("{i}{}", e[of].as_str().unwrap_or_default()));
                }
                engine.process(event(e)).len()
            };
            (0..number).map(play_one).sum()
        };
        let quick = count.within / (count.at_least as u64 + 1);
        assert_eq!(play(count.at_least - 1, quick, false), 0, "{} fires too early", rule.id);
        assert_eq!(play(count.at_least, quick, false), 1, "{} does not fire", rule.id);
        assert_eq!(play(count.at_least * 3, quick / 4, false), 1, "{} repeats itself", rule.id);
        assert_eq!(play(count.at_least * 3, count.within, false), 0, "{} counts what is long past", rule.id);
        if count.of.is_some() {
            assert_eq!(play(count.at_least * 2, quick / 2, true), 0, "{} counts the same twice", rule.id);
        }
    }
    assert!(counting >= 15);
}

#[test]
fn net_and_its_helper_alert_once() {
    let rule = |id: &str, detection: &str| {
        let text = format!("title: T\nid: {id}\nlevel: medium\nlogsource: {{category: process_creation}}\ndetection: {{s: {detection}, condition: s}}\n");
        Rule::parse(&text).unwrap()
    };
    let rules = vec![rule("both", "{CommandLine|contains: ' group '}"), rule("helper", r"{Image|endswith: '\net1.exe'}")];
    let mut engine = engine(rules);
    let mut start = |ts: u64, pid: u32, parent: u32, image: &str, command: &str| -> Vec<String> {
        let e = event(json!({"ts": ts, "category": "process_creation", "ProcessId": pid, "ParentProcessId": parent,
            "Image": format!(r"C:\Windows\System32\{image}"), "CommandLine": command}));
        engine.process(e).into_iter().map(|a| a.rule_id).collect()
    };
    start(1, 10, 1, "cmd.exe", "cmd");
    assert_eq!(start(2, 20, 10, "net.exe", "net group admins"), ["both"]);
    assert_eq!(start(3, 30, 20, "net1.exe", r"C:\Windows\system32\net1 group admins"), ["helper"], "only what net did not raise");
    // Without net in between, it speaks for itself.
    assert_eq!(start(4, 40, 10, "net1.exe", "net1 group admins"), ["both", "helper"]);
}

#[test]
fn a_program_that_keeps_opening_another_is_told_once_an_hour() {
    const MINUTE: u64 = 60_000;
    let mut engine = engine(shipped_rules());
    let mut start = |ts: u64, pid: u32, image: &str, user: &str| {
        engine.process(event(json!({
            "ts": ts, "category": "process_running", "ProcessId": pid, "Image": image, "User": user, "CommandLine": "",
        })))
    };
    start(1, 700, r"C:\Windows\System32\lsass.exe", r"NT AUTHORITY\SYSTEM");
    start(1, 10, r"C:\Temp\x.exe", r"PC\anna");
    let mut open = |minute: u64, rights: &str| {
        let alerts = engine.process(event(json!({
            "ts": minute * MINUTE, "category": "process_access", "SourceProcessId": 10, "TargetProcessId": 700,
            "GrantedAccess": rights,
        })));
        // Live events only name process IDs. The engine knows the rest.
        assert!(alerts.iter().all(|a| a.image == r"C:\Temp\x.exe" && a.why.iter().any(|w| w.contains("lsass.exe"))));
        alerts.len()
    };
    assert_eq!([open(1, "0x1010"), open(3, "0x1010"), open(50, "0x1010"), open(62, "0x1010")], [1, 0, 0, 1]);
    assert_eq!([open(64, "0x1FFFFF"), open(66, "0x1FFFFF")], [1, 0], "other rights are news");
    assert_eq!(open(67, "0x1fffff"), 0, "Sysmon writes the same in small letters");

    // The same goes for a process that we cannot place, here because the log
    // says that it started only later.
    engine.process(event(json!({
        "ts": 200 * MINUTE, "category": "process_creation", "ProcessId": 20, "Image": r"C:\Temp\y.exe", "CommandLine": "",
    })));
    let mut late = |minute: u64, record: u32| {
        let alerts = engine.process(event(json!({
            "ts": minute * MINUTE, "category": "process_access", "SourceProcessId": 20, "RecordNumber": record,
            "SourceImage": r"C:\Temp\y.exe", "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1010",
        })));
        assert!(alerts.iter().all(|a| a.tree.is_none() && a.image == r"C:\Temp\y.exe"));
        alerts.len()
    };
    assert_eq!([late(100, 1), late(100, 2), late(102, 3), late(161, 4)], [1, 0, 0, 1]);
}

#[test]
fn a_rule_gets_what_it_needs_to_know() {
    let text = "{title: t, id: x, level: high, logsource: {product: windows, category: image_load},
                detection: {s: {ImageLoaded|endswith: .dll, Signed: 'false'}, condition: s}}";
    let mut engine = engine(vec![Rule::parse(text).unwrap()]);
    let mut looks = 0;
    let mut load = |ts: u64, path: &str| {
        let mut event = event(json!({
            "ts": ts, "category": "image_load", "ProcessId": 10, "Image": "a.exe", "ImageLoaded": path,
        }));
        event.gaps = Gaps::VERSION.with(Gaps::SIGNATURE);
        let found = engine.process_with(event, |e| {
            looks += 1;
            // First what costs little, then the rest.
            if e.gaps.has(Gaps::VERSION) {
                e.gaps = e.gaps.without(Gaps::VERSION);
                return true;
            }
            e.fields.insert("Signed".into(), json!(path.contains("good").to_string()));
            !std::mem::replace(&mut e.gaps, Gaps::NONE).is_empty()
        });
        found.len()
    };
    assert_eq!([load(1, "bad.dll"), load(200_000, "good.dll"), load(400_000, "bad.exe")], [1, 0, 0]);
    assert_eq!(looks, 4, "nobody looks at a file that no rule cares about");
}
