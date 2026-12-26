//! Converts Splunk's and Microsoft's queries to Sigma rules. A query whose
//! meaning cannot be kept is refused, with the reason.

use super::expr::{self, literal, Expr, Op, Part, Result};
use super::fields::{self, *};
use super::{kql, spl};
use anyhow::Context;
use edr::sigma::{self, Rule, RuleSet};
use edr::{live, winlog};
use serde_yaml_ng::{Mapping, Value as Yaml};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const OTHER_PRODUCT: &str = "is about other systems (cloud, email, network devices, Linux, macOS)";
const NOT_COLLECTED: &str = "reads Windows data we do not collect";
const DEFENDER_ONLY: &str = "uses a signal only Microsoft Defender has";
const KNOWN: &str = "is already among our rules, or listed twice";

const WINDOWS_TABLES: [&str; 22] = [
    "DeviceProcessEvents",
    "DeviceFileEvents",
    "DeviceImageLoadEvents",
    "DeviceNetworkEvents",
    "DeviceRegistryEvents",
    "DeviceEvents",
    "DeviceLogonEvents",
    "SecurityEvent",
    "WindowsEvent",
    "Event",
    "_Im_ProcessCreate",
    "imProcessCreate",
    "_Im_ProcessEvent",
    "imProcess",
    "imProcessEvent",
    "_Im_FileEvent",
    "imFileEvent",
    "_Im_RegistryEvent",
    "imRegistry",
    "_Im_Dns",
    "imDns",
    "Sysmon",
];

/// One rule's worth of a query.
struct Piece {
    /// A category, or `service:<name>`.
    source: String,
    fields: Vec<Fields>,
    expr: Expr,
}

fn piece(source: &str, fields: &[Fields], expr: Expr) -> Piece {
    Piece { source: source.to_string(), fields: fields.to_vec(), expr }
}

type Kinds = fn(&str) -> Option<&'static str>;

/// Splits by what happened to the file, key or connection.
fn by_action(
    e: Expr,
    names: &[&str],
    kinds: Kinds,
    unknown: &str,
    default: &str,
    fields: &[Fields],
) -> Result<Vec<Piece>> {
    let mut out = Vec::new();
    for (actions, e) in e.split_on(names) {
        if actions.is_empty() {
            out.push(piece(default, fields, e));
            continue;
        }
        let kinds: Option<BTreeSet<_>> = actions.iter().map(|a| kinds(a)).collect();
        for kind in kinds.ok_or(unknown)? {
            out.push(piece(kind, fields, e.clone()));
        }
    }
    Ok(out)
}

fn sysmon(ids: &[String], e: &Expr, extra: &[Fields]) -> Result<Vec<Piece>> {
    let mut kinds: BTreeMap<&str, Fields> = BTreeMap::new();
    for id in ids {
        let (kind, fields): (_, Fields) = match id.parse() {
            Ok(1) => ("process_creation", SPLUNK_PROCESS),
            Ok(3) => ("network_connection", SPLUNK_NETWORK),
            Ok(6) => ("driver_load", SPLUNK_IMAGE),
            Ok(7) => ("image_load", SPLUNK_IMAGE),
            Ok(8) => ("create_remote_thread", &[]),
            Ok(9) => ("raw_access_thread", &[]),
            Ok(10) => ("process_access", &[]),
            Ok(11) => ("file_event", SPLUNK_FILE),
            Ok(12 | 14) => ("registry_event", SPLUNK_REGISTRY),
            Ok(13) => ("registry_set", SPLUNK_REGISTRY),
            Ok(15) => ("create_stream_hash", SPLUNK_FILE),
            Ok(17 | 18) => ("pipe_created", SPLUNK_PIPE),
            Ok(19..=21) => ("wmi_event", &[]),
            Ok(22) => ("dns_query", SPLUNK_DNS),
            Ok(23 | 26) => ("file_delete", SPLUNK_FILE),
            _ => return Err(NOT_COLLECTED.into()),
        };
        kinds.insert(kind, fields);
    }
    if kinds.is_empty() {
        return Err("does not say which kind of event it means".into());
    }
    // One category covers all registry events.
    if kinds.contains_key("registry_event") {
        kinds.remove("registry_set");
    }
    let pieces = kinds.into_iter().map(|(kind, fields)| {
        // In these, "process" could mean either of two processes.
        let unclear = ["process_access", "create_remote_thread"].contains(&kind);
        let actor: &[Fields] = if unclear { &[] } else { &[SPLUNK_ACTOR] };
        piece(kind, &[&[fields], actor, extra].concat(), e.clone())
    });
    Ok(pieces.collect())
}

/// Rules for a log, or for the category that some of its events belong to.
fn log(service: &str, ids: Vec<String>, e: Expr, extra: &[Fields]) -> Result<Vec<Piece>> {
    let only = |n: &str| !ids.is_empty() && ids.iter().all(|i| i == n);
    let mut names = Vec::new();
    e.fields(&mut names);
    let uses = |n: &str| names.iter().any(|f| f == n);
    let with = |fields: &[Fields]| [fields, extra].concat();
    Ok(match service {
        "sysmon" => return sysmon(&ids, &e, extra),
        "security" if only("4688") || (ids.is_empty() && (uses("NewProcessName") || uses("CommandLine"))) => {
            vec![piece("process_creation", &with(&[AUDITED_PROCESS, SPLUNK_ACTOR, SPLUNK_PROCESS]), e)]
        }
        "powershell" if only("4104") || (ids.is_empty() && uses("ScriptBlockText")) => {
            vec![piece("ps_script", &with(&[SPLUNK_SCRIPT]), e)]
        }
        "powershell" if only("4103") || (ids.is_empty() && uses("Payload")) => {
            vec![piece("ps_module", &with(&[]), e)]
        }
        _ => {
            let about_accounts =
                |i: &String| matches!(i.parse(), Ok(4624 | 4625 | 4634 | 4648 | 4672 | 4720..=4781));
            if (uses("user") || uses("src_user")) && (ids.is_empty() || !ids.iter().all(about_accounts)) {
                return Err("does not say whose name it means".into());
            }
            let number: Vec<Expr> =
                ids.iter().map(|i| Expr::test("EventID", Op::Like(literal(i)))).collect();
            let number = if number.is_empty() { Expr::True } else { Expr::or(number) };
            vec![piece(&format!("service:{service}"), &with(&[SPLUNK_LOG]), Expr::and(vec![number, e]))]
        }
    })
}

fn splunk(search: spl::Search) -> Result<Vec<Piece>> {
    let model = search.source.split('.').take(2).collect::<Vec<_>>().join(".");
    let e = search.expr;
    let unknown = "names an action we do not know";
    let service = match model.as_str() {
        "Endpoint.Processes" => return Ok(vec![piece("process_creation", &[SPLUNK_ACTOR, SPLUNK_PROCESS], e)]),
        "Endpoint.Registry" => {
            let mut names = Vec::new();
            e.fields(&mut names);
            let value = names.iter().any(|n| n == "registry_value_name" || n == "registry_value_data");
            let default = if value { "registry_set" } else { "registry_event" };
            let kinds: Kinds = |a| match a {
                "modified" | "created" | "added" => Some("registry_set"),
                "deleted" => Some("registry_delete"),
                _ => None,
            };
            return by_action(e, &["action"], kinds, unknown, default, &[SPLUNK_REGISTRY, SPLUNK_ACTOR]);
        }
        "Endpoint.Filesystem" => {
            let kinds: Kinds = |a| match a {
                "modified" | "created" | "renamed" => Some("file_event"),
                "deleted" => Some("file_delete"),
                _ => None,
            };
            return by_action(e, &["action"], kinds, unknown, "file_event", &[SPLUNK_FILE, SPLUNK_ACTOR]);
        }
        "Network_Traffic" | "Network_Traffic.All_Traffic" => {
            return Ok(vec![piece("network_connection", &[SPLUNK_NETWORK, SPLUNK_ACTOR], e)])
        }
        "Network_Resolution" | "Network_Resolution.DNS" => {
            return Ok(vec![piece("dns_query", &[SPLUNK_DNS, SPLUNK_ACTOR], e)])
        }
        "sysmon" => "sysmon",
        "powershell" => "powershell",
        "wineventlog_security" => "security",
        "wineventlog_system" => "system",
        "wineventlog_application" => "application",
        "ms_defender" => "windefend",
        "ntlm_audit" => "ntlm",
        "applocker" => "applocker",
        "wineventlog_appxdeploymentserver" => "appxdeployment-server",
        "wineventlog_appxpackaging" => "appxpackaging-om",
        "wineventlog_appmodel_runtime" => "appmodel-runtime",
        "printservice" => "printservice-operational",
        "capi2_operational" => "capi2",
        "certificateservices_lifecycle" => "certificateservicesclient-lifecycle-system",
        "wineventlog_task_scheduler" => "taskscheduler",
        "bitscheduler" => "bits-client",
        "wmi" | "wineventlog_wmi" => "wmi",
        "msexchange_management" => "msexchange-management",
        "wineventlog_rdp" | "remoteconnectionmanager" | "driverinventory" | "admon" | "subjectinterfacepackage"
        | "windows_exchange_iis" | "iis_operational_logs" => return Err(NOT_COLLECTED.into()),
        _ => return Err(OTHER_PRODUCT.into()),
    };
    let mut out = Vec::new();
    for (ids, e) in e.split_on(&["EventCode", "EventID", "signature_id"]) {
        out.extend(log(service, ids, e, &[])?);
    }
    Ok(out)
}

/// The log behind a channel or provider name.
fn service_of(name: &str) -> Option<&'static str> {
    match name {
        "Microsoft-Windows-Security-Auditing" => return Some("security"),
        "Service Control Manager" => return Some("system"),
        _ => {}
    }
    let provider = |channel: &str| channel.split('/').next().is_some_and(|p| p.eq_ignore_ascii_case(name));
    winlog::channels().find(|(c, _)| c.eq_ignore_ascii_case(name) || provider(c)).map(|(_, s)| s)
}

fn microsoft(q: kql::Query) -> Result<Vec<Piece>> {
    let mut names = Vec::new();
    q.expr.fields(&mut names);
    let e = q.expr;
    let action = ["ActionType", "EventType"];
    match q.table.as_str() {
        "DeviceProcessEvents" => {
            // They name the grandparent, we keep a list of all ancestors.
            let e = e.map(&mut |f, op| {
                Ok(match (f.as_str(), op) {
                    ("InitiatingProcessParentFileName", Op::Like(p)) => {
                        let mut p = fields::placed(How::Name, p);
                        p.extend([Part::Char('|'), Part::Any]);
                        Expr::test("AncestorImages", Op::Like(p))
                    }
                    (_, op) => Expr::Test(f, op),
                })
            })?;
            let kinds: Kinds = |a| (a == "ProcessCreated").then_some("process_creation");
            by_action(e, &action, kinds, DEFENDER_ONLY, "process_creation", &[DEFENDER_PROCESS])
        }
        "DeviceFileEvents" | "_Im_FileEvent" | "imFileEvent" => {
            let kinds: Kinds = |a| match a {
                "FileCreated" | "FileModified" | "FileCreatedOrModified" => Some("file_event"),
                "FileRenamed" => Some("file_rename"),
                "FileDeleted" => Some("file_delete"),
                _ => None,
            };
            let fields = [DEFENDER_FILE, DEFENDER_ACTOR, ASIM_ACTOR];
            by_action(e, &action, kinds, DEFENDER_ONLY, "file_event", &fields)
        }
        "DeviceImageLoadEvents" => Ok(vec![piece("image_load", &[DEFENDER_IMAGE, DEFENDER_ACTOR], e)]),
        "DeviceNetworkEvents" => {
            let kinds: Kinds = |a| match a {
                "ConnectionSuccess" | "ConnectionAttempt" | "ConnectionFound" | "ConnectionRequest" => {
                    Some("network_connection")
                }
                _ => None,
            };
            let fields = [DEFENDER_NETWORK, DEFENDER_ACTOR];
            by_action(e, &action, kinds, DEFENDER_ONLY, "network_connection", &fields)
        }
        "DeviceRegistryEvents" | "_Im_RegistryEvent" | "imRegistry" => {
            let value = names.iter().any(|n| n.starts_with("RegistryValue"));
            let kinds: Kinds = |a| match a {
                "RegistryValueSet" => Some("registry_set"),
                "RegistryKeyCreated" => Some("registry_add"),
                "RegistryKeyDeleted" | "RegistryValueDeleted" => Some("registry_delete"),
                _ => None,
            };
            let default = if value { "registry_set" } else { "registry_event" };
            let fields = [DEFENDER_REGISTRY, DEFENDER_ACTOR, ASIM_ACTOR];
            by_action(e, &action, kinds, DEFENDER_ONLY, default, &fields)
        }
        "_Im_ProcessCreate" | "imProcessCreate" | "_Im_ProcessEvent" | "imProcess" | "imProcessEvent" => {
            Ok(vec![piece("process_creation", &[ASIM_PROCESS], e)])
        }
        "_Im_Dns" | "imDns" => Ok(vec![piece("dns_query", &[ASIM_DNS], e)]),
        "SecurityEvent" => {
            let mut out = Vec::new();
            for (ids, e) in e.split_on(&["EventID"]) {
                out.extend(log("security", ids, e, &[PROVIDER])?);
            }
            Ok(out)
        }
        "WindowsEvent" | "Event" => {
            let mut out = Vec::new();
            for (channel, e) in e.split_on(&["Channel", "EventLog"]) {
                let by_channel = channel.first().and_then(|c| service_of(c));
                // The provider names the log if nothing else does.
                let parts = if by_channel.is_none_or(|s| s == "sysmon") {
                    e.split_on(&["Provider", "Source"])
                } else {
                    vec![(Vec::new(), e)]
                };
                for (provider, e) in parts {
                    let named = by_channel.or_else(|| provider.first().and_then(|p| service_of(p)));
                    for (ids, e) in e.split_on(&["EventID"]) {
                        let audit = |i: &String| matches!(i.parse(), Ok(4600..=5900));
                        let audited = !ids.is_empty() && ids.iter().all(audit);
                        let service = named.or(audited.then_some("security"));
                        out.extend(log(service.ok_or("does not say which log it means")?, ids, e, &[PROVIDER])?);
                    }
                }
            }
            Ok(out)
        }
        "DeviceEvents" | "DeviceLogonEvents" => Err(DEFENDER_ONLY.into()),
        t if t.starts_with("Device") => Err("reads Microsoft Defender's own inventory".into()),
        _ => Err(OTHER_PRODUCT.into()),
    }
}

/// Field names that rules for each kind of event use.
type Vocabulary = BTreeMap<String, BTreeSet<String>>;

fn vocabulary(rules: &[PathBuf]) -> anyhow::Result<Vocabulary> {
    fn names(v: &Yaml, out: &mut BTreeSet<String>) {
        match v {
            Yaml::Mapping(m) => {
                for (k, v) in m {
                    if let Some(k) = k.as_str() {
                        out.insert(k.split('|').next().unwrap_or(k).to_string());
                    }
                    names(v, out);
                }
            }
            Yaml::Sequence(s) => s.iter().for_each(|v| names(v, out)),
            _ => {}
        }
    }
    let mut out = Vocabulary::new();
    for dir in rules {
        for path in sigma::rule_files(dir)? {
            let text = fs::read_to_string(&path)?;
            let Ok(rule) = Rule::parse(&text) else { continue };
            let Ok(yaml) = serde_yaml_ng::from_str::<Yaml>(&text) else { continue };
            let known = out.entry(rule.category).or_default();
            if let Some(d) = yaml.get("detection").and_then(Yaml::as_mapping) {
                d.values().for_each(|v| names(v, known));
            }
        }
    }
    Ok(out)
}

impl Piece {
    fn finish(self, known: &Vocabulary) -> Result<(String, Mapping)> {
        let kind = if self.source.starts_with("registry_") { "registry_set" } else { &self.source };
        let ours = known.get(kind);
        // The engine adds these from the process tree.
        let always = ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "AncestorImages", "User"];
        let tree = !self.source.starts_with("service:");
        let fields = &self.fields;
        let e = self.expr.map(&mut |field, op| {
            let entry = fields.iter().flat_map(|f| f.iter()).find(|(theirs, ..)| *theirs == field);
            let (name, how) = entry.map_or((field.as_str(), How::Same), |(_, ours, how)| (*ours, *how));
            let fine = name.is_empty() || ours.is_some_and(|o| o.contains(name)) || (tree && always.contains(&name));
            if !fine {
                return Err(format!("needs a field our events do not have: {field}"));
            }
            fields::mapped(name, how, op)
        })?;
        Ok((self.source, expr::detection(&e)?))
    }
}

/// What to say about a rule besides its condition.
struct About {
    title: String,
    id: String,
    status: &'static str,
    description: String,
    /// The query first, then what its author refers to.
    references: Vec<String>,
    author: String,
    date: Option<String>,
    tags: Vec<String>,
    level: &'static str,
    license: &'static str,
}

fn text(y: &Yaml, key: &str) -> String {
    y.get(key).and_then(Yaml::as_str).unwrap_or("").trim().to_string()
}

fn list(y: &Yaml, key: &str) -> Vec<String> {
    let items = y.get(key).and_then(Yaml::as_sequence).into_iter().flatten();
    items.filter_map(Yaml::as_str).map(|s| s.trim().to_string()).collect()
}

/// `T1059.001` and `DefenseEvasion` as Sigma tags.
fn tag(name: &str) -> String {
    let mut out = String::from("attack.");
    let mut before = ' ';
    for c in name.trim().chars() {
        if c.is_ascii_uppercase() && before.is_ascii_lowercase() {
            out.push('-');
        }
        out.push(if c == ' ' { '-' } else { c.to_ascii_lowercase() });
        before = c;
    }
    out
}

fn about_splunk(y: &Yaml, path: &str) -> About {
    let mut references = vec![format!("https://github.com/splunk/security_content/blob/develop/{path}")];
    references.extend(list(y, "references"));
    About {
        title: text(y, "name"),
        id: text(y, "id"),
        status: if text(y, "status") == "production" { "test" } else { "experimental" },
        description: text(y, "description"),
        references,
        author: text(y, "author"),
        date: Some(text(y, "creation_date")).filter(|d| !d.is_empty()),
        tags: list(y, "mitre_attack_id").iter().map(|t| tag(t)).collect(),
        level: match text(y, "type").as_str() {
            "TTP" => "high",
            "Hunting" => "low",
            _ => "medium",
        },
        license: "Apache-2.0",
    }
}

fn about_microsoft(y: &Yaml, path: &str) -> About {
    let author = y.get("metadata").and_then(|m| m.get("author")).map(|a| text(a, "name"));
    let mut tags: Vec<String> = list(y, "tactics").iter().map(|t| tag(t)).collect();
    tags.extend(list(y, "relevantTechniques").iter().map(|t| tag(t)));
    let link = format!("https://github.com/Azure/Azure-Sentinel/blob/master/{}", path.replace(' ', "%20"));
    About {
        title: text(y, "name").trim_matches(['\'', '"']).to_string(),
        id: text(y, "id").to_lowercase(),
        status: "test",
        description: text(y, "description").trim_matches('\'').trim().to_string(),
        references: vec![link],
        author: author.filter(|a| !a.is_empty()).unwrap_or_else(|| "Microsoft Sentinel community".into()),
        date: None,
        tags,
        level: match text(y, "severity").to_lowercase().as_str() {
            "high" => "high",
            "low" => "low",
            "informational" => "informational",
            // Hunting queries carry no severity.
            _ => "medium",
        },
        license: "MIT",
    }
}

/// Rules we changed after converting them, by their id. The key `changed` says
/// why, and holds the fingerprint of the conversion that the change replaced.
type Changed = BTreeMap<String, Mapping>;

fn changed_rules(dir: &Path) -> anyhow::Result<Changed> {
    let mut out = Changed::new();
    for path in sigma::rule_files(dir)? {
        let rule: Mapping = serde_yaml_ng::from_str(&fs::read_to_string(&path)?)?;
        if let Some(id) = rule.get("id").and_then(Yaml::as_str).filter(|_| rule.contains_key("changed")) {
            out.insert(id.to_string(), rule.clone());
        }
    }
    Ok(out)
}

/// Short and the same everywhere, unlike the hashes of the standard library.
fn fingerprint(detection: &Yaml) -> anyhow::Result<String> {
    let text = serde_yaml_ng::to_string(detection)?;
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
    Ok(format!("{hash:016x}"))
}

/// Puts our changes into a fresh conversion. Tells whether its source is still
/// the one they were made for.
fn keep_changes(rule: &mut Mapping, ours: &Mapping) -> anyhow::Result<bool> {
    let now = fingerprint(rule.get("detection").context("no detection")?)?;
    for key in ["changed", "detection", "level", "tests"] {
        if let Some(value) = ours.get(key) {
            rule.insert(key.into(), value.clone());
        }
    }
    Ok(ours.get("changed").and_then(|c| c.get("was")).and_then(Yaml::as_str) == Some(now.as_str()))
}

fn rule_text(
    a: &About,
    n: usize,
    source: &str,
    detection: Mapping,
    changed: &Changed,
) -> anyhow::Result<String> {
    let strings = |v: &[String]| Yaml::Sequence(v.iter().map(|s| s.as_str().into()).collect());
    let number = if n == 0 { String::new() } else { format!(" ({})", n + 1) };
    let id = if n == 0 { a.id.clone() } else { format!("{}-{}", a.id, n + 1) };
    let mut logsource = Mapping::new();
    logsource.insert("product".into(), "windows".into());
    match source.strip_prefix("service:") {
        Some(service) => logsource.insert("service".into(), service.into()),
        None => logsource.insert("category".into(), source.into()),
    };
    let mut rule = Mapping::new();
    for (key, value) in [
        ("title", Some(format!("{}{number}", a.title).into())),
        ("id", Some(id.into())),
        ("status", Some(a.status.into())),
        ("description", Some(a.description.as_str().into())),
        ("references", Some(strings(&a.references))),
        ("author", Some(a.author.as_str().into())),
        ("date", a.date.as_deref().map(Yaml::from)),
        ("license", Some(a.license.into())),
        ("tags", (!a.tags.is_empty()).then(|| strings(&a.tags))),
        ("logsource", Some(Yaml::Mapping(logsource))),
        ("detection", Some(Yaml::Mapping(detection))),
        ("level", Some(a.level.into())),
    ] {
        if let Some(value) = value {
            rule.insert(key.into(), value);
        }
    }
    if let Some(ours) = rule.get("id").and_then(Yaml::as_str).and_then(|id| changed.get(id)) {
        if !keep_changes(&mut rule, ours)? {
            println!("look at our change again, its source is different now: {}", a.title);
        }
    }
    let body = serde_yaml_ng::to_string(&rule)?;
    Ok(format!("# Converted to Sigma by rulelab from the query linked first under references.\n{body}"))
}

fn macros(dir: &Path) -> anyhow::Result<spl::Macros> {
    let mut out = spl::Macros::new();
    for path in sigma::rule_files(dir)? {
        let y: Yaml = serde_yaml_ng::from_str(&fs::read_to_string(&path)?)?;
        out.insert(text(&y, "name"), (list(&y, "arguments"), text(&y, "definition")));
    }
    Ok(out)
}

/// Why a query was left out, without details that differ from query to query.
fn kind_of_reason(reason: &str) -> &str {
    let reason = reason.split(": ").next().unwrap_or(reason);
    if reason.starts_with("uses the command") { "uses a command Sigma has no match for" } else { reason }
}

/// Everything rules must be compared with, so that nothing is taken twice.
struct Taken {
    ids: BTreeSet<String>,
    titles: BTreeSet<String>,
    detections: BTreeSet<(String, String)>,
}

struct Converter {
    splunk: bool,
    macros: spl::Macros,
    words: Vocabulary,
    taken: Taken,
    changed: Changed,
    out: PathBuf,
}

impl Converter {
    fn detections(&self, y: &Yaml, title: &str, query: &str) -> Result<Vec<(String, Mapping)>> {
        // Splunk says which data a search was written for.
        let sources = if self.splunk { list(y, "data_source") } else { Vec::new() };
        let windows = |s: &String| {
            ["Sysmon EventID", "Windows", "Powershell", "CrowdStrike"].iter().any(|w| s.contains(w))
        };
        let other_system = ["Linux ", "MacOS ", "macOS ", "ESXi "].iter().any(|p| title.starts_with(p));
        if other_system || (!sources.is_empty() && !sources.iter().any(windows)) {
            return Err(OTHER_PRODUCT.into());
        }
        let mut pieces = Vec::new();
        if self.splunk {
            pieces = splunk(spl::parse(query, &self.macros)?)?;
        } else {
            // Whatever else is wrong with it, a query on cloud data is not ours.
            let windows = kql::words(query).iter().any(|w| WINDOWS_TABLES.contains(&w.as_str()));
            for q in kql::parse(query).map_err(|why| if windows { why } else { OTHER_PRODUCT.into() })? {
                pieces.extend(microsoft(q)?);
            }
        }
        pieces.into_iter().map(|p| p.finish(&self.words)).collect()
    }

    /// Writes the rules for one query and returns their number.
    fn convert(&mut self, y: &Yaml, about: &About, query: &str) -> anyhow::Result<Result<usize>> {
        let detections = match self.detections(y, &about.title, query) {
            Ok(d) => d,
            Err(why) => return Ok(Err(why)),
        };
        let title = about.title.to_lowercase();
        if self.taken.ids.contains(&about.id) || self.taken.titles.contains(&title) {
            return Ok(Err(KNOWN.into()));
        }
        let mut texts = Vec::new();
        for (source, detection) in detections {
            if !winlog::supplies(&source) && !live::supplies(&source) {
                return Ok(Err(NOT_COLLECTED.into()));
            }
            let same = (source.clone(), serde_yaml_ng::to_string(&detection)?);
            let text = rule_text(about, texts.len(), &source, detection, &self.changed)?;
            if let Err(e) = Rule::parse(&text) {
                let e = format!("{e:#}");
                let pattern = e.contains("regex");
                let why = if pattern { "uses a text pattern our engine lacks".into() } else { format!("does not load: {e}") };
                return Ok(Err(why));
            }
            if self.taken.detections.insert(same) {
                texts.push((source, text));
            }
        }
        if texts.is_empty() {
            return Ok(Err(KNOWN.into()));
        }
        self.taken.ids.insert(about.id.clone());
        self.taken.titles.insert(title);
        let plain = |c: char| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' };
        let name: String = about.title.chars().map(plain).take(70).collect();
        for (i, (source, text)) in texts.iter().enumerate() {
            let to = self.out.join(source.replace(':', "-"));
            fs::create_dir_all(&to)?;
            // Long titles can share their beginning.
            let free = (i + 1..).map(|n| if n == 1 { name.clone() } else { format!("{name}_{n}") });
            let path = free.map(|n| to.join(format!("{n}.yml"))).find(|p| !p.exists()).context("file name")?;
            fs::write(path, text)?;
        }
        Ok(Ok(texts.len()))
    }
}

/// `kind` is `splunk` or `microsoft`, `repo` their public repository.
pub fn run(
    kind: &str,
    repo: &Path,
    out: &Path,
    rules: &[PathBuf],
    known: &RuleSet,
    keep: Option<&Path>,
) -> anyhow::Result<()> {
    let splunk = match kind {
        "splunk" => true,
        "microsoft" => false,
        _ => anyhow::bail!("convert reads splunk or microsoft"),
    };
    let mut converter = Converter {
        splunk,
        macros: if splunk { macros(&repo.join("macros"))? } else { spl::Macros::new() },
        words: vocabulary(rules)?,
        taken: Taken {
            ids: known.rules().iter().map(|r| r.id.clone()).collect(),
            titles: known.rules().iter().map(|r| r.title.to_lowercase()).collect(),
            detections: BTreeSet::new(),
        },
        changed: keep.map(changed_rules).transpose()?.unwrap_or_default(),
        out: out.to_path_buf(),
    };
    let folders: &[&str] = if splunk { &["detections"] } else { &["Detections", "Hunting Queries", "Solutions"] };
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut report = String::from("query\toutcome\tfile\n");
    let (mut queries, mut converted, mut written) = (0, 0, 0);
    for folder in folders {
        for path in sigma::rule_files(&repo.join(folder))? {
            let file = path.strip_prefix(repo).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            let Ok(content) = fs::read_to_string(&path) else { continue };
            let Ok(y) = serde_yaml_ng::from_str::<Yaml>(content.trim_start_matches('\u{feff}')) else { continue };
            let query = text(&y, if splunk { "search" } else { "query" });
            if query.is_empty() {
                continue;
            }
            queries += 1;
            let about = if splunk { about_splunk(&y, &file) } else { about_microsoft(&y, &file) };
            let outcome =
                converter.convert(&y, &about, &query).with_context(|| format!("converting {file}"))?;
            let said = match outcome {
                Ok(n) => {
                    converted += 1;
                    written += n;
                    "converted".to_string()
                }
                Err(why) => {
                    *reasons.entry(kind_of_reason(&why).to_string()).or_default() += 1;
                    why
                }
            };
            let title = about.title.replace(['\t', '\n'], " ");
            report.push_str(&format!("{title}\t{}\t{file}\n", said.replace(['\t', '\n'], " ")));
        }
    }
    fs::create_dir_all(out)?;
    fs::write(out.join("report.tsv"), report)?;
    println!("{queries} queries: {converted} converted into {written} rules, {} not", queries - converted);
    let mut reasons: Vec<_> = reasons.into_iter().collect();
    reasons.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    for (why, n) in reasons {
        println!("{n:5}  {why}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audited_program_starts_become_process_rules() {
        let q = kql::parse("SecurityEvent | where EventID == 4688 and NewProcessName endswith '\\\\x.exe'").unwrap();
        let mut pieces = microsoft(q[0].clone()).ok().unwrap();
        let (source, detection) = pieces.remove(0).finish(&Vocabulary::new()).unwrap();
        assert_eq!(source, "process_creation");
        assert_eq!(detection["selection"]["Image|endswith"], Yaml::from(r"\x.exe"));
    }

    #[test]
    fn our_changes_survive_a_new_conversion() {
        let rule = |detection: &str| -> Mapping {
            serde_yaml_ng::from_str(&format!("{{id: a, level: high, detection: {{a: {detection}}}}}")).unwrap()
        };
        let mut ours = rule("better");
        let was = fingerprint(&rule("loose")["detection"]).unwrap();
        ours.insert("changed".into(), serde_yaml_ng::from_str(&format!("{{why: x, was: {was}}}")).unwrap());
        ours.insert("level".into(), "medium".into());
        for (source, same) in [("loose", true), ("new", false)] {
            let mut fresh = rule(source);
            assert_eq!(keep_changes(&mut fresh, &ours).unwrap(), same);
            assert_eq!((&fresh["detection"], &fresh["level"]), (&ours["detection"], &"medium".into()));
            assert!(fresh.contains_key("changed"));
        }
    }

    #[test]
    fn unknown_fields_are_refused() {
        let q = kql::parse("DeviceProcessEvents | where Strange == 'x'").unwrap();
        let mut pieces = microsoft(q[0].clone()).ok().unwrap();
        let why = pieces.remove(0).finish(&Vocabulary::new()).unwrap_err();
        assert_eq!(kind_of_reason(&why), "needs a field our events do not have");
    }
}
