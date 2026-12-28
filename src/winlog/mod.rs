//! Reads Windows event logs as engine events: `.evtx` files, and the
//! one-record-per-line JSON that log shippers such as NXLog write. Live
//! records come from [`crate::live`], as XML.

mod xml;

use crate::event::{Event, Gaps};
use anyhow::{Context, Result};
use evtx::{EvtxParser, ParserSettings};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// Log channel to Sigma service name.
const SERVICES: &[(&str, &str)] = &[
    ("Application", "application"),
    ("Security", "security"),
    ("System", "system"),
    ("Windows PowerShell", "powershell-classic"),
    ("MSExchange Management", "msexchange-management"),
    ("OpenSSH/Operational", "openssh"),
    ("Microsoft-IIS-Configuration/Operational", "iis-configuration"),
    ("Microsoft-ServiceBus-Client/Admin", "microsoft-servicebus-client"),
    ("Microsoft-ServiceBus-Client/Operational", "microsoft-servicebus-client"),
    ("Microsoft-Windows-AppLocker/EXE and DLL", "applocker"),
    ("Microsoft-Windows-AppLocker/MSI and Script", "applocker"),
    ("Microsoft-Windows-AppLocker/Packaged app-Deployment", "applocker"),
    ("Microsoft-Windows-AppLocker/Packaged app-Execution", "applocker"),
    ("Microsoft-Windows-AppModel-Runtime/Admin", "appmodel-runtime"),
    ("Microsoft-Windows-AppXDeploymentServer/Operational", "appxdeployment-server"),
    ("Microsoft-Windows-AppxPackaging/Operational", "appxpackaging-om"),
    ("Microsoft-Windows-Bits-Client/Operational", "bits-client"),
    ("Microsoft-Windows-CAPI2/Operational", "capi2"),
    (
        "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
        "certificateservicesclient-lifecycle-system",
    ),
    ("Microsoft-Windows-CodeIntegrity/Operational", "codeintegrity-operational"),
    ("Microsoft-Windows-Diagnosis-Scripted/Operational", "diagnosis-scripted"),
    ("Microsoft-Windows-DNS Client Events/Operational", "dns-client"),
    ("Microsoft-Windows-DNS-Client/Operational", "dns-client"),
    ("Microsoft-Windows-DriverFrameworks-UserMode/Operational", "driver-framework"),
    ("Microsoft-Windows-LDAP-Client/Debug", "ldap"),
    ("Microsoft-Windows-LSA/Operational", "lsa-server"),
    ("Microsoft-Windows-NTLM/Operational", "ntlm"),
    ("Microsoft-Windows-PowerShell/Operational", "powershell"),
    ("PowerShellCore/Operational", "powershell"),
    ("Microsoft-Windows-PrintService/Admin", "printservice-admin"),
    ("Microsoft-Windows-PrintService/Operational", "printservice-operational"),
    ("Microsoft-Windows-Security-Mitigations/Kernel Mode", "security-mitigations"),
    ("Microsoft-Windows-Security-Mitigations/User Mode", "security-mitigations"),
    ("Microsoft-Windows-Shell-Core/Operational", "shell-core"),
    ("Microsoft-Windows-SmbClient/Connectivity", "smbclient-connectivity"),
    ("Microsoft-Windows-SmbClient/Security", "smbclient-security"),
    ("Microsoft-Windows-SMBServer/Connectivity", "smbserver-connectivity"),
    ("Microsoft-Windows-Sysmon/Operational", "sysmon"),
    ("Microsoft-Windows-TaskScheduler/Operational", "taskscheduler"),
    (
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        "terminalservices-localsessionmanager",
    ),
    ("Microsoft-Windows-VHDMP/Operational", "vhdmp"),
    ("Microsoft-Windows-Windows Defender/Operational", "windefend"),
    ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "firewall-as"),
    ("Microsoft-Windows-WMI-Activity/Operational", "wmi"),
];

/// Every Sigma category that can come out of an event log.
const CATEGORIES: &[&str] = &[
    "create_remote_thread",
    "create_stream_hash",
    "dns_query",
    "driver_load",
    "file_change",
    "file_delete",
    "file_event",
    "file_executable_detected",
    "image_load",
    "network_connection",
    "pipe_created",
    "process_access",
    "process_creation",
    "process_tampering",
    "process_termination",
    "ps_classic_provider_start",
    "ps_classic_script",
    "ps_classic_start",
    "ps_module",
    "ps_script",
    "raw_access_thread",
    "registry_add",
    "registry_delete",
    "registry_event",
    "registry_rename",
    "registry_set",
    "sysmon_error",
    "sysmon_status",
    "wmi_event",
];

/// Whether this reader can produce events for a rule's category. A rule for
/// anything else would load but never fire.
pub fn supplies(category: &str) -> bool {
    match category.strip_prefix("service:") {
        Some(service) => SERVICES.iter().any(|(_, s)| *s == service),
        None => CATEGORIES.contains(&category),
    }
}

/// Log channels worth reading, with their Sigma service names.
pub fn channels() -> impl Iterator<Item = (&'static str, &'static str)> {
    SERVICES.iter().copied()
}

/// Whether a log can produce events for a rule's category.
pub fn feeds(service: &str, category: &str) -> bool {
    match service {
        _ if category.strip_prefix("service:") == Some(service) => true,
        "security" => category == "process_creation",
        "powershell" => matches!(category, "ps_module" | "ps_script"),
        "powershell-classic" => category.starts_with("ps_classic_"),
        "sysmon" => CATEGORIES.contains(&category) && !category.starts_with("ps_"),
        _ => false,
    }
}

/// Converts one record that Windows rendered as XML.
pub fn from_xml(text: &str) -> Vec<Event> {
    convert(jiff::Timestamp::now().as_millisecond().max(0) as u64, xml::parse(text))
}

/// Calls `each` for every event in the file, in log order. Returns the number
/// of records read and the number that were damaged.
pub fn read(path: &Path, threads: usize, mut each: impl FnMut(Event)) -> Result<(u64, u64)> {
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("json")) {
        return read_json_lines(path, each);
    }
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("log") || e.eq_ignore_ascii_case("xml")) {
        return read_xml(path, each);
    }
    let settings =
        ParserSettings::default().separate_json_attributes(true).num_threads(threads);
    let mut parser = EvtxParser::from_path(path)
        .with_context(|| format!("opening {}", path.display()))?
        .with_configuration(settings);
    let (mut good, mut damaged) = (0, 0);
    for record in parser.records_json_value() {
        match record {
            Ok(r) => {
                good += 1;
                let ts = r.timestamp.as_millisecond().max(0) as u64;
                convert(ts, r.data).into_iter().for_each(&mut each);
            }
            Err(_) => damaged += 1,
        }
    }
    Ok((good, damaged))
}

/// Reads records that were saved as XML, one after the other.
fn read_xml(path: &Path, mut each: impl FnMut(Event)) -> Result<(u64, u64)> {
    let bytes = std::fs::read(path).with_context(|| format!("opening {}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    let mut good = 0;
    for part in text.split("</Event>") {
        if let Some(start) = part.find("<Event") {
            good += 1;
            from_xml(&part[start..]).into_iter().for_each(&mut each);
        }
    }
    Ok((good, 0))
}

fn read_json_lines(path: &Path, mut each: impl FnMut(Event)) -> Result<(u64, u64)> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let (mut good, mut damaged) = (0, 0);
    for line in BufReader::new(file).lines() {
        match serde_json::from_str::<Map<String, Value>>(&line?) {
            Ok(record) => {
                good += 1;
                from_flat(record).into_iter().for_each(&mut each);
            }
            Err(_) => damaged += 1,
        }
    }
    Ok((good, damaged))
}

/// Converts a shipped record, where system and event fields share one level.
fn from_flat(mut record: Map<String, Value>) -> Vec<Event> {
    let ts = ["@timestamp", "TimeCreated"]
        .iter()
        .find_map(|name| record.get(*name)?.as_str())
        .and_then(|t| t.parse::<jiff::Timestamp>().ok())
        .map_or(0, |t| t.as_millisecond().max(0) as u64);
    let logged_by = record.remove("ExecutionProcessID");
    // The rendered text repeats every field and would confuse keyword rules.
    record.remove("Message");
    if let Some(provider) = record.remove("SourceName") {
        record.insert("Provider_Name".into(), provider);
    }
    let mut fields = BTreeMap::new();
    flatten(record, &mut fields);
    let id = fields.get("EventID").and_then(number).unwrap_or(0);
    let channel = fields.get("Channel").and_then(Value::as_str).unwrap_or("").to_string();
    classify(ts, id, &channel, logged_by, fields)
}

/// `written` is used if the record does not say when the event happened.
fn convert(written: u64, mut record: Value) -> Vec<Event> {
    let Some(event) = record.get_mut("Event").and_then(Value::as_object_mut) else {
        return Vec::new();
    };
    let mut fields = BTreeMap::new();
    if let Some(Value::Object(data)) = event.remove("EventData") {
        flatten(data, &mut fields);
    }
    if let Some(Value::Object(user)) = event.remove("UserData") {
        for value in user.into_iter().map(|(_, v)| v) {
            if let Value::Object(inner) = value {
                flatten(inner, &mut fields);
            }
        }
    }

    let Some(Value::Object(mut system)) = event.remove("System") else {
        return Vec::new();
    };
    let attribute = |system: &Map<String, Value>, element: &str, name: &str| {
        system.get(&format!("{element}_attributes")).and_then(|a| a.get(name)).cloned()
    };
    let ts = attribute(&system, "TimeCreated", "SystemTime")
        .and_then(|t| t.as_str()?.parse::<jiff::Timestamp>().ok())
        .map_or(written, |t| t.as_millisecond().max(0) as u64);
    let provider = attribute(&system, "Provider", "Name");
    let logged_by = attribute(&system, "Execution", "ProcessID");
    let id = system.get("EventID").and_then(plain).as_ref().and_then(number).unwrap_or(0);
    // A record about a cleared log has a `Channel` of its own, which names that
    // log. Rules look at that one, but the record belongs where it was written.
    let written_to = system.get("Channel").and_then(Value::as_str).unwrap_or("").to_string();
    for name in ["Channel", "Computer", "Level", "Task", "Opcode", "Keywords", "Version"] {
        if let Some(v) = system.remove(name) {
            fields.entry(name.to_string()).or_insert(v);
        }
    }
    fields.insert("EventID".into(), id.into());
    if let Some(p) = provider {
        fields.insert("Provider_Name".into(), p);
    }

    classify(ts, id, &written_to, logged_by, fields)
}

/// One log record can feed two kinds of rule: those for its category
/// (`process_creation`) and those for its channel (`service:security`).
fn classify(
    ts: u64,
    id: u64,
    channel: &str,
    logged_by: Option<Value>,
    fields: BTreeMap<String, Value>,
) -> Vec<Event> {
    let service = SERVICES.iter().find(|(c, _)| c.eq_ignore_ascii_case(channel)).map(|(_, s)| *s);
    let mut out = Vec::new();
    if let Some(category) = category(service, id, &fields) {
        let mut fields = fields.clone();
        match category {
            "process_creation" if service == Some("security") => audit_process(&mut fields),
            // Script events name no process, but PowerShell itself logs them.
            c if c.starts_with("ps_") => {
                if let Some(pid) = logged_by.as_ref().and_then(number).filter(|p| *p != 0) {
                    fields.insert("ProcessId".into(), pid.into());
                }
            }
            _ => {}
        }
        out.push(Event { ts, category: category.to_string(), gaps: Gaps::NONE, fields });
    }
    if let Some(service) = service {
        out.push(Event { ts, category: format!("service:{service}"), gaps: Gaps::NONE, fields });
    }
    out
}

fn category(service: Option<&str>, id: u64, f: &BTreeMap<String, Value>) -> Option<&'static str> {
    Some(match (service?, id) {
        ("security", 4688) => "process_creation",
        ("powershell", 4103) => "ps_module",
        ("powershell", 4104) => "ps_script",
        ("powershell-classic", 400) => "ps_classic_start",
        ("powershell-classic", 600) => "ps_classic_provider_start",
        ("powershell-classic", 800) => "ps_classic_script",
        ("sysmon", 1) => "process_creation",
        ("sysmon", 2) => "file_change",
        ("sysmon", 3) => "network_connection",
        ("sysmon", 4 | 16) => "sysmon_status",
        ("sysmon", 5) => "process_termination",
        ("sysmon", 6) => "driver_load",
        ("sysmon", 7) => "image_load",
        ("sysmon", 8) => "create_remote_thread",
        ("sysmon", 9) => "raw_access_thread",
        ("sysmon", 10) => "process_access",
        ("sysmon", 11) => "file_event",
        ("sysmon", 12) => match f.get("EventType").and_then(Value::as_str) {
            Some("DeleteKey" | "DeleteValue") => "registry_delete",
            _ => "registry_add",
        },
        ("sysmon", 13) => "registry_set",
        ("sysmon", 14) => "registry_rename",
        ("sysmon", 15) => "create_stream_hash",
        ("sysmon", 17 | 18) => "pipe_created",
        ("sysmon", 19..=21) => "wmi_event",
        ("sysmon", 22) => "dns_query",
        ("sysmon", 23 | 26) => "file_delete",
        ("sysmon", 25) => "process_tampering",
        ("sysmon", 29) => "file_executable_detected",
        ("sysmon", 255) => "sysmon_error",
        _ => return None,
    })
}

/// Renames the fields of Security event 4688 to match Sysmon's. In 4688,
/// `ProcessId` is the parent and `NewProcessId` is the process itself.
fn audit_process(f: &mut BTreeMap<String, Value>) {
    for (from, to) in [
        ("ProcessId", "ParentProcessId"),
        ("NewProcessId", "ProcessId"),
        ("NewProcessName", "Image"),
        ("ParentProcessName", "ParentImage"),
        ("MandatoryLabel", "IntegrityLevel"),
    ] {
        if let Some(v) = f.remove(from) {
            f.insert(to.into(), v);
        }
    }
    let text = |name: &str| f.get(name).and_then(Value::as_str).unwrap_or("").to_string();
    let user = format!("{}\\{}", text("SubjectDomainName"), text("SubjectUserName"));
    f.insert("User".into(), user.into());
}

fn flatten(data: Map<String, Value>, out: &mut BTreeMap<String, Value>) {
    for (name, value) in data {
        if name.ends_with("_attributes") || name.starts_with('#') || name.starts_with("xmlns") {
            continue;
        }
        if let Some(v) = plain(&value) {
            // Defender logs "New Value"; Sigma rules call it `NewValue`.
            out.insert(name.replace(' ', ""), v);
        }
    }
}

/// A number, which some sources write as text.
fn number(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

/// Unwraps `{"#text": ...}` and joins repeated elements into one text.
fn plain(value: &Value) -> Option<Value> {
    match value {
        Value::Null => None,
        Value::Object(o) => o.get("#text").and_then(plain),
        Value::Array(items) => {
            let parts: Vec<String> = items
                .iter()
                .filter_map(plain)
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
                .collect();
            Some(Value::String(parts.join("\n")))
        }
        simple => Some(simple.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(channel: &str, id: u32, data: Value) -> Value {
        json!({"Event": {
            "System": {
                "Provider_attributes": {"Name": "P"}, "EventID": id, "Channel": channel,
                "Execution_attributes": {"ProcessID": 77}, "Computer": "pc"
            },
            "EventData": data
        }})
    }

    #[test]
    fn sysmon_registry_events_split_by_type() {
        let ch = "Microsoft-Windows-Sysmon/Operational";
        let cat = |t: &str| convert(1, record(ch, 12, json!({"EventType": t})))[0].category.clone();
        assert_eq!(cat("DeleteValue"), "registry_delete");
        assert_eq!(cat("CreateKey"), "registry_add");
    }

    #[test]
    fn a_cleared_log_is_reported_where_it_was_written() {
        for cleared in ["Application", "Security", "System", "Microsoft-Windows-Sysmon/Operational"] {
            let mut r = record("System", 104, Value::Null);
            r["Event"]["UserData"] = json!({"LogFileCleared": {"SubjectUserName": "a", "Channel": cleared}});
            let events = convert(1, r);
            assert_eq!(events.len(), 1, "{cleared}");
            assert_eq!(events[0].category, "service:system", "{cleared}");
            assert_eq!(events[0].text("Channel").unwrap(), cleared, "rules ask which log it was");
        }
    }

    #[test]
    fn audited_process_swaps_to_sysmon_names() {
        let data = json!({
            "ProcessId": "0x10", "NewProcessId": "0x20", "NewProcessName": r"C:\a.exe",
            "ParentProcessName": r"C:\p.exe", "SubjectDomainName": "D", "SubjectUserName": "u"
        });
        let events = convert(1, record("Security", 4688, data));
        assert_eq!(events.len(), 2);
        let e = &events[0];
        assert_eq!((e.number("ProcessId"), e.number("ParentProcessId")), (Some(32), Some(16)));
        assert_eq!(e.text("Image").unwrap(), r"C:\a.exe");
        assert_eq!(e.text("User").unwrap(), r"D\u");
        // Channel rules still see the original names.
        assert_eq!(events[1].category, "service:security");
        assert_eq!(events[1].text("NewProcessName").unwrap(), r"C:\a.exe");
    }

    #[test]
    fn unnamed_data_is_joined_and_scripts_get_a_process() {
        let e = convert(1, record("Application", 1, json!({"Data": {"#text": ["one", "two"]}})));
        assert_eq!(e[0].text("Data").unwrap(), "one\ntwo");
        let e = convert(1, record("Application", 1, json!({"New Value": "x"})));
        assert_eq!(e[0].text("NewValue").unwrap(), "x");
        let ps = record("Microsoft-Windows-PowerShell/Operational", 4104, json!({"ScriptBlockText": "x"}));
        assert_eq!(convert(1, ps)[0].number("ProcessId"), Some(77));
    }

    #[test]
    fn shipped_json_gives_the_same_events() {
        let flat = json!({
            "@timestamp": "2020-06-10T02:50:56.537Z", "Channel": "Security", "EventID": 4688,
            "SourceName": "P", "NewProcessName": r"C:\a.exe", "Message": "long text"
        });
        let events = from_flat(flat.as_object().unwrap().clone());
        assert_eq!((events.len(), events[0].ts), (2, 1_591_757_456_537));
        assert_eq!(events[0].text("Image").unwrap(), r"C:\a.exe");
        assert_eq!(events[0].text("Provider_Name").unwrap(), "P");
        assert!(events[0].text("Message").is_none());

        let text_id = json!({"Channel": "Security", "EventID": "4688", "NewProcessName": "a"});
        assert_eq!(from_flat(text_id.as_object().unwrap().clone())[0].category, "process_creation");
    }

    #[test]
    fn every_category_it_can_emit_is_declared() {
        let mut fields = BTreeMap::new();
        for event_type in ["CreateKey", "DeleteKey"] {
            fields.insert("EventType".to_string(), Value::from(event_type));
            for (_, service) in SERVICES {
                for id in 0..5_000 {
                    if let Some(c) = category(Some(service), id, &fields) {
                        assert!(supplies(c), "{c}");
                    }
                }
            }
        }
    }
}
