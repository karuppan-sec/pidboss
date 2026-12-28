//! Sysmon as the witness. Microsoft's own tool has what we cannot have: a
//! driver that Microsoft has signed, and a service that Microsoft says other
//! programs can neither end nor freeze. It only writes down what happens. So it
//! can tell who reached for us, even if we were asleep at that moment.

use super::registry::Key;
use crate::event::Event;
use crate::live::logs;
use crate::service::{self, Part};
use std::sync::Mutex;
use std::time::Duration;
use windows_sys::Win32::System::Registry::KEY_READ;
use windows_sys::Win32::System::Threading::*;

/// What Sysmon should record next to us.
pub const SETTINGS: &str = include_str!("../../sysmon/pidboss.xml");

const LOG: &str = "Microsoft-Windows-Sysmon/Operational";
/// Sysmon as a download and as a part of Windows.
const SERVICES: [&str; 2] = ["Sysmon64", "Sysmon"];
/// Windows itself opens every program that starts, and gives it a window.
const USUAL: [&str; 5] = [
    r"C:\Windows\System32\csrss.exe",
    r"C:\Windows\System32\services.exe",
    r"C:\Windows\System32\wininit.exe",
    r"C:\Windows\System32\lsass.exe",
    r"C:\Windows\System32\conhost.exe",
];
/// Rights that let a program end us, freeze us, or change what we do. Task
/// Manager asks for others every second, and Defender whenever we start.
const HARMFUL: [(u32, &str); 3] = [
    (PROCESS_TERMINATE, "end"),
    (PROCESS_SUSPEND_RESUME, "freeze"),
    (PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE, "change"),
];
/// Who opened us longer ago has nothing to do with what we just found.
const RECENT: Duration = Duration::from_secs(120);

/// The processes of our services, the latest last.
static KNOWN: Mutex<Vec<(Part, u32)>> = Mutex::new(Vec::new());

/// This process does the work of that service. Our programs also run for a
/// moment as the check, and when somebody types a command. Whoever starts them
/// opens them, too, which means nothing.
pub fn note(part: Part, pid: u32) {
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    // Windows may give out an old number again.
    known.retain(|k| *k != (part, pid));
    known.push((part, pid));
    let mut old = known.iter().filter(|(p, _)| *p == part).count().saturating_sub(8);
    known.retain(|(p, _)| {
        let goes = *p == part && old > 0;
        old -= usize::from(goes);
        !goes
    });
}

/// The processes that did the work of this service lately, the latest last.
pub fn processes(part: Part) -> Vec<u32> {
    let known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    known.iter().filter(|(p, _)| *p == part).map(|(_, pid)| *pid).collect()
}

/// Whether Sysmon runs here and keeps its log.
pub fn here() -> bool {
    let key = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\{LOG}");
    matches!(Key::open(&key, KEY_READ), Ok(Some(_))) && SERVICES.iter().any(|name| service::runs(name))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn any(field: &str, values: &[impl std::fmt::Display]) -> String {
    values.iter().map(|v| format!("Data[@Name='{field}']='{v}'")).collect::<Vec<_>>().join(" or ")
}

/// Asks a log for openings of these programs with the right to do harm, and if
/// the processes are known, only of these.
fn openings(log: &str, parts: &[Part], pids: &[u32], within: Option<Duration>) -> String {
    let age = within.map_or(String::new(), |t| format!(" and TimeCreated[timediff(@SystemTime) <= {}]", t.as_millis()));
    let programs: Vec<String> = parts.iter().map(|p| p.program().display().to_string()).collect();
    let mut which = any("TargetImage", &programs);
    if !pids.is_empty() {
        which = format!("({which}) and ({})", any("TargetProcessId", pids));
    }
    let harmful = HARMFUL.iter().fold(0, |all, (bits, _)| all | bits);
    let select = format!("*[System[EventID=10{age}] and EventData[({which}) and band(Data[@Name='GrantedAccess'], {harmful})]]");
    // We open each other, too. The check would set itself off without end.
    let ours = Part::BOTH.map(|p| p.program().display().to_string());
    let known: Vec<String> = ours.into_iter().chain(USUAL.map(String::from)).collect();
    let (select, left_out) = (escape(&select), escape(&format!("*[EventData[{}]]", any("SourceImage", &known))));
    format!(
        r#"<QueryList><Query Id="0" Path="{log}"><Select Path="{log}">{select}</Select><Suppress Path="{log}">{left_out}</Suppress></Query></QueryList>"#
    )
}

/// Has Windows tell when Sysmon records that someone opened one of these
/// processes of ours. It must be these and not all with our programs' names:
/// Task Scheduler opens the check to start it, so the check would start itself
/// without end.
pub fn subscription(pids: &[u32]) -> String {
    openings(LOG, &Part::BOTH, pids, None)
}

/// Who opened this part of us lately, with the right to do harm.
pub fn saw(part: Part) -> Option<String> {
    if !here() {
        return None;
    }
    let pids = processes(part);
    let query = openings(LOG, &[part], &pids, Some(RECENT));
    let found = logs::latest(&query, 64).inspect_err(|e| eprintln!("warning: Sysmon's log cannot be read: {e}")).ok()?;
    found.iter().filter(|e| !pids.is_empty() || !starts_the_check(part, e)).find_map(testimony)
}

/// Every minute, Windows opens a program that is the guard only by name.
fn starts_the_check(part: Part, event: &Event) -> bool {
    let from = event.text("SourceImage").unwrap_or_default();
    part == Part::Guard && from.eq_ignore_ascii_case(r"C:\Windows\System32\svchost.exe")
}

/// `None` if the program could do no harm.
fn testimony(event: &Event) -> Option<String> {
    let rights = event.number("GrantedAccess")?;
    let could: Vec<&str> = HARMFUL.iter().filter(|(bits, _)| rights & bits != 0).map(|(_, word)| *word).collect();
    if could.is_empty() {
        return None;
    }
    let when = jiff::Timestamp::from_millisecond(event.ts as i64).ok()?.to_zoned(jiff::tz::TimeZone::system());
    let user = event.text("SourceUser").map_or(String::new(), |u| format!(", run by {u}"));
    Some(format!(
        "Sysmon saw {} (process {}{user}) open it at {}, with the right to {} it.",
        event.text("SourceImage")?,
        event.text("SourceProcessId")?,
        when.strftime("%H:%M:%S"),
        could.join(" or ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::winlog;

    fn opened(rights: &str) -> Vec<Event> {
        winlog::from_xml(&format!(
            r"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/>
            <EventID>10</EventID><TimeCreated SystemTime='2026-12-27T10:11:12.0000000Z'/><EventRecordID>5</EventRecordID>
            <Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>PC</Computer></System><EventData>
            <Data Name='UtcTime'>2026-12-27 10:11:12.000</Data><Data Name='SourceProcessId'>77</Data>
            <Data Name='SourceImage'>C:\Temp\x.exe</Data><Data Name='TargetProcessId'>9</Data>
            <Data Name='TargetImage'>C:\Program Files\edr\edr.exe</Data><Data Name='GrantedAccess'>{rights}</Data>
            <Data Name='SourceUser'>PC\someone</Data></EventData></Event>"
        ))
    }

    #[test]
    fn names_who_could_do_harm() {
        let say = |rights: &str| opened(rights).iter().find_map(testimony);
        let said = say("0x801").unwrap();
        assert!(said.starts_with(r"Sysmon saw C:\Temp\x.exe (process 77, run by PC\someone) open it at "), "{said}");
        assert!(said.ends_with("with the right to end or freeze it."), "{said}");
        assert!(say("0x1fffff").unwrap().ends_with("to end or freeze or change it."));
        assert_eq!(say("0x1410"), None, "that is only looking");
    }

    #[test]
    fn windows_is_not_blamed_for_starting_the_check() {
        let by = |image: &str| {
            let mut event = opened("0x1fffff").remove(0);
            event.fields.insert("SourceImage".into(), image.into());
            event
        };
        assert!(starts_the_check(Part::Guard, &by(r"C:\Windows\system32\svchost.exe")));
        assert!(!starts_the_check(Part::Sensor, &by(r"C:\Windows\system32\svchost.exe")));
        assert!(!starts_the_check(Part::Guard, &by(r"C:\Temp\svchost.exe")));
    }

    #[test]
    fn the_latest_processes_are_remembered() {
        note(Part::Guard, 99);
        (100..120).for_each(|pid| note(Part::Sensor, pid));
        note(Part::Sensor, 115);
        assert_eq!(processes(Part::Sensor), [112, 113, 114, 116, 117, 118, 119, 115]);
        assert!(processes(Part::Guard).contains(&99), "the guard is not forgotten over many sensors");
    }

    #[test]
    fn windows_understands_the_question() {
        // Every PC has this log, and nothing in it looks like Sysmon's records.
        for within in [None, Some(RECENT)] {
            for pids in [&[][..], &[4711, 4712], &[1, 2, 3, 4, 5, 6, 7, 8]] {
                let found = logs::latest(&openings("Application", &Part::BOTH, pids, within), 5).unwrap();
                assert!(found.is_empty());
            }
        }
        assert!(logs::latest(r#"<QueryList><Query Id="0" Path="Application"><Select Path="Application">*[</Select></Query></QueryList>"#, 5).is_err());
    }

    #[test]
    fn our_own_steps_do_not_set_off_the_check() {
        let query = subscription(&[4711, 4712]);
        let (asked, left_out) = query.split_once("<Suppress").unwrap();
        // To end, freeze, start a thread in, or change the memory of.
        assert!(asked.contains("band(Data[@Name='GrantedAccess'], 2091)"), "{asked}");
        // Windows starts the check under the guard's name, but as another process.
        assert!(asked.contains("Data[@Name='TargetProcessId']='4711' or Data[@Name='TargetProcessId']='4712'"), "{asked}");
        for part in Part::BOTH {
            assert!(left_out.contains(&format!("Data[@Name='SourceImage']='{}'", part.program().display())), "{part}");
            // Sysmon leaves them out, too.
            let (_, excluded) = SETTINGS.split_once(r#"<ProcessAccess onmatch="exclude">"#).unwrap();
            assert!(excluded.contains(&format!(r#"<SourceImage condition="end with">\Program Files\edr\{}</SourceImage>"#, part.file())));
            assert!(SETTINGS.contains(&format!(r#"<TargetImage condition="end with">\Program Files\edr\{}</TargetImage>"#, part.file())));
        }
    }
}
