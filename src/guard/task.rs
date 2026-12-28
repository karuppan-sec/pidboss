//! The check that Windows starts afresh every minute. A service can be frozen;
//! a program that is not running yet cannot.

use super::registry::Key;
use super::witness;
use crate::report::Membership;
use crate::service::Part;
use anyhow::{bail, Context, Result};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use windows_sys::Win32::System::Registry::{KEY_READ, KEY_WRITE, REG_DWORD};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const NAME: &str = "PIDboss check";
/// What it runs `edr-guard.exe` with.
pub const COMMAND: &str = "check";
const CACHE: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache";
const SCHEDULER: &str = r"SYSTEM\CurrentControlSet\Services\Schedule";

fn system(program: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    Path::new(&root).join("System32").join(program)
}

fn schtasks(arguments: &[&str]) -> Result<()> {
    let done = Command::new(system("schtasks.exe"))
        .args(arguments)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("running schtasks.exe")?;
    if !done.status.success() {
        bail!("{}", String::from_utf8_lossy(&done.stderr).trim());
    }
    Ok(())
}

/// Every minute, when the PC starts, and as soon as a log says that one of our
/// services ended or was changed, or that someone opened it to do so. The last
/// needs Sysmon and the processes that it should tell about.
fn definition(locked: bool, watched: &[u32]) -> String {
    let event = |query: &str| {
        let query = query.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        format!("<EventTrigger><Enabled>true</Enabled><Subscription>{query}</Subscription></EventTrigger>")
    };
    let either = |field: &str, values: [String; 2]| format!("(Data[@Name='{field}']='{}' or Data[@Name='{field}']='{}')", values[0], values[1]);
    let titles = either("param1", Part::BOTH.map(|p| p.title().to_string()));
    // Ended unexpectedly, ended unexpectedly and will be restarted, changed.
    let ended = "Provider[@Name='Service Control Manager'] and (EventID=7031 or EventID=7034 or EventID=7040)";
    let mut triggers = event(&format!(
        r#"<QueryList><Query Id="0" Path="System"><Select Path="System">*[System[{ended}]] and *[EventData[{titles}]]</Select></Query></QueryList>"#
    ));
    if !watched.is_empty() {
        triggers += &event(&witness::subscription(watched));
    }
    // Windows' own account may do everything, administrators may look and run.
    let rights = if locked { "D:P(A;;FA;;;SY)(A;;FRFX;;;BA)" } else { "D:P(A;;FA;;;SY)(A;;FA;;;BA)" };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>PIDboss</Author>
    <Description>Looks every minute whether the PIDboss sensor and its guard still run.</Description>
    <SecurityDescriptor>{rights}</SecurityDescriptor>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    {triggers}
    <TimeTrigger>
      <Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>"{program}"</Command><Arguments>{COMMAND}</Arguments></Exec>
  </Actions>
</Task>
"#,
        program = Part::Guard.program().display()
    )
}

/// Makes the check, in place of an earlier one.
pub fn create(locked: bool, watched: &[u32]) -> Result<()> {
    let home = Membership::default_path();
    let file = home.with_file_name("check.xml");
    let bytes: Vec<u8> = "\u{feff}".chars().chain(definition(locked, watched).chars())
        .flat_map(|c| c.encode_utf16(&mut [0; 2]).to_vec())
        .flat_map(u16::to_le_bytes)
        .collect();
    std::fs::write(&file, bytes).with_context(|| format!("writing {}", file.display()))?;
    let made = schtasks(&["/create", "/tn", NAME, "/xml", &file.to_string_lossy(), "/f"]);
    std::fs::remove_file(&file).ok();
    made.context("having Windows check every minute")
}

pub fn remove() -> Result<()> {
    if !exists() {
        return Ok(());
    }
    schtasks(&["/delete", "/tn", NAME, "/f"]).context("ending the check every minute")
}

pub fn exists() -> bool {
    matches!(Key::open(&format!(r"{CACHE}\Tree\{NAME}"), KEY_READ), Ok(Some(_)))
}

/// What Windows has on record about the check, to notice any change.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    parts: Vec<(String, u32, Vec<u8>)>,
    file: Vec<u8>,
}

impl Record {
    /// `None` if there is no check, or only a part of it.
    pub fn read() -> Option<Record> {
        let mut parts = Vec::new();
        let mut take = |path: &str, names: &[&str]| -> Option<()> {
            let values = Key::open(path, KEY_READ).ok()??.values().ok()?;
            for name in names {
                let (kind, data) = values.get(*name)?;
                parts.push((name.to_string(), *kind, data.clone()));
            }
            Some(())
        };
        take(&format!(r"{CACHE}\Tree\{NAME}"), &["Id", "Index", "SD"])?;
        let id = parts[0].clone();
        let id = super::registry::show(id.1, &id.2);
        let details = format!(r"{CACHE}\Tasks\{id}");
        let values = Key::open(&details, KEY_READ).ok()??.values().ok()?;
        for name in ["Path", "Actions", "Triggers"] {
            let (kind, data) = values.get(name)?;
            parts.push((name.to_string(), *kind, data.clone()));
        }
        let file = std::fs::read(system("Tasks").join(NAME)).ok()?;
        Some(Record { parts, file })
    }
}

/// Windows' own service that starts the check. Tells what was wrong with it.
pub fn mend_scheduler() -> std::io::Result<Vec<String>> {
    let Some(key) = Key::open(SCHEDULER, KEY_READ | KEY_WRITE)? else { return Ok(Vec::new()) };
    let automatic = (REG_DWORD, 2u32.to_le_bytes().to_vec());
    let there = key.values()?.remove("Start");
    let mut wrong = Vec::new();
    if there.as_ref() != Some(&automatic) {
        key.set("Start", automatic.0, &automatic.1)?;
        wrong.push("it was switched off".to_string());
    }
    if crate::service::start_scheduler()? {
        wrong.push("it was stopped".to_string());
    }
    Ok(wrong)
}

/// The keys to watch for changes.
pub fn keys() -> [String; 2] {
    [format!(r"{CACHE}\Tree"), SCHEDULER.to_string()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_definition_is_whole() {
        for (locked, witness) in [(true, true), (true, false), (false, false)] {
            let text = definition(locked, if witness { &[4711, 4712] } else { &[] });
            assert_eq!(text.matches("<EventTrigger>").count(), 1 + usize::from(witness));
            assert_eq!(text.contains("(A;;FA;;;BA)"), !locked);
            assert!(text.contains("PIDboss sensor") && text.contains("PIDboss guard"));
            assert_eq!(text.contains("Sysmon"), witness);
            // The query is text inside the definition, not part of it.
            assert!(!text.contains("<QueryList>") && text.contains("&lt;QueryList&gt;"));
            assert!(text.contains(r#"edr-guard.exe"</Command><Arguments>check</Arguments>"#));
        }
    }
}
