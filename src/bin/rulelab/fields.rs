//! How the field names of Splunk and Microsoft relate to ours.

use super::expr::{literal, Expr, Op, Part, Pattern, Result};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum How {
    Same,
    /// Theirs is the last part of the path in ours.
    Name,
    /// Theirs is a registry key, ours goes on with the value's name.
    Key,
    /// Data of a registry value, where numbers are written differently.
    Data,
    /// Theirs is somewhere in ours.
    Within,
    /// Always true for the events we look at.
    Ignore,
}
use How::*;

/// Theirs, ours, and how they relate.
pub type Fields = &'static [(&'static str, &'static str, How)];

/// The process that did something, in Splunk's names.
pub const SPLUNK_ACTOR: Fields = &[
    ("process_name", "Image", Name),
    ("process_exec", "Image", Name),
    ("process_path", "Image", Same),
    ("process", "CommandLine", Same),
    ("app", "Image", Name),
    ("user", "User", Name),
    ("vendor_product", "", Ignore),
];
pub const SPLUNK_PROCESS: Fields = &[
    ("parent_process_name", "ParentImage", Name),
    ("parent_process_exec", "ParentImage", Name),
    ("parent_process_path", "ParentImage", Same),
    ("parent_process", "ParentCommandLine", Same),
    ("original_file_name", "OriginalFileName", Same),
    ("process_integrity_level", "IntegrityLevel", Same),
    ("process_current_directory", "CurrentDirectory", Same),
    ("process_hash", "Hashes", Within),
    ("action", "", Ignore),
];
pub const SPLUNK_FILE: Fields = &[
    ("file_name", "TargetFilename", Name),
    ("file_path", "TargetFilename", Same),
];
pub const SPLUNK_REGISTRY: Fields = &[
    ("registry_path", "TargetObject", Key),
    ("registry_key_name", "TargetObject", Within),
    ("registry_value_name", "TargetObject", Name),
    ("registry_value_data", "Details", Data),
    ("registry_value_type", "", Ignore),
    ("status", "", Ignore),
];
pub const SPLUNK_NETWORK: Fields = &[
    ("dest_port", "DestinationPort", Same),
    ("dest_ip", "DestinationIp", Same),
    ("dest", "DestinationIp", Same),
    ("dest_host", "DestinationHostname", Same),
    ("src_port", "SourcePort", Same),
    ("src_ip", "SourceIp", Same),
    ("src", "SourceIp", Same),
    ("transport", "Protocol", Same),
    ("action", "", Ignore),
];
pub const SPLUNK_DNS: Fields = &[
    ("query", "QueryName", Same),
    ("answer", "QueryResults", Within),
    ("message_type", "", Ignore),
    ("record_type", "", Ignore),
];
pub const SPLUNK_IMAGE: Fields =
    &[("loaded_file", "ImageLoaded", Name), ("loaded_file_path", "ImageLoaded", Same)];
pub const SPLUNK_PIPE: Fields = &[("pipe_name", "PipeName", Same)];
pub const SPLUNK_SCRIPT: Fields =
    &[("Message", "ScriptBlockText", Same), ("script_block_text", "ScriptBlockText", Same)];
pub const SPLUNK_LOG: Fields = &[
    ("EventCode", "EventID", Same),
    ("Logon_Type", "LogonType", Same),
    ("Logon_Process", "LogonProcessName", Same),
    ("Authentication_Package", "AuthenticationPackageName", Same),
    ("Object_Name", "ObjectName", Same),
    ("object_name", "ObjectName", Same),
    ("object_file_path", "ObjectName", Same),
    ("object_file_name", "ObjectName", Name),
    ("Object_Type", "ObjectType", Same),
    ("Object_Server", "ObjectServer", Same),
    ("Access_Mask", "AccessMask", Same),
    ("Share_Name", "ShareName", Same),
    ("Relative_Target_Name", "RelativeTargetName", Same),
    ("Service_Name", "ServiceName", Same),
    ("Service_File_Name", "ImagePath", Same),
    ("Service_Type", "ServiceType", Same),
    ("Ticket_Encryption_Type", "TicketEncryptionType", Same),
    ("Ticket_Options", "TicketOptions", Same),
    ("Task_Name", "TaskName", Same),
    ("Task_Content", "TaskContent", Same),
    ("Caller_User_Name", "SubjectUserName", Same),
    ("Process_Name", "ProcessName", Same),
    ("process_name", "ProcessName", Name),
    ("process_path", "ProcessName", Same),
    ("src_user", "SubjectUserName", Same),
    ("user", "TargetUserName", Same),
];
/// Security event 4688, a program start, in the Security log's names.
pub const AUDITED_PROCESS: Fields = &[
    ("NewProcessName", "Image", Same),
    ("New_Process_Name", "Image", Same),
    ("Process", "Image", Name),
    ("ProcessName", "Image", Same),
    ("ParentProcessName", "ParentImage", Same),
    ("Creator_Process_Name", "ParentImage", Same),
    ("Process_Command_Line", "CommandLine", Same),
    ("ProcessCommandLine", "CommandLine", Same),
    ("SubjectUserName", "User", Name),
    ("Account", "User", Same),
    ("AccountName", "User", Name),
];
pub const DEFENDER_PROCESS: Fields = &[
    ("SHA256", "Hashes", Within),
    ("SHA1", "Hashes", Within),
    ("MD5", "Hashes", Within),
    ("FileName", "Image", Name),
    ("FolderPath", "Image", Same),
    ("ProcessCommandLine", "CommandLine", Same),
    ("ProcessVersionInfoOriginalFileName", "OriginalFileName", Same),
    ("ProcessVersionInfoProductName", "Product", Same),
    ("ProcessVersionInfoCompanyName", "Company", Same),
    ("ProcessVersionInfoFileDescription", "Description", Same),
    ("ProcessIntegrityLevel", "IntegrityLevel", Same),
    ("AccountName", "User", Name),
    ("InitiatingProcessFileName", "ParentImage", Name),
    ("InitiatingProcessFolderPath", "ParentImage", Same),
    ("InitiatingProcessCommandLine", "ParentCommandLine", Same),
];
/// The process that did something, in Defender's names.
pub const DEFENDER_ACTOR: Fields = &[
    ("InitiatingProcessFileName", "Image", Name),
    ("InitiatingProcessFolderPath", "Image", Same),
    ("InitiatingProcessCommandLine", "CommandLine", Same),
    ("InitiatingProcessParentFileName", "ParentImage", Name),
    ("InitiatingProcessAccountName", "User", Name),
];
pub const DEFENDER_FILE: Fields =
    &[("FileName", "TargetFilename", Name), ("FolderPath", "TargetFilename", Same)];
pub const DEFENDER_IMAGE: Fields = &[
    ("FileName", "ImageLoaded", Name),
    ("FolderPath", "ImageLoaded", Same),
    ("SHA256", "Hashes", Within),
    ("SHA1", "Hashes", Within),
    ("MD5", "Hashes", Within),
];
pub const DEFENDER_NETWORK: Fields = &[
    ("RemoteIP", "DestinationIp", Same),
    ("RemotePort", "DestinationPort", Same),
    ("RemoteUrl", "DestinationHostname", Same),
    ("LocalPort", "SourcePort", Same),
    ("LocalIP", "SourceIp", Same),
    ("Protocol", "Protocol", Same),
];
pub const DEFENDER_REGISTRY: Fields = &[
    ("RegistryKey", "TargetObject", Key),
    ("RegistryValueName", "TargetObject", Name),
    ("RegistryValue", "TargetObject", Name),
    ("RegistryValueData", "Details", Data),
    ("RegistryValueType", "", Ignore),
];
/// Sentinel's common names for events from any product.
pub const ASIM_PROCESS: Fields = &[
    ("TargetProcessName", "Image", Same),
    ("Process", "Image", Same),
    ("TargetProcessCommandLine", "CommandLine", Same),
    ("ActingProcessName", "ParentImage", Same),
    ("ActingProcessCommandLine", "ParentCommandLine", Same),
    ("ActorUsername", "User", Same),
    ("TargetProcessSHA256", "Hashes", Within),
    ("TargetProcessMD5", "Hashes", Within),
    ("EventType", "", Ignore),
];
pub const ASIM_ACTOR: Fields = &[
    ("TargetFilePath", "TargetFilename", Same),
    ("TargetFileName", "TargetFilename", Name),
    ("ActingProcessName", "Image", Same),
    ("ActingProcessCommandLine", "CommandLine", Same),
];
pub const ASIM_DNS: Fields = &[("DnsQuery", "QueryName", Same), ("SrcProcessName", "Image", Same)];
pub const PROVIDER: Fields =
    &[("Source", "Provider_Name", Same), ("Provider", "Provider_Name", Same), ("EventData", "", Within)];

/// What the pattern for their field looks like in ours.
pub fn placed(how: How, mut p: Pattern) -> Pattern {
    let open = p.first() == Some(&Part::Any);
    if how == Name && !open {
        p.splice(0..0, [Part::Any, Part::Char('\\')]);
    }
    if how == Within {
        if !open {
            p.insert(0, Part::Any);
        }
        if p.last() != Some(&Part::Any) {
            p.push(Part::Any);
        }
    }
    p
}

/// `HKEY_LOCAL_MACHINE` is `HKLM` in our events, and a user's keys are under
/// `HKU` and the user's number.
fn short_hive(p: Pattern) -> Pattern {
    let skip = p.iter().take_while(|c| **c == Part::Any).count();
    let text: String = p[skip..].iter().map(|c| if let Part::Char(c) = c { *c } else { '*' }).collect();
    let upper = text.to_ascii_uppercase();
    for (long, short) in [
        ("HKEY_LOCAL_MACHINE", "HKLM"),
        ("HKEY_USERS", "HKU"),
        ("HKEY_CURRENT_USER", ""),
        ("HKCU", ""),
        ("HKEY_CLASSES_ROOT", ""),
        ("HKCR", ""),
    ] {
        if upper.starts_with(long) {
            let mut out = if short.is_empty() || skip > 0 { vec![Part::Any] } else { Vec::new() };
            out.extend(literal(short));
            out.extend(&p[skip + long.len()..]);
            return out;
        }
    }
    p
}

/// A test on their field as one on `field`, ours.
pub fn mapped(field: &str, how: How, op: Op) -> Result<Expr> {
    let t = |op| Expr::test(field, op);
    Ok(match (how, op) {
        (Ignore, _) => Expr::True,
        (Key, Op::Like(p)) => {
            let p = short_hive(p);
            if p.last() == Some(&Part::Any) {
                return Ok(t(Op::Like(p)));
            }
            let mut below = p.clone();
            below.extend([Part::Char('\\'), Part::Any]);
            Expr::or(vec![t(Op::Like(p)), t(Op::Like(below))])
        }
        (Data, Op::Like(p)) => {
            let text: Option<String> =
                p.iter().map(|c| if let Part::Char(c) = c { Some(*c) } else { None }).collect();
            let number = text.and_then(|t| match t.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok(),
                None => t.parse().ok(),
            });
            let mut all = vec![t(Op::Like(p))];
            if let Some(n) = number {
                let (high, low) = (n >> 32, n & 0xffff_ffff);
                all.push(t(Op::Like(literal(&format!("DWORD (0x{n:08x})")))));
                all.push(t(Op::Like(literal(&format!("QWORD (0x{high:08x}-0x{low:08x})")))));
            }
            Expr::or(all)
        }
        (Same | Name | Within, Op::Like(p)) => t(Op::Like(placed(how, p))),
        (Same, op) => t(op),
        (_, op @ (Op::Exists(_) | Op::Empty)) => t(op),
        (Name, Op::Regex(re)) => t(Op::Regex(match re.strip_prefix('^') {
            Some(rest) => format!(r"(?:^|\\){rest}"),
            None => re,
        })),
        (Data | Within | Key, Op::Regex(re)) if unanchored(&re) => t(Op::Regex(re)),
        _ => return Err("compares a field in a way ours does not allow".into()),
    })
}

/// Whether a pattern may match in the middle of a longer text. Whole words may.
fn unanchored(re: &str) -> bool {
    let rest = re.replace(super::kql::WORD_START, "").replace(super::kql::WORD_END, "");
    !rest.contains(['^', '$'])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn like(p: &str) -> Op {
        Op::Like(p.chars().map(|c| if c == '*' { Part::Any } else { Part::Char(c) }).collect())
    }

    #[test]
    fn fields_take_our_form() {
        let t = |field: &str, p: &str| Expr::test(field, like(p));
        assert_eq!(mapped("Image", Name, like("cmd.exe")).unwrap(), t("Image", r"*\cmd.exe"));
        assert_eq!(mapped("Image", Name, like("*cmd.exe")).unwrap(), t("Image", "*cmd.exe"));
        let key = mapped("TargetObject", Key, like(r"HKEY_LOCAL_MACHINE\A\B")).unwrap();
        assert_eq!(key, Expr::Or(vec![t("TargetObject", r"HKLM\A\B"), t("TargetObject", r"HKLM\A\B\*")]));
        let user = mapped("TargetObject", Key, like(r"HKEY_CURRENT_USER\A*")).unwrap();
        assert_eq!(user, t("TargetObject", r"*\A*"));
        let Expr::Or(data) = mapped("Details", Data, like("0x00000001")).unwrap() else { panic!() };
        assert_eq!(data[1], t("Details", "DWORD (0x00000001)"));
    }
}
