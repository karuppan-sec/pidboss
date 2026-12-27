//! What the portal may ask of a machine, as far as the server and the sensor
//! must agree on it. The server refuses mistakes at once; the sensor checks
//! everything again.

use anyhow::{bail, ensure, Result};

const MAX_PATH: usize = 2_000;
const MAX_SCRIPT: usize = 4_000;

/// `C:\folder\file`, and nothing that Windows would read differently.
pub fn is_plain_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3
        && path.len() <= MAX_PATH
        && b[0].is_ascii_alphabetic()
        && &b[1..3] == b":\\"
        && !path[2..].contains([':', '/', '*', '?', '"', '<', '>', '|'])
        && !path.chars().any(char::is_control)
        && !path.split('\\').any(|part| part == ".." || part == ".")
}

/// One line that someone typed for a machine. All but the last only look.
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Help,
    /// Those with this text in their line, or all.
    Processes(String),
    Folder(String),
    Show(String),
    Hash(String),
    Connections(String),
    Services(String),
    Tasks(String),
    Registry(String),
    Names(String),
    Addresses,
    /// Any PowerShell. Works only where the machine's administrator allowed it.
    Run(String),
}

pub const HELP: &str = "\
ps [text]         Running programs, with the one that started each
ls <folder>       What is in a folder
cat <file>        The beginning of a file, as text
hash <file>       SHA-256, size and dates of a file
netstat [text]    Open connections and who holds them
services [text]   Services of Windows
tasks [text]      Scheduled tasks
reg <key>         A key of the registry, such as HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
dns [text]        Names that this PC looked up lately
ip                Network addresses
run <PowerShell>  Any PowerShell command, with full rights. Only if it was allowed
                  on that machine, with \"edr remote allow\"";

impl Command {
    pub fn parse(line: &str) -> Result<Command> {
        let line = line.trim();
        let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        // A path may come in quotation marks, as one copies it from Windows.
        let rest = rest.trim();
        let plain = rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')).unwrap_or(rest);
        let path = |what: &str| -> Result<String> {
            // "C:" alone would be the folder that a program happens to be in.
            let whole = if plain.len() == 2 { format!("{plain}\\") } else { plain.to_string() };
            let root = whole.len() == 3 && whole.as_bytes()[0].is_ascii_alphabetic() && whole.ends_with(":\\");
            ensure!(root || is_plain_path(&whole), "Give the full path of a {what}, such as C:\\Users\\Public.");
            Ok(whole)
        };
        ensure!(!line.chars().any(|c| c.is_control() && c != '\t'), "One line at a time.");
        ensure!(word.eq_ignore_ascii_case("run") || rest.len() <= MAX_PATH, "That is too long.");
        let text = || plain.to_string();
        Ok(match word.to_lowercase().as_str() {
            "help" | "?" => Command::Help,
            "ps" => Command::Processes(text()),
            "ls" | "dir" => Command::Folder(path("folder")?),
            "cat" | "type" => Command::Show(path("file")?),
            "hash" => Command::Hash(path("file")?),
            "netstat" => Command::Connections(text()),
            "services" => Command::Services(text()),
            "tasks" => Command::Tasks(text()),
            "reg" => {
                let (root, below) = plain.split_once('\\').unwrap_or((plain, ""));
                let known = ["HKLM", "HKCU", "HKU", "HKCR", "HKCC"].iter().any(|k| root.eq_ignore_ascii_case(k));
                ensure!(known, "A key starts with HKLM, HKU or HKCR, such as HKLM\\Software.");
                ensure!(!below.contains('"'), "A key has no quotation marks.");
                Command::Registry(plain.trim_end_matches('\\').to_string())
            }
            "dns" => Command::Names(text()),
            "ip" => Command::Addresses,
            "run" => {
                ensure!(!rest.is_empty(), "What should it run?");
                ensure!(rest.len() <= MAX_SCRIPT, "That is too long.");
                Command::Run(rest.to_string())
            }
            "" => bail!("Type a command. \"help\" lists them."),
            other => bail!("There is no command \"{other}\". \"help\" lists them."),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_paths_pass() {
        for good in [r"C:\a.exe", r"d:\Users\Ann Lee\x y.dll"] {
            assert!(is_plain_path(good), "{good}");
        }
        for bad in [r"C:\", "a.exe", r"\\server\a", r"\\?\C:\a", r"C:\a\..\b", r"C:\a:b", "C:/a/b", "C:\\a\nb", r"C:\*.exe"] {
            assert!(!is_plain_path(bad), "{bad}");
        }
    }

    #[test]
    fn commands_are_understood() {
        let ok = |line: &str| Command::parse(line).unwrap();
        assert_eq!(ok("  ps "), Command::Processes("".into()));
        assert_eq!(ok("PS chrome"), Command::Processes("chrome".into()));
        assert_eq!(ok(r#"ls "C:\Program Files""#), Command::Folder(r"C:\Program Files".into()));
        assert_eq!(ok("ls c:"), Command::Folder(r"c:\".into()));
        assert_eq!(ok(r"reg hklm\Software\"), Command::Registry(r"hklm\Software".into()));
        assert_eq!(ok(r#"run Get-Item "C:\a b" | fl"#), Command::Run(r#"Get-Item "C:\a b" | fl"#.into()));
    }

    #[test]
    fn mistakes_are_refused() {
        for bad in [
            "", "format c:", "ls", "ls ..", r"cat \\server\share\a", r"cat C:\a\..\b", r"cat \\.\PhysicalDrive0", "run",
            "reg", r"reg /s HKLM\x", "reg \\\\other\\HKLM", "ps a\nb", r#"reg HKLM\a" /s "b"#,
        ] {
            assert!(Command::parse(bad).is_err(), "{bad:?}");
        }
    }
}
