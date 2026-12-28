//! One file that installs, updates and removes the sensor. It holds `edr.exe`
//! and the rules, and does everything through the commands of `edr.exe`.

use anyhow::{bail, ensure, Context, Result};
use edr::report::Membership;
use edr::service;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

static PAYLOAD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload.tar.gz"));

const ABOUT: &str = "\
PIDboss setup, version 0.1.0-alpha.1

PIDboss watches this PC and warns. It acts only when someone orders it in
the portal. This is an alpha, not a replacement for your antivirus: leave
that switched on.";

const USAGE: &str = "\
Usage: PIDboss-Setup [--code <code>] [--uninstall] [--no-guard] [--skip-test]

Without options it asks. Otherwise it asks nothing:
  --code <code>  join the server with this code from the portal, and install.
                 Not needed on a PC that has joined, where PIDboss is updated
  --uninstall    remove PIDboss
  --no-guard     leave out the guard that keeps the sensor running
  --skip-test    install even if the sensor does not see everything here";

const NO_CODE: &str = "\
This PC has not joined a server yet. PIDboss needs one: the server keeps the
alerts and shows them in its portal. It can run on this PC, too. How to set it
up: https://github.com/karuppan-sec/pidboss/blob/main/INSTALL.md

In the portal, choose Machines, then Add a machine, and copy the code.";

#[derive(Debug, Default, PartialEq)]
struct Options {
    code: Option<String>,
    uninstall: bool,
    no_guard: bool,
    skip_test: bool,
    help: bool,
}

impl Options {
    fn read(args: impl Iterator<Item = String>) -> Result<Options> {
        let mut options = Options::default();
        let mut args = args;
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--code" => options.code = Some(joining_code(&args.next().context("--code needs the code")?)?),
                "--uninstall" => options.uninstall = true,
                "--no-guard" => options.no_guard = true,
                "--skip-test" => options.skip_test = true,
                "-h" | "--help" | "/?" => options.help = true,
                other => bail!("unknown option {other}\n\n{USAGE}"),
            }
        }
        Ok(options)
    }
}

/// The code in what someone pasted, which may be the whole command from the
/// portal, or broken into lines by a chat program.
fn joining_code(pasted: &str) -> Result<String> {
    let rest = pasted.split_once("enroll ").map_or(pasted, |(_, code)| code);
    let code: String = rest.chars().filter(|c| !c.is_whitespace() && *c != '"').collect();
    let fits = code.len() > 100 && code.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ensure!(fits, "this is not a complete code from the portal");
    Ok(code)
}

/// The unpacked files. They go away with this.
struct Unpacked(PathBuf);

impl Unpacked {
    fn new() -> Result<Unpacked> {
        ensure!(!PAYLOAD.is_empty(), "this installer was built without its contents; scripts/make-release.py adds them");
        // Only administrators can write below this folder, so nobody can swap
        // a file before we run it with full rights.
        let base = std::env::var_os("ProgramFiles").context("Windows does not say where its programs are")?;
        let folder = Path::new(&base).join(format!("PIDboss-setup-{}", std::process::id()));
        std::fs::create_dir(&folder)
            .with_context(|| format!("creating {}; this needs an administrator", folder.display()))?;
        let unpacked = Unpacked(folder);
        let packed = flate2::read::GzDecoder::new(PAYLOAD);
        tar::Archive::new(packed).unpack(&unpacked.0).context("unpacking; is the disk full, or did antivirus object?")?;
        Ok(unpacked)
    }

    /// Runs one command of the new sensor, with its messages on this screen.
    fn edr(&self, words: &[&str]) -> Result<()> {
        let status = Command::new(self.0.join("edr.exe")).args(words).current_dir(&self.0).status();
        let status = status.context("starting edr.exe; did antivirus remove it?")?;
        ensure!(status.success(), "edr {} did not work, see above", words[0]);
        Ok(())
    }
}

impl Drop for Unpacked {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {
            eprintln!("Some files are left in {}. You can delete them.", self.0.display());
        }
    }
}

fn ask(question: &str) -> Result<String> {
    print!("{question}");
    io::stdout().flush()?;
    let mut line = String::new();
    ensure!(io::stdin().read_line(&mut line)? > 0, "nobody answers");
    Ok(line.trim().to_string())
}

fn ask_code() -> Result<String> {
    println!("\n{NO_CODE}\n");
    loop {
        match joining_code(&ask("Paste the code here and press Enter: ")?) {
            Ok(code) => return Ok(code),
            Err(e) => println!("Sorry, {e}."),
        }
    }
}

fn install(options: &Options, update: bool, ask: bool) -> Result<()> {
    let joined = Membership::default_path().exists();
    let code = match &options.code {
        Some(code) => Some(code.clone()),
        None if joined => None,
        None if ask => Some(ask_code()?),
        None => bail!("this PC has not joined a server yet, so --code is needed"),
    };
    println!("\nUnpacking. Your antivirus reads every rule, so this can take a few minutes.");
    let new = Unpacked::new()?;
    // Only one can watch at a time, and an installed sensor does.
    if !update && !options.skip_test {
        println!("\nChecking that the sensor sees everything on this PC:");
        new.edr(&["self-test"]).context(
            "nothing was installed. Please report this, with the lines above and your Windows version: \
             https://github.com/karuppan-sec/pidboss/issues",
        )?;
    }
    if let Some(code) = code {
        println!("\nJoining the server:");
        new.edr(&["enroll", &code]).context("the server could not be joined, so nothing was installed")?;
    }
    println!("\nInstalling. This, too, can take a few minutes:");
    let mut words = vec!["install"];
    if !update {
        // The driver is no part of this. It is just for fun.
        words.extend(["--mode", "user"]);
    }
    if options.no_guard {
        words.push("--no-guard");
    }
    new.edr(&words)?;
    println!("\nDone. PIDboss watches this PC now, and starts with Windows.");
    println!("The portal shows this PC under Machines within a minute. To remove PIDboss, run this setup again.");
    Ok(())
}

fn uninstall() -> Result<()> {
    ensure!(service::installed(), "PIDboss is not installed here");
    println!("\nUnpacking.");
    let new = Unpacked::new()?;
    new.edr(&["uninstall"])?;
    let data = Membership::default_path();
    println!(
        "Logs, quarantined files and the key for the server are still in {}. Delete the folder if you do not need them.",
        data.parent().unwrap_or(&data).display()
    );
    Ok(())
}

fn run(options: &Options, asks: bool) -> Result<()> {
    if options.help {
        println!("{USAGE}");
        return Ok(());
    }
    println!("{ABOUT}");
    let update = service::installed();
    if !asks {
        return if options.uninstall { uninstall() } else { install(options, update, false) };
    }
    if !update {
        return install(options, false, true);
    }
    println!(
        "\nPIDboss is installed here. Before you go on, open Machines in the portal and choose\n\
         \"Allow stopping\" for this PC.\n\n  1  Update it\n  2  Remove it\n  3  Change nothing\n"
    );
    loop {
        match ask("Type 1, 2 or 3: ")?.as_str() {
            "1" => return install(options, true, true),
            "2" => return uninstall(),
            "3" => return Ok(()),
            _ => {}
        }
    }
}

fn main() {
    let asks = std::env::args().len() == 1 && io::stdin().is_terminal();
    let result = Options::read(std::env::args().skip(1)).and_then(|options| run(&options, asks));
    if let Err(e) = &result {
        eprintln!("\nPROBLEM: {e:#}");
    }
    if asks {
        // Started with a double click, the window closes with the program.
        ask("\nPress Enter to close this window. ").ok();
    }
    std::process::exit(i32::from(result.is_err()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_code_in_what_was_pasted() {
        let code = "aB3-_".repeat(60);
        let broken = format!("{}\r\n  {}\n", &code[..80], &code[80..]);
        for pasted in [code.clone(), format!("  .\\edr.exe enroll {code} "), broken, format!("\"{code}\"")] {
            assert_eq!(joining_code(&pasted).unwrap(), code, "{pasted}");
        }
        for wrong in ["", "hello", &code[..90], &format!("{code}&calc")] {
            assert!(joining_code(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn reads_options() {
        let read = |words: &[&str]| Options::read(words.iter().map(|w| w.to_string()));
        assert_eq!(read(&[]).unwrap(), Options::default());
        let code = "a".repeat(200);
        let options = read(&["--code", &code, "--no-guard"]).unwrap();
        assert_eq!(options, Options { code: Some(code), no_guard: true, ..Options::default() });
        assert!(read(&["--code"]).is_err() && read(&["--code", "short"]).is_err() && read(&["--unistall"]).is_err());
    }
}
