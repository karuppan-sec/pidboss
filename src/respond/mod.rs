//! What an analyst can do to this machine from the portal: stop or freeze a
//! program, quarantine a file, keep a program from starting, cut the machine
//! off the network, undo all but the first, and look around with commands.
//!
//! Nothing here decides by itself. Each order is one click in the portal, and
//! each checks its target again on this machine, because by the time it arrives
//! the process may have ended or the file may have been replaced.

pub mod isolate;
pub mod kernel;
pub mod quarantine;
pub mod remote;
pub mod stop;

use crate::guard;
use crate::report::{client, get, post, Membership};
use crate::service::{self, Part};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const PAUSE: Duration = Duration::from_secs(5);
const MAX_PAUSE: Duration = Duration::from_secs(60);
/// If the server cannot be told by then, isolation is undone: it must never
/// cut off the only way to end it.
const CONFIRM: Duration = Duration::from_secs(120);
/// How often the filters of an isolation are checked. Without an isolation,
/// that is one look for a file.
const GUARD: Duration = Duration::from_secs(2);
/// Answers kept in case the server missed them and asks again.
const REMEMBERED: usize = 50;

#[derive(Debug, Clone, Deserialize)]
pub struct Order {
    pub id: i64,
    pub kind: String,
    #[serde(default)]
    pub target: Value,
}

#[derive(Deserialize)]
struct Orders {
    #[serde(default)]
    actions: Vec<Order>,
}

/// Waits for orders in the background, for as long as this program runs.
pub fn start(member: Membership) {
    if let Err(e) = kernel::begin() {
        eprintln!("warning: kernel mode does not work, so this PC runs in user mode: {e:#}");
    }
    let server = member.address.clone();
    std::thread::spawn(move || loop {
        match isolate::guard(&server) {
            Ok(true) => eprintln!("warning: {} someone removed the isolation; it is back in force", jiff::Zoned::now()),
            Ok(false) => {}
            Err(e) => eprintln!("warning: the isolation could not be checked: {e:#}"),
        }
        std::thread::sleep(GUARD);
    });
    std::thread::spawn(move || {
        if let Err(e) = work(&member) {
            eprintln!("warning: this PC cannot take orders from the portal: {e:#}");
        }
    });
}

fn work(member: &Membership) -> Result<()> {
    let http = client(&member.certificate)?;
    // The server answers as soon as there is an order, or after a while.
    let ask = format!("https://{}/v1/actions", member.address);
    let mut done: VecDeque<(i64, Value)> = VecDeque::new();
    let mut pause = PAUSE;
    loop {
        let orders: Orders = match get(&http, &ask, &member.key) {
            Ok(orders) => orders,
            // Trouble with the server is reported where alerts are sent.
            Err(_) => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(MAX_PAUSE);
                continue;
            }
        };
        pause = PAUSE;
        for order in orders.actions {
            // These may take a minute, and an order to isolate must not wait
            // for them. The server never gives the same one out twice.
            if order.kind == "command" {
                let (http, url, key) = (http.clone(), format!("{ask}/{}", order.id), member.key.clone());
                std::thread::spawn(move || {
                    let line = order.target["line"].as_str().unwrap_or("");
                    eprintln!("{} portal typed: {line}", jiff::Zoned::now());
                    let answer = remote::carry_out(line)
                        .unwrap_or_else(|e| json!({ "ok": false, "text": format!("{e:#}") }));
                    deliver(|| post(&http, &url, Some(&key), &answer).is_ok());
                });
                continue;
            }
            let known = done.iter().find(|(id, _)| *id == order.id).map(|(_, answer)| answer.clone());
            let answer = known.unwrap_or_else(|| {
                let answer = match carry_out(&order, &member.address) {
                    Ok(answer) => answer,
                    Err(e) => json!({ "ok": false, "text": format!("{e:#}") }),
                };
                let text = answer["text"].as_str().unwrap_or("");
                eprintln!("{} portal asked: {} {} - {text}", jiff::Zoned::now(), order.kind, order.target);
                answer
            });
            let url = format!("{ask}/{}", order.id);
            let arrived = deliver(|| post(&http, &url, Some(&member.key), &answer).is_ok());
            let answer = if !arrived && order.kind == "isolate" && answer["ok"] == true {
                let undone = isolate::release();
                eprintln!("warning: isolated from the server too, so isolation was undone: {undone:?}");
                json!({ "ok": false, "text": "Undone: the server could not be reached once this PC was isolated." })
            } else {
                answer
            };
            done.retain(|(id, _)| *id != order.id);
            done.push_back((order.id, answer));
            if done.len() > REMEMBERED {
                done.pop_front();
            }
        }
    }
}

fn deliver(mut send: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    loop {
        if send() {
            return true;
        }
        if start.elapsed() > CONFIRM {
            return false;
        }
        std::thread::sleep(PAUSE);
    }
}

fn carry_out(order: &Order, server: &str) -> Result<Value> {
    let text = |name: &str| order.target[name].as_str().with_context(|| format!("the order lacks \"{name}\""));
    let process = || -> Result<(u32, u64, bool)> {
        let pid = order.target["pid"].as_u64().and_then(|p| u32::try_from(p).ok()).context("no process ID")?;
        Ok((pid, order.target["seen"].as_u64().context("no time")?, order.target["children"] == true))
    };
    Ok(match order.kind.as_str() {
        "freeze" => {
            let (pid, seen, children) = process()?;
            let frozen = stop::freeze(pid, text("image")?, seen, children)?;
            let what = match frozen.len() {
                1 => "Frozen.".to_string(),
                n => format!("Frozen, with {} more that it had started.", n - 1),
            };
            json!({ "ok": true, "text": what, "frozen": frozen })
        }
        "thaw" => {
            let frozen: Vec<stop::Frozen> = serde_json::from_value(order.target["processes"].clone())?;
            stop::thaw(&frozen)?;
            json!({ "ok": true, "text": "It goes on." })
        }
        "block" => {
            let item = kernel::block(text("path")?)?;
            json!({ "ok": true, "text": "Blocked. It cannot start any more, whatever its name.", "item": item })
        }
        "unblock" => {
            let item = kernel::unblock(text("sha256")?)?;
            json!({ "ok": true, "text": "It may start again.", "item": item })
        }
        "stop" => {
            let (pid, seen, children) = process()?;
            let stopped = stop::stop(pid, text("image")?, seen, children)?;
            let what = match stopped.len() {
                1 => "Stopped.".to_string(),
                n => format!("Stopped, with {} more that it had started.", n - 1),
            };
            json!({ "ok": true, "text": what, "stopped": stopped })
        }
        "quarantine" => {
            let item = quarantine::take(text("path")?, &folder())?;
            json!({ "ok": true, "text": "Moved to quarantine.", "item": item })
        }
        "restore" => {
            let item = quarantine::restore(text("item")?, &folder())?;
            json!({ "ok": true, "text": "Put back where it was.", "item": item })
        }
        "fingerprint" => {
            let item = quarantine::fingerprint(text("path")?)?;
            json!({ "ok": true, "text": "Read.", "item": item })
        }
        "isolate" => {
            isolate::isolate(server)?;
            json!({ "ok": true, "text": "Isolated. Only the connection to this server is left.", "isolated": true })
        }
        // Only a sign to ask the server. What it answers counts, not this order.
        "unlock" | "lock" => {
            let open = order.kind == "unlock";
            guard::permit::news();
            service::control(Part::Guard, guard::NEWS).ok();
            let give_up = Instant::now() + Duration::from_secs(10);
            while guard::may_stop() != open {
                if Instant::now() > give_up {
                    bail!("The sensor did not hear that from the server.");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            json!({ "ok": true, "text": if open { "PIDboss can be stopped now." } else { "PIDboss cannot be stopped any more." } })
        }
        "release" => {
            isolate::release()?;
            json!({ "ok": true, "text": "Back on the network.", "isolated": false })
        }
        other => bail!("this sensor does not know how to \"{other}\"; update it"),
    })
}

/// Where the sensor keeps what it must not forget. Only administrators can
/// open it.
fn home() -> PathBuf {
    Membership::default_path().parent().map(PathBuf::from).unwrap_or_default()
}

/// Where quarantined files are kept.
fn folder() -> PathBuf {
    home().join("quarantine")
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
