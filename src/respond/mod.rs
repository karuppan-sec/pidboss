//! What an analyst can do to this machine from the portal: stop a program,
//! quarantine a file, cut the machine off the network, and undo the last two.
//!
//! Nothing here decides by itself. Each order is one click in the portal, and
//! each checks its target again on this machine, because by the time it arrives
//! the process may have ended or the file may have been replaced.

pub mod isolate;
pub mod quarantine;
pub mod stop;

use crate::report::{client, get, post, Membership};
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
    Ok(match order.kind.as_str() {
        "stop" => {
            let pid = order.target["pid"].as_u64().and_then(|p| u32::try_from(p).ok()).context("no process ID")?;
            let seen = order.target["seen"].as_u64().context("no time")?;
            let stopped = stop::stop(pid, text("image")?, seen, order.target["children"] == true)?;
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
        "release" => {
            isolate::release()?;
            json!({ "ok": true, "text": "Back on the network.", "isolated": false })
        }
        other => bail!("this sensor does not know how to \"{other}\"; update it"),
    })
}

/// Where quarantined files are kept. Only administrators can open it.
fn folder() -> PathBuf {
    let base = Membership::default_path();
    base.parent().map(|p| p.join("quarantine")).unwrap_or_default()
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
