//! Whether our services may be stopped just now. Only the server decides that,
//! after a click in the portal: whoever has taken over this PC can change
//! anything on it, but cannot speak for the server.

use crate::report::{client, Membership};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::sync::mpsc::{channel, Sender};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Permit {
    Locked,
    Until(Instant),
    /// There is no guard here, or the server could never allow stopping: it is
    /// too old for that, or does not know this PC any more.
    Always,
}

impl Permit {
    pub fn may_stop(self) -> bool {
        match self {
            Permit::Locked => false,
            Permit::Until(end) => Instant::now() < end,
            Permit::Always => true,
        }
    }
}

static NOW: Mutex<Permit> = Mutex::new(Permit::Locked);
static NEWS: Mutex<Option<Sender<()>>> = Mutex::new(None);
/// Until the server has answered once, it is asked this often.
const RETRY: Duration = Duration::from_secs(20);
const LONG: Duration = Duration::from_secs(24 * 60 * 60);

pub fn now() -> Permit {
    *NOW.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn set(permit: Permit) {
    *NOW.lock().unwrap_or_else(|e| e.into_inner()) = permit;
}

/// Asks the server, which must prove who it is with its certificate.
pub fn ask(member: &Membership, patience: Duration) -> Result<Permit> {
    let http = client(&member.certificate)?;
    let url = format!("https://{}/v1/guard", member.address);
    let request = http.get(&url).config().timeout_global(Some(patience)).build();
    let request = request.header("Authorization", format!("Bearer {}", member.key));
    let response = request.call().with_context(|| format!("reaching {url}"))?;
    let status = response.status().as_u16();
    let answer: Value = response.into_body().read_json().unwrap_or_default();
    understand(status, &answer)
}

fn understand(status: u16, answer: &Value) -> Result<Permit> {
    match (status, answer["open_ms"].as_u64()) {
        (200, Some(0)) => Ok(Permit::Locked),
        (200, Some(ms)) => Ok(Permit::Until(Instant::now() + Duration::from_millis(ms).min(LONG))),
        (401 | 404, _) => Ok(Permit::Always),
        _ => bail!("the server gave no useful answer ({status})"),
    }
}

/// Has the server asked again soon. Costs nobody anything, so anyone may.
pub fn news() {
    if let Some(sender) = &*NEWS.lock().unwrap_or_else(|e| e.into_inner()) {
        sender.send(()).ok();
    }
}

/// Keeps up with the server, in the background. `changed` hears each answer.
pub fn follow(member: Membership, changed: impl Fn(Permit) + Send + 'static) {
    let (sender, inbox) = channel();
    *NEWS.lock().unwrap_or_else(|e| e.into_inner()) = Some(sender);
    std::thread::spawn(move || {
        let mut answered = false;
        let mut complained = false;
        loop {
            match ask(&member, Duration::from_secs(10)) {
                Ok(permit) => {
                    answered = true;
                    if permit == Permit::Always {
                        eprintln!("warning: the server cannot say whether PIDboss may be stopped, so anyone with administrator rights may");
                    }
                    set(permit);
                }
                Err(e) if !complained && !answered => {
                    complained = true;
                    eprintln!("warning: it is not known yet whether PIDboss may be stopped: {e:#}");
                }
                Err(_) => {}
            }
            changed(now());
            let wait = match now() {
                Permit::Until(end) => end.saturating_duration_since(Instant::now()),
                _ if answered => LONG,
                _ => RETRY,
            };
            inbox.recv_timeout(wait).ok();
            // One question answers all who asked meanwhile, and nobody can make
            // us ask without pause.
            std::thread::sleep(Duration::from_millis(200));
            while inbox.try_recv().is_ok() {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_clear_answer_opens() {
        assert_eq!(understand(200, &json!({ "open_ms": 0 })).unwrap(), Permit::Locked);
        assert!(understand(200, &json!({ "open_ms": 60_000 })).unwrap().may_stop());
        assert!(!Permit::Until(Instant::now()).may_stop(), "it ends by itself");
        // Nobody could ever open it, so it must not be locked.
        assert_eq!(understand(404, &Value::Null).unwrap(), Permit::Always);
        assert_eq!(understand(401, &json!({ "error": "x" })).unwrap(), Permit::Always);
        for unclear in [(500, Value::Null), (200, Value::Null), (200, json!({ "open_ms": "1" })), (302, Value::Null)] {
            assert!(understand(unclear.0, &unclear.1).is_err(), "{unclear:?}");
        }
    }
}
