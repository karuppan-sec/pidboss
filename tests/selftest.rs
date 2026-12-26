//! The self-test as a whole needs an administrator. Its helper does not, and
//! neither do the checks that rely on Windows' event logs.
#![cfg(windows)]

use edr::live::logs::Logs;
use edr::live::selftest::{helper_arguments, CHECKS};
use edr::{live, winlog};
use std::process::Command;
use std::time::Duration;

#[test]
fn helper_does_what_the_checks_look_for() {
    let mut open: Vec<_> = CHECKS.iter().filter(|(_, category, _)| !live::supplies(category)).collect();
    assert_eq!(open.len(), 2);
    let needs = |service: &str| open.iter().any(|(_, category, _)| winlog::feeds(service, category));
    let logs = Logs::start(needs, live::supplies).unwrap();

    let helper = Command::new(env!("CARGO_BIN_EXE_edr")).args(helper_arguments()).output().unwrap();
    assert!(helper.status.success(), "{}", String::from_utf8_lossy(&helper.stderr));

    while !open.is_empty() {
        let next = logs.records.recv_timeout(Duration::from_secs(20));
        let (_, event) = next.unwrap_or_else(|_| panic!("never seen: {:?}", open.iter().map(|c| c.0).collect::<Vec<_>>()));
        open.retain(|(_, category, test)| event.category != *category || !test(&event));
    }
    logs.stop();
}
