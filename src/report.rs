//! Sends alerts to the central server, and fetches what it decides about rules.

use crate::engine::Alert;
use crate::policy::{Bundle, Policy};
use crate::sigma::RuleSet;
use crate::story::Story;
use anyhow::{bail, Context, Result};
use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, VecDeque};
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};
use ureq::tls::{Certificate, RootCerts, TlsConfig};

/// Alerts travel together when they come in quick succession.
const GATHER: Duration = Duration::from_secs(1);
const HEARTBEAT: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(60);
const MAX_BATCH: usize = 200;
/// The server refuses reports over 4 MB. One that is refused would be repeated
/// and hold up all others, so attackers must not be able to cause it with long
/// command lines.
const MAX_BATCH_BYTES: usize = 1024 * 1024;
const MAX_TEXT: usize = 8_000;
/// Process trees in one report, and those waiting. Only the newest state of
/// each tree is of interest.
const MAX_STORIES: usize = 4;
const MAX_WAITING_STORIES: usize = 100;
const MAX_STORY_BYTES: usize = 512 * 1024;
/// Alerts kept while the server cannot be reached.
const MAX_WAITING: usize = 10_000;
const MAX_WAITING_BYTES: usize = 50 * 1024 * 1024;
/// Thousands of rules take a few megabytes.
const MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
/// The service must stop within 40 seconds.
const DOWNLOAD: Duration = Duration::from_secs(30);
/// How long to keep trying when the agent stops.
const FAREWELL: Duration = Duration::from_secs(5);

/// What the portal's "Add a machine" gives out.
#[derive(Deserialize)]
struct Code {
    address: String,
    certificate: String,
    token: String,
}

/// Where to report and how to prove who we are.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Membership {
    pub address: String,
    pub(crate) certificate: String,
    pub(crate) key: String,
}

impl Membership {
    /// The file `edr enroll` writes.
    pub fn default_path() -> PathBuf {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(base).join("edr").join("agent.json")
    }

    pub fn load(path: &Path) -> Result<Membership> {
        let text = std::fs::read_to_string(path).with_context(|| format!("opening {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("reading {}", path.display()))
    }

    /// Joins the server that gave out `code`.
    pub fn enroll(code: &str, name: &str) -> Result<Membership> {
        let code: Code = BASE64_URL_SAFE_NO_PAD
            .decode(code.trim())
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .context("this is not a complete code from the portal")?;
        let http = client(&code.certificate)?;
        let body = json!({ "token": code.token, "name": name });
        let answer = post(&http, &format!("https://{}/v1/enroll", code.address), None, &body)?;
        let key = answer["key"].as_str().context("the server gave no key")?.to_string();
        Ok(Membership { address: code.address, certificate: code.certificate, key })
    }
}

/// Accepts exactly one server: the one whose certificate we were given.
pub(crate) fn client(certificate: &str) -> Result<ureq::Agent> {
    let der = BASE64_URL_SAFE_NO_PAD.decode(certificate).context("damaged certificate")?;
    let root = Certificate::from_der(&der).to_owned();
    let tls = TlsConfig::builder().root_certs(RootCerts::from(vec![root])).build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build();
    Ok(config.into())
}

pub(crate) fn post(http: &ureq::Agent, url: &str, key: Option<&str>, body: &Value) -> Result<Value> {
    let mut request = http.post(url);
    if let Some(key) = key {
        request = request.header("Authorization", format!("Bearer {key}"));
    }
    let response = request.send_json(body).with_context(|| format!("reaching {url}"))?;
    let (success, status) = (response.status().is_success(), response.status());
    let answer: Value = response.into_body().read_json().unwrap_or_default();
    if !success {
        let reason = answer["error"].as_str().unwrap_or("no reason given");
        bail!("the server refused ({status}): {reason}");
    }
    Ok(answer)
}

pub(crate) fn get<T: DeserializeOwned>(http: &ureq::Agent, url: &str, key: &str) -> Result<T> {
    // The rules take a while over a slow line. Stopping waits for this, too.
    let request = http.get(url).config().timeout_global(Some(DOWNLOAD)).build();
    let request = request.header("Authorization", format!("Bearer {key}"));
    let mut response = request.call().with_context(|| format!("reaching {url}"))?;
    if !response.status().is_success() {
        bail!("the server refused ({})", response.status());
    }
    let body = response.body_mut().with_config().limit(MAX_BUNDLE_BYTES);
    body.read_json().with_context(|| format!("reading the answer of {url}"))
}

/// New orders from the server.
pub struct Update {
    pub policy: Policy,
    /// Missing if the rules stay the same. The texts say which were unusable.
    pub rules: Option<(RuleSet, Vec<String>)>,
}

/// Keeps up with the server's decisions about rules. A copy on disk serves
/// when the server cannot be reached at the next start.
struct Follower {
    folder: PathBuf,
    policy: Policy,
    updates: Sender<Update>,
}

impl Follower {
    fn follow(&mut self, version: &str, get: impl Fetch) -> Result<()> {
        if version == self.policy.version {
            return Ok(());
        }
        let policy: Policy = get.policy()?;
        let rules = if policy.bundle == self.policy.bundle {
            None
        } else {
            let bundle = get.rules()?;
            // Someone changed the rules between the two answers. Next time.
            if bundle.bundle != policy.bundle {
                return Ok(());
            }
            let compiled = bundle.compile();
            // Better old rules than none.
            if compiled.0.rules().is_empty() {
                bail!("the server sent no usable rules");
            }
            if let Err(e) = save(&self.folder.join("rules.json"), &bundle) {
                eprintln!("warning: the rules are not kept for the next start: {e:#}");
            }
            Some(compiled)
        };
        if let Err(e) = save(&self.folder.join("policy.json"), &policy) {
            eprintln!("warning: rule settings are not kept for the next start: {e:#}");
        }
        self.policy = policy.clone();
        self.updates.send(Update { policy, rules }).ok();
        Ok(())
    }
}

trait Fetch {
    fn policy(&self) -> Result<Policy>;
    fn rules(&self) -> Result<Bundle>;
}

/// Asks the server, as the machine with this key.
struct FromServer<'a> {
    http: &'a ureq::Agent,
    member: &'a Membership,
}

impl Fetch for FromServer<'_> {
    fn policy(&self) -> Result<Policy> {
        get(self.http, &format!("https://{}/v1/policy", self.member.address), &self.member.key)
    }

    fn rules(&self) -> Result<Bundle> {
        get(self.http, &format!("https://{}/v1/rules", self.member.address), &self.member.key)
    }
}

fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    // In two steps, so that a crash never leaves half a file.
    let fresh = path.with_extension("new");
    std::fs::write(&fresh, serde_json::to_vec(value)?)?;
    std::fs::rename(&fresh, path)?;
    Ok(())
}

/// What the server decided before this start, if it is still complete.
fn remembered(folder: &Path) -> Option<Update> {
    let read = |name: &str| std::fs::read(folder.join(name)).ok();
    let policy: Policy = serde_json::from_slice(&read("policy.json")?).ok()?;
    let bundle: Bundle = serde_json::from_slice(&read("rules.json")?).ok()?;
    let rules = bundle.compile();
    let complete = bundle.bundle == policy.bundle && !rules.0.rules().is_empty();
    complete.then_some(Update { policy, rules: Some(rules) })
}

enum Message {
    Story(Box<Story>),
    Alert(Box<Alert>),
    Status(Value),
}

/// Sends in the background, so a slow network never holds up detection.
pub struct Reporter {
    sender: Sender<Message>,
    worker: JoinHandle<usize>,
    updates: Receiver<Update>,
}

impl Reporter {
    /// With `follow`, the server also decides about rules, and what it decided
    /// earlier is kept in that folder.
    pub fn start(member: Membership, follow: Option<PathBuf>) -> Result<Reporter> {
        Reporter::start_as("sensor", member, follow)
    }

    /// The server tells the parts of PIDboss on one PC apart: that the guard
    /// is alive says nothing about the sensor.
    pub fn start_as(from: &'static str, member: Membership, follow: Option<PathBuf>) -> Result<Reporter> {
        let http = client(&member.certificate)?;
        let (sender, inbox) = channel();
        let (news, updates) = channel();
        let mut follower = follow.map(|folder| Follower { folder, policy: Policy::default(), updates: news });
        if let Some(f) = &mut follower {
            if let Some(update) = remembered(&f.folder) {
                f.policy = update.policy.clone();
                f.updates.send(update).ok();
            }
        }
        let worker = std::thread::spawn(move || {
            let url = format!("https://{}/v1/report", member.address);
            let mut line = Line { from, ..Default::default() };
            line.run(&inbox, |body| {
                let answer = post(&http, &url, Some(&member.key), body)?;
                // The report has arrived, so trouble with rules must not repeat it.
                if let (Some(f), Some(version)) = (&mut follower, answer["policy"].as_str()) {
                    if let Err(e) = f.follow(version, FromServer { http: &http, member: &member }) {
                        eprintln!("warning: the server's rules could not be fetched: {e:#}");
                    }
                }
                Ok(())
            })
        });
        Ok(Reporter { sender, worker, updates })
    }

    /// The server's newest decision about rules, once.
    pub fn update(&self) -> Option<Update> {
        self.updates.try_recv().ok()
    }

    pub fn alert(&self, alert: &Alert) {
        self.sender.send(Message::Alert(Box::new(alert.clone()))).ok();
    }

    pub fn story(&self, story: Story) {
        self.sender.send(Message::Story(Box::new(story))).ok();
    }

    pub fn status(&self, status: Value) {
        self.sender.send(Message::Status(status)).ok();
    }

    /// Sends what is left. Returns how many alerts never arrived.
    pub fn finish(self) -> usize {
        drop(self.sender);
        self.worker.join().unwrap_or(0)
    }
}

#[derive(Default)]
struct Line {
    from: &'static str,
    /// Alerts as they will be sent, with their size.
    waiting: VecDeque<(usize, Value)>,
    waiting_bytes: usize,
    stories: BTreeMap<String, Value>,
    status: Value,
    /// The batch being sent. Kept until it arrives, under one name, so the
    /// server can tell a repeat from something new.
    batch: Option<(String, Vec<Value>)>,
    batches: u64,
    lost: usize,
}

impl Line {
    fn run(&mut self, inbox: &Receiver<Message>, mut send: impl FnMut(&Value) -> Result<()>) -> usize {
        let run_id = format!(
            "{:x}-{:x}",
            SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis()),
            RandomState::new().hash_one(0)
        );
        let mut next = Instant::now();
        let mut pause = GATHER;
        let mut complained = false;
        let mut stop_at = None;
        loop {
            match inbox.recv_timeout(next.saturating_duration_since(Instant::now())) {
                Ok(message) => {
                    self.take(message);
                    let soon = Instant::now() + GATHER;
                    if !complained && !self.idle() && next > soon {
                        next = soon;
                    }
                    continue;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    let deadline = *stop_at.get_or_insert_with(|| Instant::now() + FAREWELL);
                    let nothing_left = self.idle() && self.batch.is_none();
                    if nothing_left || Instant::now() > deadline {
                        let unsent = self.batch.as_ref().map_or(0, |(_, alerts)| alerts.len());
                        return self.lost + self.waiting.len() + unsent;
                    }
                }
            }
            let report = self.next_report(&run_id);
            match send(&report) {
                Ok(()) => {
                    self.batch = None;
                    for story in report["stories"].as_array().into_iter().flatten() {
                        self.stories.remove(story["tree"].as_str().unwrap_or(""));
                    }
                    pause = GATHER;
                    if complained {
                        eprintln!("The server can be reached again.");
                        complained = false;
                    }
                    next = Instant::now() + if self.idle() { HEARTBEAT } else { Duration::ZERO };
                }
                Err(e) => {
                    if !complained {
                        eprintln!("warning: alerts are kept here for now: {e:#}");
                        complained = true;
                    }
                    if stop_at.is_some() {
                        std::thread::sleep(GATHER);
                    }
                    next = Instant::now() + pause;
                    pause = (pause * 2).min(MAX_RETRY);
                }
            }
        }
    }

    fn idle(&self) -> bool {
        self.waiting.is_empty() && self.stories.is_empty()
    }

    fn take(&mut self, message: Message) {
        match message {
            Message::Story(story) => {
                let mut told = json!(story);
                // What a process did matters less than that it ran.
                if told.to_string().len() > MAX_STORY_BYTES {
                    for node in told["nodes"].as_array_mut().into_iter().flatten() {
                        node["doings"]["latest"] = json!([]);
                    }
                }
                self.stories.insert(story.tree, told);
                while self.stories.len() > MAX_WAITING_STORIES {
                    self.stories.pop_first();
                }
            }
            Message::Status(status) => self.status = status,
            Message::Alert(alert) => {
                let mut alert = json!(alert);
                shorten(&mut alert);
                let size = alert.to_string().len();
                self.waiting.push_back((size, alert));
                self.waiting_bytes += size;
                while self.waiting.len() > MAX_WAITING || self.waiting_bytes > MAX_WAITING_BYTES {
                    self.next_waiting();
                    self.lost += 1;
                }
            }
        }
    }

    fn next_waiting(&mut self) -> Option<Value> {
        let (size, alert) = self.waiting.pop_front()?;
        self.waiting_bytes -= size;
        Some(alert)
    }

    fn next_report(&mut self, run_id: &str) -> Value {
        if self.batch.is_none() && !self.waiting.is_empty() {
            self.batches += 1;
            let (mut alerts, mut bytes) = (Vec::new(), 0);
            while let Some((size, _)) = self.waiting.front() {
                bytes += size;
                if alerts.len() == MAX_BATCH || (bytes > MAX_BATCH_BYTES && !alerts.is_empty()) {
                    break;
                }
                alerts.extend(self.next_waiting());
            }
            self.batch = Some((format!("{run_id}-{}", self.batches), alerts));
        }
        let empty = (String::new(), Vec::new());
        let (name, alerts) = self.batch.as_ref().unwrap_or(&empty);
        let stories: Vec<&Value> = self.stories.values().take(MAX_STORIES).collect();
        json!({ "from": self.from, "batch": name, "alerts": alerts, "stories": stories, "status": self.status })
    }
}

/// Cuts very long texts and says how long they were.
fn shorten(value: &mut Value) {
    match value {
        Value::String(text) => {
            if let Some((end, _)) = text.char_indices().nth(MAX_TEXT) {
                let length = text.chars().count();
                text.truncate(end);
                text.push_str(&format!("... ({length} characters)"));
            }
        }
        Value::Array(items) => items.iter_mut().for_each(shorten),
        Value::Object(fields) => fields.values_mut().for_each(shorten),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Kind;
    use crate::sigma::Level;
    use std::cell::RefCell;

    fn alert(title: &str) -> Alert {
        Alert {
            ts: 1,
            kind: Kind::Rule,
            rule_id: "r".into(),
            title: title.into(),
            level: Level::High,
            tags: vec![],
            author: None,
            pid: None,
            image: String::new(),
            command_line: String::new(),
            tree: None,
            process: None,
            lineage: vec![],
            why: vec![],
            record: vec![],
            quiet: false,
        }
    }

    #[test]
    fn unanswered_batch_is_repeated_unchanged() {
        let (sender, inbox) = channel();
        for title in ["a", "b"] {
            sender.send(Message::Alert(Box::new(alert(title)))).unwrap();
        }
        drop(sender);
        let sent = RefCell::new(Vec::new());
        let lost = Line::default().run(&inbox, |body| {
            sent.borrow_mut().push(body.clone());
            if sent.borrow().len() == 1 { bail!("no answer") } else { Ok(()) }
        });
        let sent = sent.into_inner();
        assert_eq!((lost, sent.len()), (0, 2));
        assert_eq!(sent[0]["alerts"].as_array().unwrap().len(), 2);
        assert_eq!((&sent[0]["batch"], &sent[0]["alerts"]), (&sent[1]["batch"], &sent[1]["alerts"]));
    }

    #[test]
    fn oldest_alerts_go_first_when_too_many_wait() {
        let mut line = Line::default();
        for i in 0..MAX_WAITING + 5 {
            line.take(Message::Alert(Box::new(alert(&i.to_string()))));
        }
        assert_eq!((line.lost, line.waiting.len()), (5, MAX_WAITING));
        let first = line.next_report("x");
        assert_eq!(first["alerts"][0]["title"], "5");
        assert_eq!(first["alerts"].as_array().unwrap().len(), MAX_BATCH);
        assert_eq!(line.next_report("x")["batch"], first["batch"], "until it arrives");
    }

    #[test]
    fn huge_alerts_never_make_a_report_too_large() {
        let mut line = Line::default();
        for _ in 0..MAX_BATCH {
            // Windows' longest command line, in characters that grow when sent.
            let mut huge = alert("huge");
            huge.command_line = "\u{1}".repeat(32_767);
            huge.why = vec![huge.command_line.clone(); 3];
            line.take(Message::Alert(Box::new(huge)));
        }
        let mut sent = 0;
        while sent < MAX_BATCH {
            line.batch = None;
            let report = line.next_report("x");
            assert!(report.to_string().len() < 2 * MAX_BATCH_BYTES);
            let alerts = report["alerts"].as_array().unwrap();
            assert!(alerts[0]["command_line"].as_str().unwrap().ends_with("... (32767 characters)"));
            sent += alerts.len();
        }
        assert_eq!((sent, line.lost, line.waiting_bytes), (MAX_BATCH, 0, 0));
    }

    struct Server {
        policy: Policy,
        rules: Vec<String>,
    }

    impl Fetch for &Server {
        fn policy(&self) -> Result<Policy> {
            Ok(self.policy.clone())
        }

        fn rules(&self) -> Result<Bundle> {
            let bundle = self.policy.bundle.clone();
            Ok(Bundle { bundle, rules: self.rules.clone(), harmless: vec![] })
        }
    }

    #[test]
    fn server_decides_about_rules_and_is_remembered() {
        let folder = std::env::temp_dir().join(format!("edr-follow-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (sender, updates) = channel();
        let mut f = Follower { folder: folder.clone(), policy: Policy::default(), updates: sender };
        assert!(remembered(&folder).is_none());

        let good = "{id: a, title: t, level: high, logsource: {category: x}, detection: {s: {A: 1}, condition: s}}";
        let policy = |version: &str, bundle: &str| Policy { version: version.into(), bundle: bundle.into(), ..Policy::default() };
        let one = Server { policy: policy("1", "b1"), rules: vec![good.into(), "{id: broken}".into()] };
        f.follow("1", &one).unwrap();
        let (rules, rejected) = updates.try_recv().unwrap().rules.unwrap();
        assert_eq!((rules.rules().len(), rejected.len()), (1, 1));
        f.follow("1", &one).unwrap();
        assert!(updates.try_recv().is_err(), "nothing new");

        f.follow("2", &Server { policy: policy("2", "b1"), rules: vec![] }).unwrap();
        assert!(updates.try_recv().unwrap().rules.is_none(), "same rules, only the settings changed");
        assert_eq!(remembered(&folder).unwrap().policy.version, "2");

        // Whatever happens to the server, the last good rules stay.
        assert!(f.follow("3", &Server { policy: policy("3", "b3"), rules: vec!["{}".into()] }).is_err());
        assert_eq!((f.policy.version.as_str(), remembered(&folder).unwrap().policy.version.as_str()), ("2", "2"));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn incomplete_code_is_explained() {
        let e = Membership::enroll("abc", "pc").unwrap_err();
        assert!(e.to_string().contains("not a complete code"));
    }
}
