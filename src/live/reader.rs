//! Turns raw Windows events into [`Event`]s with Sysmon's field names, and
//! throws away everything no detection needs. It sees tens of thousands of
//! events per second, so it asks Windows nothing; see [`super::complete`].

use super::etw::{self, Fields, Value};
use crate::event::Event;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::core::GUID;

pub const PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
pub const NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
pub const FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
pub const REGISTRY: GUID = GUID::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);
pub const DNS: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
/// Classic kernel process events. Only these carry the command line.
const CLASSIC_PROCESS: u128 = 0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c;

const PROCESS_ID: u128 = etw::guid_u128(&PROCESS);
const NETWORK_ID: u128 = etw::guid_u128(&NETWORK);
const FILE_ID: u128 = etw::guid_u128(&FILE);
const REGISTRY_ID: u128 = etw::guid_u128(&REGISTRY);
const DNS_ID: u128 = etw::guid_u128(&DNS);

/// Which events to ask each provider for: keywords and event IDs.
pub const SOURCES: [(&GUID, u64, &[u16]); 5] = [
    (&PROCESS, 0x10, &[1]),
    (&NETWORK, 0x30, &[12, 15, 28, 31, 42, 58]),
    (&FILE, 0x1c80, &[12, 26, 27, 30]),
    (&REGISTRY, 0x7300, &[1, 2, 3, 5, 6]),
    (&DNS, u64::MAX, &[3008]),
];

const DIRECTORY_FILE: u64 = 1;
const CREATED_NEW_KEY: u64 = 1;
/// A datagram flow is reported once in this time.
const FLOW_MS: u64 = 60_000;
/// A program opening the same file again is reported once in this time.
const REOPEN_MS: u64 = 600_000;
/// After we fell behind, this long each process gets only so many events a
/// second. File opens get less: they are the bulk, and few rules need them.
const BUSY_MS: u64 = 5_000;
const SHARE: u32 = 500;
const OPENS_SHARE: u32 = 100;
const MAX_OPEN_FILES: usize = 100_000;
const MAX_KEYS: usize = 400_000;
const MAX_FLOWS: usize = 20_000;
const MAX_NAMES: usize = 50_000;
const MAX_REOPENS: usize = 500_000;

/// Where an event came from.
#[derive(Debug, Clone, Copy)]
pub struct Origin {
    pub provider: u128,
    pub id: u16,
    pub opcode: u8,
    /// The process running at the time, which for most events is the actor.
    pub pid: u32,
    pub ts: u64,
}

/// Remembers recent entries: when full, the older half is forgotten.
struct Recent<K, V> {
    new: HashMap<K, V>,
    old: HashMap<K, V>,
    half: usize,
}

impl<K: std::hash::Hash + Eq, V> Recent<K, V> {
    fn new(max: usize) -> Self {
        Recent { new: HashMap::new(), old: HashMap::new(), half: max / 2 }
    }

    fn insert(&mut self, key: K, value: V) {
        if self.new.len() >= self.half {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(key, value);
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.new.get(key).or_else(|| self.old.get(key))
    }
}

pub struct Reader {
    own_pid: u32,
    /// Report ordinary opens of existing files, not just new files.
    file_access: bool,
    /// Until when each program gets only its share, so that one that does
    /// something over and over cannot make us lose what others do.
    busy_until: u64,
    /// How much of its share each process has used, and in which second.
    used: HashMap<u32, u32>,
    used_in: u64,
    /// Events beyond a program's share.
    pub skipped: u64,
    /// Process starts of which only one of the two events has arrived.
    starting: HashMap<u32, Event>,
    /// How many processes each PID has stood for, to tell them apart.
    uses: HashMap<u32, u32>,
    /// Paths by kernel file object, as raw UTF-16.
    files: Recent<u64, Box<[u8]>>,
    reopened: HashSet<u64>,
    reopened_since: u64,
    hasher: RandomState,
    /// Paths by kernel key object.
    keys: HashMap<u64, Box<str>>,
    /// Lists the keys that are open right now.
    open_keys: fn() -> Vec<(u64, String)>,
    /// Last report per process, address and port.
    flows: Recent<(u32, IpAddr, u16), u64>,
    /// The name each address was last looked up by.
    names: Recent<IpAddr, Box<str>>,
    /// Registry changes dropped because their key could not be named.
    pub unnamed: u64,
}

impl Reader {
    pub fn new(own_pid: u32, file_access: bool, open_keys: fn() -> Vec<(u64, String)>) -> Self {
        Reader {
            own_pid,
            file_access,
            busy_until: 0,
            used: HashMap::new(),
            used_in: 0,
            skipped: 0,
            starting: HashMap::new(),
            uses: HashMap::new(),
            files: Recent::new(MAX_OPEN_FILES),
            reopened: HashSet::new(),
            reopened_since: 0,
            hasher: RandomState::new(),
            keys: open_keys().into_iter().map(|(k, v)| (k, v.into())).collect(),
            open_keys,
            flows: Recent::new(MAX_FLOWS),
            names: Recent::new(MAX_NAMES),
            unnamed: 0,
        }
    }

    pub fn read(&mut self, from: Origin, f: &Fields) -> Option<Event> {
        let event = match from.provider {
            // Without these, nothing else can be understood.
            PROCESS_ID | CLASSIC_PROCESS => return self.process(from, f),
            // What we do ourselves is not news, and reporting it could loop.
            _ if from.pid == self.own_pid => None,
            NETWORK_ID => self.network(from, f),
            FILE_ID => self.file(from, f),
            REGISTRY_ID => self.registry(from, f),
            DNS_ID => self.dns(from, f),
            _ => None,
        }?;
        // Not always the process that was running when this was logged.
        let pid = event.number("ProcessId")?;
        if self.over_share(pid, from.ts, SHARE) {
            return None;
        }
        if from.ts < self.busy_until {
            *self.used.entry(pid).or_default() += 1;
        }
        Some(event)
    }

    /// Windows has begun to drop events, because we do not take them in time.
    pub fn falling_behind(&mut self, ts: u64) {
        self.busy_until = ts + BUSY_MS;
    }

    /// Whether to leave out an event, because its process has had its share.
    fn over_share(&mut self, pid: u32, ts: u64, share: u32) -> bool {
        if ts >= self.busy_until {
            return false;
        }
        let second = ts / 1_000;
        if self.used_in != second {
            self.used_in = second;
            self.used.clear();
        }
        let over = self.used.get(&pid).is_some_and(|n| *n >= share);
        self.skipped += u64::from(over);
        over
    }

    fn process(&mut self, from: Origin, f: &Fields) -> Option<Event> {
        if from.provider == PROCESS_ID {
            let pid = f.number("ProcessID")? as u32;
            let mut e = event(from.ts, "process_creation", pid);
            put(&mut e, "ParentProcessId", f.number("ParentProcessID")?);
            // Who really asked for it. A program can name any other process
            // as the parent of what it starts, but cannot fake this.
            put(&mut e, "CreatorProcessId", from.pid);
            put(&mut e, "Image", f.text("ImageName")?);
            if let Some(label) = f.bytes("MandatoryLabel").and_then(etw::sid_text) {
                put(&mut e, "IntegrityLevel", integrity(&label));
            }
            return self.half(pid, e);
        }
        let pid = f.number("ProcessId")? as u32;
        match from.opcode {
            // Start, or running when the session began.
            1 | 3 => {
                let kind = if from.opcode == 1 { "process_creation" } else { "process_running" };
                let mut e = event(from.ts, kind, pid);
                put(&mut e, "ParentProcessId", f.number("ParentId")?);
                put(&mut e, "CommandLine", f.text("CommandLine")?);
                if let Some(sid) = f.bytes("UserSID").and_then(etw::sid_text) {
                    put(&mut e, "User", sid);
                }
                if from.opcode == 3 {
                    put(&mut e, "Image", f.text("ImageFileName")?);
                    return Some(e);
                }
                self.half(pid, e)
            }
            2 => Some(event(from.ts, "process_termination", pid)),
            _ => None,
        }
    }

    /// Joins the two events that Windows logs for each process start.
    fn half(&mut self, pid: u32, e: Event) -> Option<Event> {
        match self.starting.remove(&pid) {
            Some(mut first) if first.ts.abs_diff(e.ts) < 1_000 => {
                first.fields.extend(e.fields);
                *self.uses.entry(pid).or_default() += 1;
                Some(first)
            }
            _ => {
                // The other half was lost if it has not come by now.
                self.starting.retain(|_, s| s.ts + 5_000 > e.ts);
                self.starting.insert(pid, e);
                None
            }
        }
    }

    fn network(&mut self, from: Origin, f: &Fields) -> Option<Event> {
        let pid = f.number("PID")? as u32;
        let (local, remote) = (address(f.get("saddr")?)?, address(f.get("daddr")?)?);
        let port = |name| f.number(name).map(|p| (p as u16).swap_bytes());
        let (local_port, remote_port) = (port("sport")?, port("dport")?);
        let (protocol, outgoing) = match from.id {
            12 | 28 => ("tcp", true),
            15 | 31 => ("tcp", false),
            42 | 58 => ("udp", true),
            _ => return None,
        };
        if protocol == "udp" {
            let flow = (pid, remote, remote_port);
            if self.flows.get(&flow).is_some_and(|last| from.ts < last + FLOW_MS) {
                return None;
            }
            // Before it counts as told.
            if self.over_share(pid, from.ts, SHARE) {
                return None;
            }
            self.flows.insert(flow, from.ts);
        }
        // As in Sysmon, the source is whichever side opened the connection.
        let (source, destination) = if outgoing {
            ((local, local_port), (remote, remote_port))
        } else {
            ((remote, remote_port), (local, local_port))
        };
        let mut e = event(from.ts, "network_connection", pid);
        put(&mut e, "Protocol", protocol);
        put(&mut e, "Initiated", if outgoing { "true" } else { "false" });
        put(&mut e, "SourceIsIpv6", if source.0.is_ipv6() { "true" } else { "false" });
        put(&mut e, "SourceIp", source.0.to_string());
        put(&mut e, "SourcePort", source.1);
        put(&mut e, "DestinationIp", destination.0.to_string());
        put(&mut e, "DestinationPort", destination.1);
        // The name the program asked for says more than a reverse lookup.
        if let Some(name) = self.names.get(&destination.0) {
            put(&mut e, "DestinationHostname", &**name);
        }
        Some(e)
    }

    fn dns(&mut self, from: Origin, f: &Fields) -> Option<Event> {
        let name = f.text("QueryName")?;
        let results = f.text("QueryResults").unwrap_or_default();
        for part in results.split(';') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                self.names.insert(ip.to_canonical(), name.as_str().into());
            }
        }
        let mut e = event(from.ts, "dns_query", from.pid);
        put(&mut e, "QueryName", name);
        put(&mut e, "QueryStatus", f.number("QueryStatus").unwrap_or(0).to_string());
        put(&mut e, "QueryResults", results);
        Some(e)
    }

    fn file(&mut self, from: Origin, f: &Fields) -> Option<Event> {
        let object = f.number("FileObject")?;
        match from.id {
            12 => {
                let path = f.wide("FileName")?;
                self.files.insert(object, path.into());
                let directory = f.number("CreateOptions")? & DIRECTORY_FILE != 0;
                if directory || !self.file_access {
                    return None;
                }
                if !self.first_open(from, path) {
                    return None;
                }
                let mut e = event(from.ts, "file_access", from.pid);
                put(&mut e, "FileName", etw::utf16(path));
                Some(e)
            }
            27 => {
                let mut e = event(from.ts, "file_rename", from.pid);
                let old = self.files.get(&object).map(|p| etw::utf16(p));
                put(&mut e, "SourceFilename", old?);
                put(&mut e, "TargetFilename", f.text("FilePath")?);
                Some(e)
            }
            26 | 30 => {
                let (kind, path) =
                    if from.id == 26 { ("file_delete", "FilePath") } else { ("file_event", "FileName") };
                let mut e = event(from.ts, kind, from.pid);
                put(&mut e, "TargetFilename", f.text(path)?);
                Some(e)
            }
            _ => None,
        }
    }

    /// Whether this process has not opened this file lately. Most opens are
    /// repeats, and a repeat tells the rules nothing new.
    fn first_open(&mut self, from: Origin, path: &[u8]) -> bool {
        if from.ts > self.reopened_since + REOPEN_MS || self.reopened.len() > MAX_REOPENS {
            self.reopened.clear();
            self.reopened_since = from.ts;
        }
        let uses = self.uses.get(&from.pid).copied().unwrap_or(0);
        let open = self.hasher.hash_one((from.pid, uses, path));
        if self.reopened.contains(&open) || self.over_share(from.pid, from.ts, OPENS_SHARE) {
            return false;
        }
        self.reopened.insert(open)
    }

    fn registry(&mut self, from: Origin, f: &Fields) -> Option<Event> {
        // Only what succeeded. This also skips about half of all events early.
        if f.number("Status")? != 0 {
            return None;
        }
        let object = f.number("KeyObject")?;
        if let 1 | 2 = from.id {
            let relative = f.text("RelativeName")?;
            let path = if relative.starts_with('\\') {
                Some(relative)
            } else {
                let base = self.keys.get(&f.number("BaseObject")?);
                base.map(|b| format!("{b}\\{relative}"))
            };
            let created = from.id == 1 && f.number("Disposition")? == CREATED_NEW_KEY;
            let Some(mut path) = path else {
                // The address may have named another key before.
                self.keys.remove(&object);
                self.unnamed += created as u64;
                return None;
            };
            path.truncate(path.trim_end_matches('\\').len());
            let e = created.then(|| change(from, "registry_add", "CreateKey", &path, None));
            if self.keys.len() >= MAX_KEYS {
                let live: HashSet<u64> = (self.open_keys)().into_iter().map(|(k, _)| k).collect();
                self.keys.retain(|k, _| live.contains(k));
            }
            self.keys.insert(object, path.into());
            return e;
        }
        let value = f.text("ValueName");
        let Some(key) = self.keys.get(&object) else {
            // Windows' own record of when each program last ran. Kept by the
            // kernel, so its key is never opened by anyone we can see.
            let activity = value.is_some_and(|v| v.starts_with(r"\Device\"));
            self.unnamed += !activity as u64;
            return None;
        };
        Some(match from.id {
            3 => change(from, "registry_delete", "DeleteKey", key, None),
            5 => change(from, "registry_set", "SetValue", key, Some(value?)),
            6 => change(from, "registry_delete", "DeleteValue", key, Some(value?)),
            _ => return None,
        })
    }
}

fn event(ts: u64, category: &str, pid: u32) -> Event {
    let mut e = Event { ts, category: category.into(), fields: Default::default() };
    put(&mut e, "ProcessId", pid);
    e
}

fn put(e: &mut Event, field: &str, value: impl Into<serde_json::Value>) {
    e.fields.insert(field.into(), value.into());
}

/// `KeyPath` and `ValueName` become `TargetObject` once the data is looked up.
fn change(from: Origin, category: &str, what: &str, key: &str, value: Option<String>) -> Event {
    let mut e = event(from.ts, category, from.pid);
    put(&mut e, "EventType", what);
    put(&mut e, "KeyPath", key);
    if let Some(value) = value {
        put(&mut e, "ValueName", value);
    }
    e
}

fn address(value: Value) -> Option<IpAddr> {
    match value {
        Value::Number(n) => Some(Ipv4Addr::from((n as u32).to_le_bytes()).into()),
        Value::Bytes(b) => Some(IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?)).to_canonical()),
        _ => None,
    }
}

fn integrity(sid: &str) -> String {
    let level = sid.strip_prefix("S-1-16-").and_then(|n| n.parse::<u32>().ok());
    match level {
        Some(0..0x1000) => "Untrusted",
        Some(0x1000..0x2000) => "Low",
        Some(0x2000..0x3000) => "Medium",
        Some(0x3000..0x4000) => "High",
        Some(0x4000..) => "System",
        None => sid,
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::super::etw::{decode, manifest_schema, Length, Property, Schema};
    use super::*;
    use std::rc::Rc;
    use windows_sys::Win32::System::Diagnostics::Etw::*;

    enum In<'a> {
        N(u64),
        S(&'a str),
        B(&'a [u8]),
    }
    use In::{B, N, S};

    const HIGH: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0, 0x30, 0, 0];
    const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];

    /// Lays out event data the way Windows does. Fields not given are zero.
    fn encode(schema: &Schema, given: &[(&str, In)]) -> Vec<u8> {
        let mut out = Vec::new();
        for p in schema {
            let value = given.iter().find(|(name, _)| *name == p.name).map(|(_, v)| v);
            let number = if let Some(N(n)) = value { *n } else { 0 };
            let size = match p.kind {
                TDH_INTYPE_UINT8 => 1,
                TDH_INTYPE_UINT16 => 2,
                TDH_INTYPE_UINT32 | TDH_INTYPE_HEXINT32 => 4,
                TDH_INTYPE_UNICODESTRING => {
                    let text = if let Some(S(s)) = value { *s } else { "" };
                    out.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
                    continue;
                }
                TDH_INTYPE_SID | TDH_INTYPE_BINARY => {
                    match (value, p.length) {
                        (Some(B(bytes)), _) => out.extend(*bytes),
                        (_, Length::Fixed(n)) => out.extend(vec![0; n]),
                        (_, Length::Field(_)) => {}
                        (_, Length::Natural) => out.extend([1, 0, 0, 0, 0, 0, 0, 5]),
                    }
                    continue;
                }
                _ => 8,
            };
            out.extend(&number.to_le_bytes()[..size]);
        }
        out
    }

    struct Player(Reader);

    impl Player {
        fn new() -> Player {
            let open = || vec![(0xAA, r"\REGISTRY\USER\S-1-5-21-1".to_string())];
            Player(Reader::new(999, true, open))
        }

        /// Uses the layouts of the Windows version the test runs on, so an
        /// update that changes them is noticed here.
        fn play(&mut self, provider: &GUID, id: u16, pid: u32, given: &[(&str, In)]) -> Option<Event> {
            self.play_at(1_000_000, provider, id, pid, given)
        }

        fn play_at(
            &mut self,
            ts: u64,
            provider: &GUID,
            id: u16,
            pid: u32,
            given: &[(&str, In)],
        ) -> Option<Event> {
            let schema = (0..=9)
                .rev()
                .find_map(|version| manifest_schema(provider, id, version).ok())
                .expect("known event");
            let from = Origin { provider: etw::guid_u128(provider), id, opcode: 0, pid, ts };
            self.feed(from, schema, given)
        }

        fn feed(&mut self, from: Origin, schema: Schema, given: &[(&str, In)]) -> Option<Event> {
            for (name, _) in given {
                assert!(schema.iter().any(|p| p.name == *name), "no field {name}");
            }
            let data = encode(&schema, given);
            let values = decode(&schema, &data, 8);
            assert_eq!(values.len(), schema.len());
            self.0.read(from, &Fields::new(Rc::new(schema), values))
        }

        fn classic(&mut self, opcode: u8, pid: u32, command: &str) -> Option<Event> {
            self.classic_in(50, opcode, pid, command)
        }

        /// `running` is the process that was running at that moment.
        fn classic_in(&mut self, running: u32, opcode: u8, pid: u32, command: &str) -> Option<Event> {
            let field = |name: &str, kind| Property { name: name.into(), kind, length: Length::Natural };
            let schema = vec![
                field("ProcessId", TDH_INTYPE_UINT32),
                field("ParentId", TDH_INTYPE_UINT32),
                field("UserSID", TDH_INTYPE_SID),
                field("ImageFileName", TDH_INTYPE_UNICODESTRING),
                field("CommandLine", TDH_INTYPE_UNICODESTRING),
            ];
            let from = Origin { provider: CLASSIC_PROCESS, id: 0, opcode, pid: running, ts: 1_000_001 };
            self.feed(
                from,
                schema,
                &[
                    ("ProcessId", N(pid as u64)),
                    ("ParentId", N(50)),
                    ("UserSID", B(&SYSTEM)),
                    ("ImageFileName", S("cmd.exe")),
                    ("CommandLine", S(command)),
                ],
            )
        }
    }

    #[track_caller]
    fn check(e: Option<Event>, category: &str, fields: &[(&str, &str)]) {
        let e = e.expect("an event");
        assert_eq!(e.category, category);
        for (name, want) in fields {
            assert_eq!(e.text(name).as_deref(), Some(*want), "{name}");
        }
    }

    #[test]
    fn process_start_is_joined_from_two_events() {
        let image = r"\Device\HarddiskVolume3\Windows\System32\cmd.exe";
        let mut p = Player::new();
        let given = [
            ("ProcessID", N(100)),
            ("ParentProcessID", N(60)),
            ("MandatoryLabel", B(&HIGH)),
            ("ImageName", S(image)),
        ];
        assert!(p.play(&PROCESS, 1, 50, &given).is_none());
        check(
            p.classic(1, 100, "cmd /c dir"),
            "process_creation",
            &[
                ("ProcessId", "100"),
                ("CreatorProcessId", "50"),
                ("Image", image),
                ("CommandLine", "cmd /c dir"),
                ("IntegrityLevel", "High"),
                ("User", "S-1-5-18"),
            ],
        );
        check(p.classic(3, 70, "x"), "process_running", &[("Image", "cmd.exe"), ("ProcessId", "70")]);
        check(p.classic(2, 100, ""), "process_termination", &[("ProcessId", "100")]);
        assert!(p.classic(4, 70, "x").is_none());
    }

    #[test]
    fn connections_have_direction_and_looked_up_name() {
        let mut p = Player::new();
        let answer = [("QueryName", S("example.com")), ("QueryResults", S("type:  5 x.net;::ffff:93.184.216.34;"))];
        check(p.play(&DNS, 3008, 7, &answer), "dns_query", &[("QueryName", "example.com")]);
        let ends = |pid| {
            [
                ("PID", N(pid)),
                ("saddr", N(u32::from_le_bytes([10, 0, 0, 2]) as u64)),
                ("sport", N(50_000u16.swap_bytes() as u64)),
                ("daddr", N(u32::from_le_bytes([93, 184, 216, 34]) as u64)),
                ("dport", N(443u16.swap_bytes() as u64)),
            ]
        };
        check(
            p.play(&NETWORK, 12, 4, &ends(7)),
            "network_connection",
            &[
                ("ProcessId", "7"),
                ("Initiated", "true"),
                ("SourceIp", "10.0.0.2"),
                ("DestinationIp", "93.184.216.34"),
                ("DestinationPort", "443"),
                ("DestinationHostname", "example.com"),
            ],
        );
        check(
            p.play(&NETWORK, 15, 4, &ends(7)),
            "network_connection",
            &[("Initiated", "false"), ("SourceIp", "93.184.216.34"), ("DestinationPort", "50000")],
        );
        assert!(p.play(&NETWORK, 42, 4, &ends(7)).is_some());
        assert!(p.play(&NETWORK, 42, 4, &ends(7)).is_none(), "same flow again");
        assert!(p.play(&NETWORK, 42, 4, &ends(8)).is_some());

        let mut six = [0; 16];
        six[15] = 1;
        let given = [("PID", N(7)), ("saddr", B(&six)), ("daddr", B(&six))];
        check(
            p.play(&NETWORK, 28, 4, &given),
            "network_connection",
            &[("SourceIsIpv6", "true"), ("DestinationIp", "::1")],
        );
    }

    #[test]
    fn file_changes_and_first_opens_are_reported() {
        let mut p = Player::new();
        let open = |name, options| {
            [("FileObject", N(5)), ("FileName", S(name)), ("CreateOptions", N(options))]
        };
        check(p.play(&FILE, 12, 7, &open(r"\d\a.txt", 0x20)), "file_access", &[("FileName", r"\d\a.txt")]);
        assert!(p.play(&FILE, 12, 7, &open(r"\d\a.txt", 0x20)).is_none(), "same process again");
        assert!(p.play(&FILE, 12, 8, &open(r"\d\a.txt", 0x20)).is_some());
        assert!(p.play(&FILE, 12, 7, &open(r"\d", 1)).is_none(), "folder");
        assert!(p.play(&FILE, 12, 999, &open(r"\d\b", 0)).is_none(), "ourselves");

        p.play(&FILE, 12, 7, &open(r"\d\a.txt", 0));
        let renamed = [("FileObject", N(5)), ("FilePath", S(r"\d\a.locked"))];
        check(
            p.play(&FILE, 27, 7, &renamed),
            "file_rename",
            &[("SourceFilename", r"\d\a.txt"), ("TargetFilename", r"\d\a.locked")],
        );
        check(p.play(&FILE, 30, 7, &open(r"\d\n", 0)), "file_event", &[("TargetFilename", r"\d\n")]);
        check(p.play(&FILE, 26, 7, &renamed), "file_delete", &[("TargetFilename", r"\d\a.locked")]);
    }

    #[test]
    fn nobody_gets_more_than_a_share_while_we_are_behind() {
        let mut p = Player::new();
        fn open(path: &str) -> [(&str, In<'_>); 3] {
            [("FileObject", N(5)), ("FileName", S(path)), ("CreateOptions", N(0x20))]
        }
        p.play(&REGISTRY, 2, 7, &[("BaseObject", N(0xAA)), ("KeyObject", N(0xBB)), ("RelativeName", S("x"))]);
        let set = [("KeyObject", N(0xBB)), ("ValueName", S("v"))];
        let sets = |p: &mut Player, pid| (0..2_000).filter(|_| p.play(&REGISTRY, 5, pid, &set).is_some()).count();
        assert_eq!((sets(&mut p, 7), p.0.skipped), (2_000, 0), "no limit as long as we keep up");

        p.0.falling_behind(1_000_000);
        assert_eq!((sets(&mut p, 7), p.0.skipped), (SHARE as usize, 1_500));
        assert_eq!(sets(&mut p, 8), SHARE as usize, "others have their own share");
        assert!(p.classic_in(7, 2, 7, "x").is_some(), "the end of a process is always told");
        p.play(&PROCESS, 1, 7, &[("ProcessID", N(7)), ("ParentProcessID", N(7)), ("ImageName", S("x"))]);
        assert!(p.classic_in(7, 1, 7, "x").is_some(), "and so is its start");
        assert!(p.play(&FILE, 12, 7, &open(r"\d\a.txt")).is_none());
        // What happens to the file next is told with its old name all the same.
        let to = [("FileObject", N(5)), ("FilePath", S(r"\d\b.txt"))];
        check(p.play(&FILE, 27, 9, &to), "file_rename", &[("SourceFilename", r"\d\a.txt")]);
        let opens = (0..1_000).filter(|i| p.play(&FILE, 12, 10, &open(&i.to_string())).is_some()).count();
        assert_eq!(opens, OPENS_SHARE as usize);
        let skipped = p.0.skipped;
        assert!(p.play(&FILE, 12, 10, &open("0")).is_none());
        assert_eq!(p.0.skipped, skipped, "a repeat is no loss");

        // A connection counts for the process that made it.
        let udp = |p: &mut Player, ts, running, pid| {
            let ends = [("PID", N(pid)), ("saddr", N(1)), ("sport", N(1)), ("daddr", N(2)), ("dport", N(2))];
            p.play_at(ts, &NETWORK, 42, running, &ends)
        };
        assert!(udp(&mut p, 1_000_300, 7, 11).is_some());
        assert!(udp(&mut p, 1_000_300, 9, 7).is_none());
        assert_eq!(p.0.skipped, skipped + 1);

        // A new second brings a new share, and in the end there is no limit.
        assert!(udp(&mut p, 1_001_000, 9, 7).is_some(), "left out, so not a repeat");
        assert_eq!(p.0.skipped, skipped + 1);
        let late = |p: &mut Player, ts| (0..600).filter(|_| p.play_at(ts, &REGISTRY, 5, 7, &set).is_some()).count();
        assert_eq!(late(&mut p, 1_002_000), SHARE as usize);
        assert_eq!(late(&mut p, 1_000_000 + BUSY_MS), 600);

        // An open left out does not count as seen: it is news once we keep up.
        p.0.busy_until = 0;
        assert!(p.play(&FILE, 12, 7, &open(r"\d\a.txt")).is_some());
        assert!(p.play(&FILE, 12, 10, &open("999")).is_some());
    }

    #[test]
    fn reused_pid_opening_the_same_file_is_reported() {
        let mut p = Player::new();
        let open = [("FileObject", N(5)), ("FileName", S(r"\d\a"))];
        assert!(p.play(&FILE, 12, 100, &open).is_some());
        assert!(p.play(&FILE, 12, 100, &open).is_none());
        p.play(&PROCESS, 1, 50, &[("ProcessID", N(100)), ("ImageName", S("x"))]);
        p.classic(1, 100, "x");
        assert!(p.play(&FILE, 12, 100, &open).is_some());
    }

    #[test]
    fn registry_paths_are_rebuilt_from_opened_keys() {
        let mut p = Player::new();
        let key = |base, object, name, disposition| {
            [
                ("BaseObject", N(base)),
                ("KeyObject", N(object)),
                ("RelativeName", S(name)),
                ("Disposition", N(disposition)),
            ]
        };
        let set = |object| [("KeyObject", N(object)), ("ValueName", S("v"))];
        // Opened below a key that was already open when we started.
        assert!(p.play(&REGISTRY, 2, 7, &key(0xAA, 1, "Software", 0)).is_none());
        check(
            p.play(&REGISTRY, 1, 7, &key(1, 2, r"New\", 1)),
            "registry_add",
            &[("KeyPath", r"\REGISTRY\USER\S-1-5-21-1\Software\New")],
        );
        assert!(p.play(&REGISTRY, 1, 7, &key(1, 3, "Existing", 2)).is_none());
        check(
            p.play(&REGISTRY, 5, 7, &set(3)),
            "registry_set",
            &[("KeyPath", r"\REGISTRY\USER\S-1-5-21-1\Software\Existing"), ("ValueName", "v")],
        );
        check(p.play(&REGISTRY, 6, 7, &set(3)), "registry_delete", &[("EventType", "DeleteValue")]);
        check(
            p.play(&REGISTRY, 3, 7, &[("KeyObject", N(3))]),
            "registry_delete",
            &[("EventType", "DeleteKey")],
        );

        // Failed changes are not changes.
        let failed = [("KeyObject", N(3)), ("ValueName", S("v")), ("Status", N(0xC000_0022))];
        assert!(p.play(&REGISTRY, 5, 7, &failed).is_none());
        assert_eq!(p.0.unnamed, 0);

        // The address now stands for a key we cannot name. Better no name
        // than the wrong one.
        assert!(p.play(&REGISTRY, 2, 7, &key(0xBB, 3, "Unknown", 0)).is_none());
        assert!(p.play(&REGISTRY, 5, 7, &set(3)).is_none());
        assert_eq!(p.0.unnamed, 1);
    }
}
