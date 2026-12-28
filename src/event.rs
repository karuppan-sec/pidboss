use crate::story::{COMMAND_CHARS, DOING_CHARS};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;

/// One telemetry event.
///
/// `category` uses Sigma logsource names (`process_creation`,
/// `network_connection`, ...) and `fields` uses Sysmon field names (`Image`,
/// `CommandLine`, ...), so public Sigma rules apply without a mapping layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Milliseconds since the Unix epoch.
    pub ts: u64,
    pub category: String,
    /// What the source could not tell, as opposed to what did not happen.
    #[serde(default, rename = "_gaps", skip_serializing_if = "Gaps::is_empty")]
    pub gaps: Gaps,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}

/// Fields that an event lacks only because its source cannot tell. Windows
/// says which library a program loaded, but not whether it is signed. A rule
/// that needs to know must neither fire nor pass on that account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Gaps(u16);

impl Gaps {
    pub const NONE: Gaps = Gaps(0);
    /// What a file says about itself.
    pub const VERSION: Gaps = Gaps(1);
    /// Who signed a file.
    pub const SIGNATURE: Gaps = Gaps(2);
    pub const HASHES: Gaps = Gaps(4);
    /// Which code asked for access.
    pub const CALL_TRACE: Gaps = Gaps(8);
    /// Which library a new thread starts in.
    pub const START: Gaps = Gaps(16);
    /// What the server keeps no copy of. Only for trying rules there.
    pub const UNKEPT: Gaps = Gaps(32);
    /// Something started it, but the server was not told what.
    pub const PARENT: Gaps = Gaps(64);
    /// Texts whose end was cut off before the server got them. What is left
    /// of them is there, see [`Event::is_cut`].
    pub const CUT: Gaps = Gaps(128);
    /// At which address somebody else reached this PC.
    pub const HERE: Gaps = Gaps(256);

    /// What the server keeps about processes and what they did.
    const KEPT: [&str; 18] = [
        "AncestorImages", "CommandLine", "Company", "Description", "DestinationHostname", "DestinationIp",
        "DestinationPort", "Image", "Initiated", "IntegrityLevel", "OriginalFileName", "ParentCommandLine",
        "ParentImage", "ParentProcessId", "ProcessId", "QueryName", "TargetFilename", "User",
    ];

    /// What can still be looked up. The rest nobody will ever tell.
    const OPEN: Gaps = Gaps::VERSION.with(Gaps::SIGNATURE);

    pub const fn for_good(self) -> Gaps {
        self.without(Gaps::OPEN)
    }

    pub const fn with(self, more: Gaps) -> Gaps {
        Gaps(self.0 | more.0)
    }

    pub const fn without(self, filled: Gaps) -> Gaps {
        Gaps(self.0 & !filled.0)
    }

    pub const fn has(self, one: Gaps) -> bool {
        self.0 & one.0 != 0
    }

    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// Whether a field is missing for such a reason.
    pub fn hide(self, field: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        let reason = match field {
            "OriginalFileName" | "Description" | "Product" | "Company" | "FileVersion" => Gaps::VERSION,
            "Signed" | "Signature" | "SignatureStatus" => Gaps::SIGNATURE,
            "Hashes" | "Imphash" | "md5" | "sha1" | "sha256" => Gaps::HASHES,
            "CallTrace" => Gaps::CALL_TRACE,
            "StartModule" => Gaps::START,
            "ParentImage" | "AncestorImages" => Gaps::PARENT,
            "ParentCommandLine" => Gaps::PARENT.with(Gaps::CUT),
            "CommandLine" | "QueryName" | "TargetFilename" => Gaps::CUT,
            "DestinationIp" | "DestinationPort" | "DestinationHostname" => Gaps::HERE,
            _ => Gaps::NONE,
        };
        self.has(reason) || (self.has(Gaps::UNKEPT) && !Gaps::KEPT.contains(&field))
    }
}

impl Event {
    /// Field value as text. Missing and null fields are `None`.
    pub fn text(&self, field: &str) -> Option<Cow<'_, str>> {
        value_text(self.fields.get(field)?)
    }

    pub fn number(&self, field: &str) -> Option<u32> {
        match self.fields.get(field)? {
            Value::Number(n) => n.as_u64()?.try_into().ok(),
            Value::String(s) => match s.trim().strip_prefix("0x") {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => s.trim().parse().ok(),
            },
            _ => None,
        }
    }

    /// Whether a text ends only because the server does not keep more of it.
    pub fn is_cut(&self, field: &str) -> bool {
        let most = match field {
            "CommandLine" | "ParentCommandLine" => COMMAND_CHARS,
            "QueryName" | "TargetFilename" => DOING_CHARS,
            _ => return false,
        };
        self.gaps.has(Gaps::CUT) && self.text(field).is_some_and(|t| t.chars().count() >= most)
    }

    /// Sets a field only if the event does not already carry a value for it.
    pub fn set_default(&mut self, field: &str, value: &str) {
        if !value.is_empty() && self.text(field).is_none() {
            self.fields.insert(field.to_string(), Value::String(value.to_string()));
        }
    }
}

pub fn value_text(value: &Value) -> Option<Cow<'_, str>> {
    match value {
        Value::Null => None,
        Value::String(s) => Some(Cow::Borrowed(s)),
        other => Some(Cow::Owned(other.to_string())),
    }
}
