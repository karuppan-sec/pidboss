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
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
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
