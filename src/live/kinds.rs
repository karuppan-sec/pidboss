//! Kinds of events the kernel reports. Apart from the rest of live monitoring,
//! so that rules can be tested on other systems than Windows.

use crate::event::Gaps;

const CATEGORIES: [&str; 12] = [
    "dns_query",
    "file_access",
    "file_delete",
    "file_event",
    "file_rename",
    "network_connection",
    "process_creation",
    "process_termination",
    "registry_add",
    "registry_delete",
    "registry_event",
    "registry_set",
];

/// Working out a fingerprint means reading the whole file.
pub const NEVER_FOR_LIBRARIES: Gaps = Gaps::HASHES;
pub const NEVER_FOR_ACCESS: Gaps = Gaps::CALL_TRACE;

/// Kinds of which the kernel tells less than a log can, and what it leaves out.
const PARTLY: [(&str, Gaps); 3] = [
    ("create_remote_thread", Gaps::NONE),
    ("image_load", NEVER_FOR_LIBRARIES),
    ("process_access", NEVER_FOR_ACCESS),
];

/// Whether the kernel's reports cover a rule's category. If they do, the same
/// events from a log would only be duplicates.
pub fn covers(category: &str) -> bool {
    CATEGORIES.contains(&category)
}

/// What the kernel's reports never tell about a category. `None` if they do
/// not know this kind of event at all.
pub fn gaps(category: &str) -> Option<Gaps> {
    if covers(category) {
        return Some(Gaps::NONE);
    }
    PARTLY.iter().find(|(name, _)| *name == category).map(|(_, gaps)| *gaps)
}

/// Whether the kernel reports events of a category.
pub fn supplies(category: &str) -> bool {
    gaps(category).is_some()
}
