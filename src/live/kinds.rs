//! Kinds of events the kernel reports. Apart from the rest of live monitoring,
//! so that rules can be tested on other systems than Windows.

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

/// Whether the kernel's reports cover a rule's category. If they do, the same
/// events from a log would only be duplicates.
pub fn supplies(category: &str) -> bool {
    CATEGORIES.contains(&category)
}
