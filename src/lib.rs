//! Detect-only endpoint detection engine.
//!
//! Events go in ([`event::Event`]), a process tree gives them context
//! ([`proctree`]), Sigma rules ([`sigma`]) and stateful behaviors
//! ([`behavior`]) run over them, and alerts come out ([`engine::Engine`]).

pub mod behavior;
pub mod engine;
pub mod event;
#[cfg(windows)]
pub mod guard;
#[cfg(windows)]
pub mod live;
/// Live monitoring needs Windows. Elsewhere, only testing rules works.
#[cfg(not(windows))]
pub mod live {
    mod kinds;
    pub use kinds::{gaps, supplies};
}
pub mod orders;
pub mod policy;
pub mod proctree;
pub mod report;
#[cfg(windows)]
pub mod respond;
#[cfg(windows)]
pub mod service;
pub mod sigma;
pub mod story;
pub mod winlog;
