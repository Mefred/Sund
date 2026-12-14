//! Sund core: the deterministic foundation shared by every subsystem.
//!
//! This crate has no networking knowledge. It provides:
//!
//! * [`time::SimTime`] — virtual simulation time with nanosecond resolution.
//! * [`scheduler::Scheduler`] — a deterministic discrete-event scheduler.
//! * [`id`] — strongly typed identifiers used across the workspace.
//! * [`rng::DeterministicRandom`] — seedable, portable randomness.
//! * [`error::CoreError`] — the shared error type.
//!
//! Everything here is deterministic: identical inputs and identical event
//! sequences always produce identical outputs, on every platform.

pub mod error;
pub mod id;
pub mod rng;
pub mod scheduler;
pub mod time;

pub use error::CoreError;
pub use id::{NodeId, PortId};
pub use rng::DeterministicRandom;
pub use scheduler::{EventHandle, Scheduler, ScheduledEvent};
pub use time::SimTime;

/// Result alias used across the Sund workspace.
pub type Result<T, E = CoreError> = std::result::Result<T, E>;
