//! Protocol machinery shared by device models.
//!
//! Protocol state machines in this crate are device-agnostic: they carry
//! no references into the simulation and are driven by their owner. This
//! keeps them unit-testable and reusable across device kinds.

pub mod ping;

pub use ping::{PingConfig, PingOutcome, PingSession, PingState};
