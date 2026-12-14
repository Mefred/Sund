//! Sund network simulation fabric.
//!
//! This crate provides the runtime on which all device models execute:
//!
//! * [`Network`] — owns devices and links, and drives the deterministic
//!   discrete-event loop built on `sund-core`'s [`sund_core::Scheduler`].
//! * [`Device`] — the trait every device model implements: it receives
//!   fully arrived frames and device timers, and sends frames through its
//!   ports.
//! * [`LinkConfig`] / links — bandwidth, propagation latency, interframe
//!   gap, per-direction egress queues, and optional media loss.
//! * [`NetCtx`] — the capability handle passed to devices while they
//!   process events.
//! * [`SimLog`] — a detailed, inspectable event log.
//!
//! # Timing model
//!
//! A transmitted frame occupies its link direction for its serialization
//! time (`frame_bits / bandwidth`), followed by the interframe gap; the
//! receiving side sees the frame only after serialization *and* the link's
//! propagation latency (store-and-forward). Queues hold frames while a
//! direction is busy, with tail drops when the byte capacity is exceeded.
//! All times are virtual ([`sund_core::SimTime`]).
//!
//! # Determinism
//!
//! Events fire in `(time, sequence)` order, so same-instant events are
//! processed in scheduling order. Devices iterate ports and tables in
//! index order. There is no wall-clock input anywhere in the loop: identical
//! scenarios replay identically.

pub mod context;
pub mod device;
pub mod link;
pub mod log;
pub mod network;

pub use context::NetCtx;
pub use device::{Device, DeviceTimerId, PortDesc, PortState, SimEvent};
pub use link::{LinkConfig, LinkId, TransmitOutcome};
pub use log::{LogEntry, LogKind, SimLog};
pub use network::{Network, RunStats, Snapshot};

/// Simulation engine version reported by `show version`-style output.
pub const ENGINE_VERSION: &str = concat!("sund-sim ", env!("CARGO_PKG_VERSION"));
