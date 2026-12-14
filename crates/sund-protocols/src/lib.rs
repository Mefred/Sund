//! Protocol machinery shared by device models.
//!
//! Protocol state machines in this crate are device-agnostic: they carry
//! no references into the simulation and are driven by their owner. This
//! keeps them unit-testable and reusable across device kinds.

pub mod dhcp;
pub mod dns;
pub mod ping;

pub use dhcp::{
    DhcpBinding, DhcpClientSession, DhcpClientState, DhcpOffer, DhcpOutcome, DhcpServerLeases,
};
pub use dns::{DnsQuerySession, DnsQueryState, DnsZone};
pub use ping::{PingConfig, PingOutcome, PingSession, PingState};
