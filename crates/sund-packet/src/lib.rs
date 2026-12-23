//! Wire-accurate packet and frame representations.
//!
//! Every header type in this crate can be encoded to and decoded from its
//! on-the-wire byte form, which makes the simulation suitable for packet
//! inspection and PCAP export. Decoders are total: malformed input yields
//! an [`PacketError`], never a panic.
//!
//! Layer coverage in this phase:
//!
//! * Ethernet II with 802.1Q VLAN tags ([`ethernet`])
//! * ARP ([`arp`])
//! * IPv4 ([`ipv4`])
//! * ICMPv4 ([`icmp`])
//! * UDP ([`udp`]) and TCP header ([`tcp`])
//! * DHCPv4 ([`dhcp`])
//! * DNS ([`dns`])

pub mod arp;
pub mod checksum;
pub mod dhcp;
pub mod dhcp6;
pub mod discovery;
pub mod dns;
pub mod ethernet;
pub mod icmp;
pub mod ipv4;
pub mod ipv6;
pub mod mac;
pub mod membership;
pub mod nat;
pub mod ospf;
pub mod pagp;
pub mod tcp;
pub mod udp;
pub mod vlan;

pub use ethernet::{EtherType, Frame, VlanTag};
pub use mac::MacAddr;

use std::fmt;

/// Errors produced while encoding or decoding wire formats.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PacketError {
    /// The buffer ended in the middle of a header or fixed field.
    #[error("unexpected end of packet at byte {offset} ({context})")]
    Truncated {
        /// Byte offset at which the buffer ran out.
        offset: usize,
        /// What was being parsed.
        context: &'static str,
    },
    /// A field value is not representable or not supported.
    #[error("unsupported field value in {context}: {value:#06x}")]
    Unsupported {
        /// What was being parsed.
        context: &'static str,
        /// The offending value.
        value: u64,
    },
    /// A checksum did not match the data.
    #[error("{context} checksum mismatch")]
    BadChecksum {
        /// Which checksum failed.
        context: &'static str,
    },
    /// The value could not be parsed as textual form.
    #[error("invalid address syntax: {0}")]
    BadAddress(String),
}

/// Result alias for packet operations.
pub type PacketResult<T> = std::result::Result<T, PacketError>;

/// Renders bytes as a lowercase hex string, e.g. `0800 4500`.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// A decoded protocol number for logging and inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protocol(pub u8);

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            1 => write!(f, "ICMP"),
            6 => write!(f, "TCP"),
            17 => write!(f, "UDP"),
            other => write!(f, "IP({other})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_renders_spaced_lowercase() {
        assert_eq!(hex(&[0x08, 0x00, 0xff]), "08 00 ff");
    }
}
