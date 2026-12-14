//! IOS-style port naming helpers.
//!
//! Ports are named the way IOS names them, because the CLI, the running
//! configuration, and topology files all refer to ports by name.

use sund_sim::device::{PortDesc, PortType};

/// Builds a `FastEthernet` port description, e.g. `FastEthernet0/1`.
pub fn fast_ethernet(slot: u8, index: u16) -> PortDesc {
    PortDesc {
        name: format!("FastEthernet{slot}/{index}"),
        default_bandwidth_bps: 100_000_000,
        port_type: PortType::Ethernet,
    }
}

/// Builds a `GigabitEthernet` port description, e.g. `GigabitEthernet0/1`.
pub fn gigabit_ethernet(slot: u8, index: u16) -> PortDesc {
    PortDesc {
        name: format!("GigabitEthernet{slot}/{index}"),
        default_bandwidth_bps: 1_000_000_000,
        port_type: PortType::GigabitEthernet,
    }
}

/// Builds a `Serial` port description, e.g. `Serial0/0/0`.
pub fn serial(slot: u8, index: u16) -> PortDesc {
    PortDesc {
        name: format!("Serial{slot}/0/{index}"),
        default_bandwidth_bps: 1_544_000,
        port_type: PortType::Serial,
    }
}

/// Resolves an interface by user-typed name, accepting the common
/// abbreviations IOS users type: `fa0/1`, `gi0/1`, `g0/0`, `s0/0/0`,
/// case-insensitively.
pub fn resolve_port<'a, I: IntoIterator<Item = &'a PortDesc>>(
    ports: I,
    typed: &str,
) -> Option<u16> {
    let want = expand_alias(typed);
    for (i, p) in ports.into_iter().enumerate() {
        if expand_alias(&p.name) == want {
            return Some(i as u16);
        }
    }
    None
}

/// Expands common interface-name abbreviations to full lowercase names.
/// An abbreviation only applies when a digit follows the prefix, so
/// `fa0/1` expands but `fastethernet0/1` passes through unchanged.
pub fn expand_alias(s: &str) -> String {
    let s = s.trim().to_ascii_lowercase();
    let expand = |prefix: &str, full: &str| -> Option<String> {
        s.strip_prefix(prefix)
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
            .map(|rest| format!("{full}{rest}"))
    };
    expand("fa", "fastethernet")
        .or_else(|| expand("gig", "gigabitethernet"))
        .or_else(|| expand("gi", "gigabitethernet"))
        .or_else(|| expand("g", "gigabitethernet"))
        .or_else(|| expand("f", "fastethernet"))
        .or_else(|| expand("s", "serial"))
        .or_else(|| expand("e", "ethernet"))
        .unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports() -> Vec<PortDesc> {
        vec![
            fast_ethernet(0, 1),
            fast_ethernet(0, 2),
            gigabit_ethernet(0, 1),
            serial(0, 0),
        ]
    }

    #[test]
    fn resolves_full_and_abbreviated_names() {
        let ps = ports();
        assert_eq!(resolve_port(&ps, "FastEthernet0/1"), Some(0));
        assert_eq!(resolve_port(&ps, "fa0/1"), Some(0));
        assert_eq!(resolve_port(&ps, "FA0/2"), Some(1));
        assert_eq!(resolve_port(&ps, "gi0/1"), Some(2));
        assert_eq!(resolve_port(&ps, "g0/1"), Some(2));
        assert_eq!(resolve_port(&ps, "s0/0/0"), Some(3));
        assert_eq!(resolve_port(&ps, "fa0/3"), None);
    }
}
