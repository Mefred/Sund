//! MAC addresses.

use std::fmt;

/// A 48-bit IEEE 802 MAC address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct MacAddr(pub [u8; 6]);

/// The broadcast address `ff:ff:ff:ff:ff:ff`.
pub const BROADCAST: MacAddr = MacAddr([0xFF; 6]);

/// The Spanning Tree protocol multicast address `01:80:c2:00:00:00`.
pub const STP_MULTICAST: MacAddr = MacAddr([0x01, 0x80, 0xC2, 0x00, 0x00, 0x00]);

/// The IPv4-all-hosts L2 multicast base (224.0.0.0/24 maps here).
pub const IPV4_MULTICAST: MacAddr = MacAddr([0x01, 0x00, 0x5E, 0x00, 0x00, 0x00]);

impl MacAddr {
    /// Creates a MAC from six octets.
    pub const fn new(octets: [u8; 6]) -> Self {
        MacAddr(octets)
    }

    /// Broadcast address.
    pub const fn broadcast() -> Self {
        BROADCAST
    }

    /// Returns `true` for `ff:ff:ff:ff:ff:ff`.
    pub const fn is_broadcast(self) -> bool {
        self.0[0] == 0xFF
            && self.0[1] == 0xFF
            && self.0[2] == 0xFF
            && self.0[3] == 0xFF
            && self.0[4] == 0xFF
            && self.0[5] == 0xFF
    }

    /// IEEE multicast bit (LSB of the first octet) set, excluding broadcast.
    pub const fn is_multicast(self) -> bool {
        !self.is_broadcast() && (self.0[0] & 0x01) == 1
    }

    /// Neither broadcast nor multicast.
    pub const fn is_unicast(self) -> bool {
        !self.is_broadcast() && !self.is_multicast()
    }

    /// Parses colon, hyphen, or dotted-quad Cisco forms:
    /// `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff`.
    pub fn parse(s: &str) -> Result<Self, crate::PacketError> {
        let s = s.trim();
        if let Some(parts) = split_exact(s, 3, '.') {
            // Cisco dotted form: aabb.ccdd.eeff
            let mut octets = [0u8; 6];
            for (i, part) in parts.iter().enumerate() {
                if part.len() != 4 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(crate::PacketError::BadAddress(s.to_string()));
                }
                let v = u16::from_str_radix(part, 16)
                    .map_err(|_| crate::PacketError::BadAddress(s.to_string()))?;
                octets[i * 2] = (v >> 8) as u8;
                octets[i * 2 + 1] = (v & 0xFF) as u8;
            }
            return Ok(MacAddr(octets));
        }
        let sep = if s.contains(':') {
            ':'
        } else if s.contains('-') {
            '-'
        } else {
            return Err(crate::PacketError::BadAddress(s.to_string()));
        };
        let parts = split_exact(s, 6, sep).ok_or_else(|| crate::PacketError::BadAddress(s.to_string()))?;
        let mut octets = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            if part.len() != 2 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(crate::PacketError::BadAddress(s.to_string()));
            }
            octets[i] = u8::from_str_radix(part, 16)
                .map_err(|_| crate::PacketError::BadAddress(s.to_string()))?;
        }
        Ok(MacAddr(octets))
    }

    /// Formats in Cisco style: `aabb.ccdd.eeff`.
    pub fn to_cisco_string(self) -> String {
        format!(
            "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }

    /// Maps an IPv4 multicast address to the L2 multicast address
    /// (RFC 1112): low 23 bits of the IP into `01:00:5e:xx:xx:xx`.
    pub fn from_ipv4_multicast(ip: std::net::Ipv4Addr) -> Self {
        let o = ip.octets();
        MacAddr([
            0x01,
            0x00,
            0x5E,
            o[1] & 0x7F,
            o[2],
            o[3],
        ])
    }
}

fn split_exact<'a>(s: &'a str, n: usize, sep: char) -> Option<Vec<&'a str>> {
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() == n {
        Some(parts)
    } else {
        None
    }
}

impl fmt::Display for MacAddr {
    /// Formats in colon-separated lowercase form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_textual_forms() {
        let m = MacAddr::parse("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(m, MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]));
        assert_eq!(MacAddr::parse("AA-BB-CC-DD-EE-FF").unwrap(), m);
        assert_eq!(MacAddr::parse("aabb.ccdd.eeff").unwrap(), m);
        assert!(MacAddr::parse("aabbccddeeff").is_err());
        assert!(MacAddr::parse("aa:bb:cc:dd:ee").is_err());
    }

    #[test]
    fn classifies_addresses() {
        assert!(BROADCAST.is_broadcast());
        assert!(MacAddr::new([0x01, 0, 0, 0, 0, 0]).is_multicast());
        assert!(MacAddr::new([0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]).is_unicast());
        assert!(!MacAddr::new([0x02, 0, 0, 0, 0, 1]).is_multicast());
    }

    #[test]
    fn cisco_format_roundtrips() {
        let m = MacAddr([0x0A, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5]);
        assert_eq!(m.to_cisco_string(), "0ab1.c2d3.e4f5");
        assert_eq!(MacAddr::parse(&m.to_cisco_string()).unwrap(), m);
    }

    #[test]
    fn ipv4_multicast_mapping() {
        let m = MacAddr::from_ipv4_multicast(std::net::Ipv4Addr::new(224, 1, 2, 3));
        assert_eq!(m, MacAddr([0x01, 0x00, 0x5E, 0x01, 0x02, 0x03]));
    }
}
