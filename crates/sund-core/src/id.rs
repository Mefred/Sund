//! Strongly typed identifiers shared across the workspace.
//!
//! Identifiers are small, copyable, ordered, and stable for the lifetime of
//! a simulation. They are indices into simulation tables rather than
//! pointers, which keeps snapshots cheap and makes serialization trivial.

use std::fmt;

macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident, $prefix:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name(pub u32);

        impl $name {
            /// Sentinel used for "no such thing".
            pub const INVALID: $name = $name(u32::MAX);

            /// Returns `true` if this is not [`Self::INVALID`].
            pub const fn is_valid(self) -> bool {
                self.0 != u32::MAX
            }

            /// Zero-based numeric index.
            pub const fn index(self) -> usize {
                self.0 as usize
            }
        }

        impl From<u32> for $name {
            fn from(v: u32) -> Self {
                $name(v)
            }
        }

        impl From<$name> for u32 {
            fn from(v: $name) -> u32 {
                v.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($prefix, "{}"), self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($prefix, "{}"), self.0)
            }
        }
    };
}

define_id!(
    /// Identifies a node (device) inside a [`sund_sim`](https://docs.rs/sund-sim) network.
    NodeId,
    "node:"
);
define_id!(
    /// Identifies one port on one node. The low 16 bits are the port index,
    /// the upper bits the node index — encoded here so a port reference fits
    /// in a single `u32` inside events and logs.
    PortId,
    "port:"
);

impl PortId {
    /// Creates a port id from a node index and a port index.
    pub const fn new(node: u32, port: u16) -> Self {
        PortId(((node as u32) << 16) | port as u32)
    }

    /// Index of the owning node.
    pub const fn node(self) -> u32 {
        self.0 >> 16
    }

    /// Index of the port on its node.
    pub const fn port(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_id_encodes_node_and_port() {
        let p = PortId::new(3, 7);
        assert_eq!(p.node(), 3);
        assert_eq!(p.port(), 7);
    }

    #[test]
    fn ids_are_ordered_and_displayable() {
        assert!(NodeId(2) > NodeId(1));
        assert_eq!(PortId::new(0, 1).to_string(), "port:1");
        assert!(!NodeId::INVALID.is_valid());
    }
}
