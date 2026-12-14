//! Shared error type for Sund subsystems.

use std::fmt;

/// Errors surfaced by Sund core and the simulation fabric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// A referenced node does not exist.
    UnknownNode(u32),
    /// A referenced port does not exist on the node.
    UnknownPort(u32, u16),
    /// A referenced link does not exist.
    UnknownLink(u32),
    /// The link attached to a port is missing or was removed.
    NoLinkOnPort(u32, u16),
    /// A device or topology name was not unique.
    DuplicateName(String),
    /// A referenced topology node by name was not found.
    UnknownName(String),
    /// A value is outside the supported range.
    OutOfRange { what: String, got: String },
    /// The topology file version is not supported by this build.
    UnsupportedFormat { format: String, version: u32 },
    /// Something required was not configured (e.g. no IPv4 address).
    NotConfigured { what: String },
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::UnknownNode(n) => write!(f, "unknown node {n}"),
            CoreError::UnknownPort(n, p) => write!(f, "unknown port {p} on node {n}"),
            CoreError::UnknownLink(l) => write!(f, "unknown link {l}"),
            CoreError::NoLinkOnPort(n, p) => write!(f, "no link attached to port {p} on node {n}"),
            CoreError::DuplicateName(name) => write!(f, "duplicate name '{name}'"),
            CoreError::UnknownName(name) => write!(f, "unknown name '{name}'"),
            CoreError::OutOfRange { what, got } => {
                write!(f, "value out of range for {what}: {got}")
            }
            CoreError::UnsupportedFormat { format, version } => {
                write!(f, "unsupported file format {format} version {version}")
            }
            CoreError::NotConfigured { what } => write!(f, "not configured: {what}"),
        }
    }
}

impl std::error::Error for CoreError {}
