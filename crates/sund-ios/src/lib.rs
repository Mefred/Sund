//! Sund's independent Cisco IOS-compatible command interpreter.
//!
//! The interpreter binds parsed commands directly to simulated device
//! state through the [`CliHost`] trait; nothing here prints canned
//! responses. Command tables, mode handling, abbreviation, tab
//! completion, and `?` help are all implemented against the same parser
//! used for configuration loading, so a topology's stored configuration
//! lines go through exactly the path a user types.
//!
//! See `docs/specifications/ios-cli.md` for the supported command set and
//! documented deviations from IOS.

mod acl;
mod bridge;
mod channel;
pub mod commands;
mod diagnostics;
mod discovery;
mod inspection;
mod ipv6;
mod mst;
mod nat;
mod ospf;
pub mod parser;
mod physical;
mod secure;
pub mod session;
mod span;
mod vlan;

pub use parser::{Arg, Match, Node, ParamKind, Token};
pub use session::{CliHost, CliSession, Mode};

/// Handler ids used by the command tables. Kept public so the session
/// module and tests share the same table.
pub mod handlers {
    // Exec
    pub const ENABLE: u16 = 1;
    pub const DISABLE: u16 = 2;
    pub const EXIT: u16 = 3;
    pub const LOGOUT: u16 = 4;
    pub const SHOW_VERSION: u16 = 10;
    pub const SHOW_RUN: u16 = 11;
    pub const SHOW_START: u16 = 12;
    pub const SHOW_INTERFACES: u16 = 13;
    pub const SHOW_IFACE_ONE: u16 = 14;
    pub const SHOW_IP_IFACE_BRIEF: u16 = 15;
    pub const SHOW_IP_ROUTE: u16 = 16;
    pub const SHOW_ARP: u16 = 17;
    pub const SHOW_MAC_TABLE: u16 = 18;
    pub const SHOW_VLAN_BRIEF: u16 = 19;
    pub const SHOW_RUN_IFACE: u16 = 20;
    pub const PING: u16 = 21;
    pub const WRITE_MEM: u16 = 22;
    pub const COPY_RUN_START: u16 = 23;
    pub const ERASE_START: u16 = 24;
    pub const RELOAD: u16 = 25;
    pub const TERMINAL_LENGTH: u16 = 26;
    pub const IPCONFIG: u16 = 27;
    pub const ARP_PC: u16 = 28;
    pub const SHOW_DHCP_BINDING: u16 = 29;
    pub const SHOW_IP_HOST: u16 = 30;
    pub const NSLOOKUP: u16 = 31;

    // Config
    pub const CONF_TERM: u16 = 40;
    pub const END: u16 = 41;
    pub const HOSTNAME: u16 = 42;
    pub const ENABLE_SECRET: u16 = 43;
    pub const ENABLE_PASSWORD: u16 = 44;
    pub const NO_ENABLE_SECRET: u16 = 45;
    pub const NO_ENABLE_PASSWORD: u16 = 46;
    pub const IP_ROUTE: u16 = 47;
    pub const NO_IP_ROUTE: u16 = 48;
    pub const INTERFACE: u16 = 49;
    pub const LINE_CONSOLE: u16 = 50;
    pub const VLAN: u16 = 51;
    pub const NO_VLAN: u16 = 52;
    pub const DO: u16 = 53;
    pub const IP_DHCP_POOL: u16 = 54;
    pub const NO_IP_DHCP_POOL: u16 = 55;
    pub const IP_HOST: u16 = 56;
    pub const NO_IP_HOST: u16 = 57;

    // Interface config
    pub const IF_IP_ADDRESS: u16 = 60;
    pub const IF_NO_IP_ADDRESS: u16 = 61;
    pub const IF_SHUTDOWN: u16 = 62;
    pub const IF_NO_SHUTDOWN: u16 = 63;
    pub const IF_DESCRIPTION: u16 = 64;
    pub const IF_NO_DESCRIPTION: u16 = 65;
    pub const IF_DUPLEX: u16 = 66;
    pub const IF_SPEED: u16 = 67;
    pub const SW_MODE: u16 = 70;
    pub const SW_ACCESS_VLAN: u16 = 71;
    pub const SW_TRUNK_ALLOWED: u16 = 72;
    pub const SW_TRUNK_NATIVE: u16 = 73;

    // DHCP pool config
    pub const POOL_NETWORK: u16 = 74;
    pub const POOL_DEFAULT_ROUTER: u16 = 75;
    pub const POOL_DNS_SERVER: u16 = 76;
    pub const POOL_LEASE: u16 = 77;

    // Line config
    pub const LINE_PASSWORD: u16 = 80;
    pub const LINE_LOGIN: u16 = 81;
    pub const LINE_NO_LOGIN: u16 = 82;
    pub const LINE_EXEC_TIMEOUT: u16 = 83;
    pub const LINE_NO_EXEC_TIMEOUT: u16 = 84;

    // Vlan config
    pub const DOT1Q: u16 = 97;
    pub const DOT1Q_NATIVE: u16 = 98;
    pub const VLAN_NAME: u16 = 90;
    pub const PORT_SECURITY: u16 = 91;
    pub const NO_PORT_SECURITY: u16 = 92;
    pub const PORT_MAX: u16 = 93;
    pub const PORT_VIOLATION: u16 = 94;
    pub const SHOW_SECURITY: u16 = 95;
    pub const IP_ROUTING: u16 = 250;
    pub const NO_ROUTING: u16 = 251;
    pub const SVI: u16 = 252;
    pub const RIP: u16 = 240;
    pub const NO_RIP: u16 = 241;
    pub const RIP_VERSION: u16 = 242;
    pub const RIP_NET: u16 = 243;
    pub const NO_RIP_NET: u16 = 244;
    pub const SHOW_RIP: u16 = 245;
    pub const SHOW_LACP_NEIGHBOR: u16 = 234;
    pub const SHOW_PAGP_NEIGHBOR: u16 = 235;
    pub const MIN_LINKS: u16 = 236;
    pub const NO_MIN_LINKS: u16 = 237;
    pub const PORT_CHANNEL: u16 = 233;
    pub const CHANNEL: u16 = 230;
    pub const NO_CHANNEL: u16 = 231;
    pub const SHOW_CHANNEL: u16 = 232;
    pub const SNOOP: u16 = 220;
    pub const SNOOP_VLAN: u16 = 221;
    pub const TRUST: u16 = 222;
    pub const SHOW_SNOOP: u16 = 223;
    pub const TREE_MODE: u16 = 210;
    pub const TREE_VLAN: u16 = 211;
    pub const SHOW_TREE_VLAN: u16 = 212;
    pub const TREE_COST: u16 = 103;
    pub const NO_TREE_COST: u16 = 104;
    pub const SHOW_TREE: u16 = 100;
    pub const TREE_PRIORITY: u16 = 101;
    pub const TREE_DEFAULT: u16 = 102;
    pub const DISPLAY_DNS: u16 = 119;
    pub const FLUSH_DNS: u16 = 120;
    pub const ACL_SHOW: u16 = 110;
    pub const ACL_PERMIT: u16 = 111;
    pub const ACL_DENY: u16 = 112;
    pub const ACL_DELETE: u16 = 113;
    pub const ACL_IN: u16 = 114;
    pub const ACL_OUT: u16 = 115;
    pub const ACL_NO_IN: u16 = 116;
    pub const ACL_NO_OUT: u16 = 117;
    pub const ACL_CLEAR: u16 = 118;
    pub const HELPER: u16 = 121;
    pub const NO_HELPER: u16 = 122;
    pub const SHOW_HELPERS: u16 = 123;
    pub const SHOW_TRUNK: u16 = 96;
}
