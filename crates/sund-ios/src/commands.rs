//! Command tables and handlers.
//!
//! Each mode has a static command trie. Handlers receive bound arguments
//! and operate directly on the simulated device through [`CliHost`];
//! there are no canned responses. Handler ids live in
//! [`crate::handlers`].

use std::net::Ipv4Addr;
use std::time::Duration;

use sund_devices::ip_stack::{DhcpAttemptResult, DnsLookupResult};
use sund_devices::{DeviceKind, Pc, Router, Switch};
use sund_packet::MacAddr;

use crate::handlers::*;
use crate::parser::{Node, ParamKind, Token};
use crate::session::CliHost;

/// All per-mode command tables, built once.
pub struct ModeTables {
    pub user_exec: Node,
    pub priv_exec: Node,
    pub global_config: Node,
    pub channel_config: Node,
    pub interface_config: Node,
    pub ospf_config: Node,
    pub rip_config: Node,
    pub dhcp6_pool_config: Node,
    pub dhcp_pool_config: Node,
    pub line_config: Node,
    pub svi_config: Node,
    pub mst_config: Node,
    pub vlan_config: Node,
    pub pc_console: Node,
}

/// Builds the tables (called once, lazily).
pub fn build_tables() -> ModeTables {
    use Token::{Lit as L, Param as P};

    // ---------------- User EXEC ----------------
    let mut user = Node::default();
    user.add(&[L("enable")], "Turn on privileged commands", ENABLE);
    user.add(&[L("exit")], "Exit from the console", EXIT);
    user.add(&[L("logout")], "Exit from the console", LOGOUT);
    user.add(
        &[L("show"), L("version")],
        "System and engine information",
        SHOW_VERSION,
    );
    user.add(
        &[L("show"), L("interfaces")],
        "Interface status and counters",
        SHOW_INTERFACES,
    );
    user.add(
        &[L("show"), L("interfaces"), P(ParamKind::Interface)],
        "One interface",
        SHOW_IFACE_ONE,
    );
    user.add(
        &[L("show"), L("ip"), L("interface"), L("brief")],
        "Brief IPv4 interface table",
        SHOW_IP_IFACE_BRIEF,
    );
    user.add(
        &[L("ping"), P(ParamKind::Ipv4)],
        "Send ICMP echo requests",
        PING,
    );
    user.add(
        &[L("terminal"), L("length"), P(ParamKind::Number)],
        "Set terminal length (accepted, no paging)",
        TERMINAL_LENGTH,
    );
    crate::diagnostics::register(&mut user, false);
    add_switch_show(&mut user);
    add_router_show(&mut user);

    // ---------------- Privileged EXEC ----------------
    crate::ipv6::show(&mut user, false);
    user.add(
        &[L("show"), L("ipv6"), L("dhcp"), L("binding")],
        "Active DHCPv6 bindings",
        crate::ipv6::BINDINGS,
    );
    user.add(
        &[L("show"), L("ipv6"), L("dhcp"), L("pool")],
        "DHCPv6 prefix, attachment and service status",
        crate::ipv6::BINDINGS,
    );
    let mut global = Node::default();
    let mut iface = Node::default();
    crate::bridge::register(&mut global, &mut iface, &mut user);
    crate::vlan::register(&mut global, &mut iface, &mut user);
    crate::discovery::register(&mut global, &mut iface, &mut user);
    crate::mst::register(&mut global, &mut user);
    let mut priv_ = user.clone();
    priv_.add(&[L("disable")], "Turn off privileged commands", DISABLE);
    priv_.add(
        &[L("configure"), L("terminal")],
        "Enter configuration mode",
        CONF_TERM,
    );
    priv_.add(
        &[L("show"), L("running-config")],
        "Current operating configuration",
        SHOW_RUN,
    );
    priv_.add(
        &[L("show"), L("startup-config")],
        "Configuration at next reload",
        SHOW_START,
    );
    priv_.add(
        &[
            L("show"),
            L("running-config"),
            L("interface"),
            P(ParamKind::Interface),
        ],
        "One interface config",
        SHOW_RUN_IFACE,
    );
    priv_.add(
        &[L("write")],
        "Write running configuration to memory",
        WRITE_MEM,
    );
    priv_.add(
        &[L("copy"), L("running-config"), L("startup-config")],
        "Save running configuration",
        COPY_RUN_START,
    );
    priv_.add(
        &[L("erase"), L("startup-config")],
        "Erase the saved configuration",
        ERASE_START,
    );
    priv_.add(
        &[L("reload")],
        "Reset the device and apply the startup configuration",
        RELOAD,
    );
    priv_.add(
        &[L("write"), L("memory")],
        "Write running configuration to memory",
        WRITE_MEM,
    );

    // ---------------- Global configuration ----------------

    crate::diagnostics::global(&mut global);
    global.add(
        &[L("router"), L("rip")],
        "Configure RIP (requires version 2)",
        RIP,
    );
    global.add(&[L("no"), L("router"), L("rip")], "Stop RIP", NO_RIP);
    let ospf_config = crate::ospf::register(&mut global);
    let mut rip = Node::default();
    rip.add(
        &[L("version"), L("2")],
        "Enable RIPv2 multicast",
        RIP_VERSION,
    );
    rip.add(
        &[L("network"), P(ParamKind::Ipv4)],
        "Enable RIP on a major network",
        RIP_NET,
    );
    rip.add(
        &[L("no"), L("network"), P(ParamKind::Ipv4)],
        "Withdraw a major network",
        NO_RIP_NET,
    );
    rip.add(&[L("exit")], "Return to global configuration", EXIT);
    rip.add(&[L("end")], "Return to privileged EXEC", END);
    for mode in ["stp", "rstp", "pvst", "rapid-pvst", "mst"] {
        global.add(
            &[L("spanning-tree"), L("mode"), L(mode)],
            "Select bridge protocol",
            TREE_MODE,
        );
    }
    global.add(
        &[
            L("spanning-tree"),
            L("vlan"),
            P(ParamKind::Number),
            L("priority"),
            P(ParamKind::Number),
        ],
        "Set PVST bridge priority",
        TREE_VLAN,
    );
    global.add(
        &[L("spanning-tree"), L("priority"), P(ParamKind::Number)],
        "Common tree priority (0-61440 in increments of 4096)",
        TREE_PRIORITY,
    );
    global.add(
        &[L("no"), L("spanning-tree"), L("priority")],
        "Restore bridge priority 32768",
        TREE_DEFAULT,
    );
    global.add(
        &[L("hostname"), P(ParamKind::Word)],
        "Set the device name",
        HOSTNAME,
    );
    global.add(
        &[L("enable"), L("secret"), P(ParamKind::Secret)],
        "Set the enable secret",
        ENABLE_SECRET,
    );
    global.add(
        &[L("enable"), L("password"), P(ParamKind::Secret)],
        "Set the (legacy) enable password",
        ENABLE_PASSWORD,
    );
    global.add(
        &[L("no"), L("enable"), L("secret")],
        "Remove the enable secret",
        NO_ENABLE_SECRET,
    );
    global.add(
        &[L("no"), L("enable"), L("password")],
        "Remove the enable password",
        NO_ENABLE_PASSWORD,
    );
    for next in [ParamKind::Ipv4, ParamKind::Interface] {
        let mut route = vec![
            L("ip"),
            L("route"),
            P(ParamKind::Ipv4),
            P(ParamKind::Mask),
            P(next),
        ];
        global.add(
            &route,
            "Static route via gateway or exit interface",
            IP_ROUTE,
        );
        for distance in [false, true] {
            let mut tracked = route.clone();
            if distance {
                tracked.push(P(ParamKind::Number));
            }
            tracked.extend([L("track"), P(ParamKind::Number)]);
            global.add(
                &tracked,
                "Static route conditional on interface tracking",
                crate::diagnostics::TRACK_ROUTE,
            );
        }
        route.push(P(ParamKind::Number));
        global.add(
            &route,
            "Static route with administrative distance (1-254)",
            IP_ROUTE,
        );
    }
    global.add(
        &[
            L("no"),
            L("ip"),
            L("route"),
            P(ParamKind::Ipv4),
            P(ParamKind::Mask),
        ],
        "Remove static route(s) for a destination",
        NO_IP_ROUTE,
    );
    global.add(
        &[L("interface"), P(ParamKind::Interface)],
        "Configure an interface",
        INTERFACE,
    );
    global.add(
        &[L("line"), L("console"), P(ParamKind::Number)],
        "Configure the console line",
        LINE_CONSOLE,
    );
    global.add(
        &[L("vlan"), P(ParamKind::Number)],
        "Create/modify a VLAN (switch)",
        VLAN,
    );
    global.add(
        &[L("no"), L("vlan"), P(ParamKind::Number)],
        "Delete a VLAN (switch)",
        NO_VLAN,
    );
    global.add(
        &[L("ip"), L("dhcp"), L("pool"), P(ParamKind::Word)],
        "Create/enter a DHCP address pool",
        IP_DHCP_POOL,
    );
    global.add(
        &[L("no"), L("ip"), L("dhcp"), L("pool"), P(ParamKind::Word)],
        "Delete the DHCP address pool",
        NO_IP_DHCP_POOL,
    );
    global.add(
        &[L("ip"), L("host"), P(ParamKind::Word), P(ParamKind::Ipv4)],
        "Add a static DNS host entry",
        IP_HOST,
    );
    global.add(
        &[L("no"), L("ip"), L("host"), P(ParamKind::Word)],
        "Remove a static DNS host entry",
        NO_IP_HOST,
    );
    global.add(&[L("end")], "Return to privileged EXEC", END);
    global.add(&[L("exit")], "Return to privileged EXEC", EXIT);
    global.add(
        &[L("do"), P(ParamKind::Rest)],
        "Run an EXEC command from config mode",
        DO,
    );
    add_switch_show(&mut global); // via `do` is standard; direct is tolerated
    add_router_show(&mut global);

    // ---------------- Interface configuration ----------------

    crate::diagnostics::interface(&mut iface);
    crate::ospf::interface(&mut iface);
    crate::ipv6::configure(&mut global, &mut iface);
    for mode in sund_devices::lacp::Mode::ALL {
        let mode = mode.name();
        iface.add(
            &[L("channel-group"), P(ParamKind::Number), L("mode"), L(mode)],
            "Join a static, LACP or PAgP bundle",
            CHANNEL,
        );
    }
    iface.add(
        &[L("no"), L("channel-group")],
        "Remove from aggregate",
        NO_CHANNEL,
    );
    for no in [false, true] {
        let mut path = vec![];
        if no {
            path.push(L("no"));
        }
        path.extend([L("ip"), L("dhcp"), L("snooping")]);
        global.add(&path, "Filter DHCP on selected VLANs", SNOOP);
        let mut trusted = path.clone();
        trusted.push(L("trust"));
        iface.add(&trusted, "Permit DHCP server replies", TRUST);
        path.extend([L("vlan"), P(ParamKind::Number)]);
        global.add(&path, "Select snooping VLAN", SNOOP_VLAN);
    }
    iface.add(
        &[L("ip"), L("helper-address"), P(ParamKind::Ipv4)],
        "Relay DHCP broadcasts to one server",
        HELPER,
    );
    iface.add(
        &[L("no"), L("ip"), L("helper-address"), P(ParamKind::Ipv4)],
        "Remove DHCP relay",
        NO_HELPER,
    );
    crate::acl::register(&mut global, &mut iface, &mut priv_);
    crate::nat::register(&mut global, &mut iface, &mut priv_);
    iface.add(
        &[L("spanning-tree"), L("cost"), P(ParamKind::Number)],
        "Override STP path cost (1-200000000)",
        TREE_COST,
    );
    iface.add(
        &[L("no"), L("spanning-tree"), L("cost")],
        "Use link speed to calculate STP cost",
        NO_TREE_COST,
    );
    iface.add(
        &[
            L("ip"),
            L("address"),
            P(ParamKind::Ipv4),
            P(ParamKind::Mask),
        ],
        "Set the interface IPv4 address",
        IF_IP_ADDRESS,
    );
    iface.add(
        &[L("no"), L("ip"), L("address")],
        "Remove the interface address",
        IF_NO_IP_ADDRESS,
    );
    iface.add(&[L("shutdown")], "Disable the interface", IF_SHUTDOWN);
    iface.add(
        &[L("no"), L("shutdown")],
        "Enable the interface",
        IF_NO_SHUTDOWN,
    );
    iface.add(
        &[L("description"), P(ParamKind::Rest)],
        "Describe the interface",
        IF_DESCRIPTION,
    );
    iface.add(
        &[L("no"), L("description")],
        "Clear the description",
        IF_NO_DESCRIPTION,
    );
    iface.add(
        &[L("duplex"), P(ParamKind::Word)],
        "Set duplex (auto|full|half)",
        IF_DUPLEX,
    );
    iface.add(
        &[L("speed"), P(ParamKind::Word)],
        "Set speed (auto|10|100|1000)",
        IF_SPEED,
    );
    iface.add(
        &[L("switchport"), L("mode"), P(ParamKind::Word)],
        "Set port mode (access|trunk)",
        SW_MODE,
    );
    iface.add(
        &[
            L("switchport"),
            L("access"),
            L("vlan"),
            P(ParamKind::Number),
        ],
        "Set access VLAN",
        SW_ACCESS_VLAN,
    );
    iface.add(
        &[
            L("switchport"),
            L("trunk"),
            L("allowed"),
            L("vlan"),
            P(ParamKind::Rest),
        ],
        "Set allowed VLANs on trunk",
        SW_TRUNK_ALLOWED,
    );
    iface.add(
        &[
            L("switchport"),
            L("trunk"),
            L("native"),
            L("vlan"),
            P(ParamKind::Number),
        ],
        "Set native VLAN",
        SW_TRUNK_NATIVE,
    );
    iface.add(
        &[L("switchport"), L("port-security")],
        "Enable dynamic access-port security",
        PORT_SECURITY,
    );
    iface.add(
        &[L("no"), L("switchport"), L("port-security")],
        "Remove port security",
        NO_PORT_SECURITY,
    );
    iface.add(
        &[
            L("switchport"),
            L("port-security"),
            L("maximum"),
            P(ParamKind::Number),
        ],
        "Maximum learned secure MAC addresses",
        PORT_MAX,
    );
    iface.add(
        &[
            L("switchport"),
            L("port-security"),
            L("violation"),
            P(ParamKind::Word),
        ],
        "Violation action (protect, restrict or shutdown)",
        PORT_VIOLATION,
    );
    iface.add(
        &[L("encapsulation"), L("dot1q"), P(ParamKind::Number)],
        "Associate an Ethernet subinterface with a VLAN",
        DOT1Q,
    );
    iface.add(
        &[
            L("encapsulation"),
            L("dot1q"),
            P(ParamKind::Number),
            L("native"),
        ],
        "Receive and send native VLAN untagged",
        DOT1Q_NATIVE,
    );
    iface.add(&[L("end")], "Return to privileged EXEC", END);
    iface.add(&[L("exit")], "Return to global configuration", EXIT);
    add_switch_show(&mut iface);
    add_router_show(&mut iface);

    // ---------------- DHCP pool configuration ----------------
    let mut pool = Node::default();
    pool.add(
        &[L("network"), P(ParamKind::Ipv4), P(ParamKind::Mask)],
        "Network and mask served by the pool",
        POOL_NETWORK,
    );
    pool.add(
        &[L("default-router"), P(ParamKind::Ipv4)],
        "Default router advertised to clients",
        POOL_DEFAULT_ROUTER,
    );
    pool.add(
        &[L("dns-server"), P(ParamKind::Ipv4)],
        "DNS server advertised to clients",
        POOL_DNS_SERVER,
    );
    pool.add(
        &[L("lease"), P(ParamKind::Number)],
        "Lease time in days",
        POOL_LEASE,
    );
    pool.add(
        &[L("lease"), P(ParamKind::Number), P(ParamKind::Number)],
        "Lease time in days and hours",
        POOL_LEASE,
    );
    pool.add(
        &[
            L("lease"),
            P(ParamKind::Number),
            P(ParamKind::Number),
            P(ParamKind::Number),
        ],
        "Lease time in days, hours and minutes",
        POOL_LEASE,
    );
    pool.add(&[L("end")], "Return to privileged EXEC", END);
    pool.add(&[L("exit")], "Return to global configuration", EXIT);

    // ---------------- Line configuration ----------------
    let mut line = Node::default();
    line.add(
        &[L("password"), P(ParamKind::Secret)],
        "Set the console password",
        LINE_PASSWORD,
    );
    line.add(&[L("login")], "Require the password at login", LINE_LOGIN);
    line.add(
        &[L("no"), L("login")],
        "Allow login without a password",
        LINE_NO_LOGIN,
    );
    line.add(
        &[L("exec-timeout"), P(ParamKind::Number)],
        "Idle timeout minutes (0 = never)",
        LINE_EXEC_TIMEOUT,
    );
    line.add(
        &[L("no"), L("exec-timeout")],
        "Disable the idle timeout",
        LINE_NO_EXEC_TIMEOUT,
    );
    line.add(&[L("end")], "Return to privileged EXEC", END);
    line.add(&[L("exit")], "Return to global configuration", EXIT);

    // ---------------- VLAN configuration ----------------
    global.add(
        &[L("ip"), L("routing")],
        "Enable inter-VLAN routing",
        IP_ROUTING,
    );
    global.add(
        &[L("no"), L("ip"), L("routing")],
        "Disable inter-VLAN routing",
        NO_ROUTING,
    );
    global.add(
        &[L("interface"), L("vlan"), P(ParamKind::Number)],
        "Configure VLAN interface",
        SVI,
    );
    global.add(
        &[L("interface"), L("port-channel"), P(ParamKind::Number)],
        "Configure an existing bundle",
        PORT_CHANNEL,
    );
    let mut svi = Node::default();
    crate::diagnostics::interface(&mut svi);
    crate::ospf::interface(&mut svi);
    crate::ipv6::interface(&mut svi);
    crate::acl::bindings(&mut svi);
    svi.add(
        &[L("ip"), L("helper-address"), P(ParamKind::Ipv4)],
        "Relay DHCP to server",
        HELPER,
    );
    svi.add(
        &[L("no"), L("ip"), L("helper-address"), P(ParamKind::Ipv4)],
        "Remove DHCP relay",
        NO_HELPER,
    );
    svi.add(
        &[
            L("ip"),
            L("address"),
            P(ParamKind::Ipv4),
            P(ParamKind::Mask),
        ],
        "Assign IPv4 address",
        IF_IP_ADDRESS,
    );
    svi.add(
        &[L("no"), L("ip"), L("address")],
        "Remove IPv4 address",
        IF_NO_IP_ADDRESS,
    );
    svi.add(&[L("shutdown")], "Disable SVI", IF_SHUTDOWN);
    svi.add(&[L("no"), L("shutdown")], "Enable SVI", IF_NO_SHUTDOWN);
    svi.add(&[L("exit")], "Global configuration", EXIT);
    svi.add(&[L("end")], "Privileged EXEC", END);
    let mut vlan = Node::default();
    vlan.add(&[L("name"), P(ParamKind::Word)], "Name the VLAN", VLAN_NAME);
    vlan.add(&[L("end")], "Return to privileged EXEC", END);
    vlan.add(&[L("exit")], "Return to global configuration", EXIT);

    // ---------------- PC console ----------------
    let mut pc = Node::default();
    crate::ipv6::show(&mut pc, true);
    crate::diagnostics::register(&mut pc, true);
    pc.add(
        &[L("ipconfig"), L("/dhcp6")],
        "Acquire a stateful IPv6 lease",
        crate::ipv6::DHCP,
    );
    pc.add(
        &[L("show"), L("ipv6"), L("dhcp"), L("interface")],
        "Inspect the DHCPv6 client lease",
        crate::ipv6::CLIENT,
    );
    pc.add(
        &[L("ipconfig"), L("/auto6")],
        "Obtain address via router solicitation",
        crate::ipv6::AUTO,
    );
    pc.add(
        &[L("ipconfig"), L("/ipv6"), P(ParamKind::Word)],
        "Configure IPv6 address/prefix",
        crate::ipv6::ADDR,
    );
    pc.add(
        &[L("ipconfig"), L("/gw6"), P(ParamKind::Ipv6)],
        "Configure IPv6 gateway",
        crate::ipv6::GATEWAY,
    );
    pc.add(
        &[L("ipconfig"), L("/displaydns")],
        "Show live DNS cache and remaining TTL",
        DISPLAY_DNS,
    );
    pc.add(
        &[L("ipconfig"), L("/flushdns")],
        "Empty the DNS resolver cache",
        FLUSH_DNS,
    );
    pc.add(&[L("ipconfig")], "Show network configuration", IPCONFIG);
    pc.add(
        &[L("ipconfig"), L("/all")],
        "Show full configuration",
        IPCONFIG,
    );
    pc.add(
        &[
            L("ipconfig"),
            L("/ip"),
            P(ParamKind::Ipv4),
            P(ParamKind::Mask),
        ],
        "Set static IPv4 address",
        IPCONFIG,
    );
    pc.add(
        &[
            L("ipconfig"),
            L("/ip"),
            P(ParamKind::Ipv4),
            P(ParamKind::Mask),
            L("/gw"),
            P(ParamKind::Ipv4),
        ],
        "Set address and gateway",
        IPCONFIG,
    );
    pc.add(
        &[L("ipconfig"), L("/dg"), P(ParamKind::Ipv4)],
        "Set default gateway",
        IPCONFIG,
    );
    pc.add(
        &[L("ipconfig"), L("/dns"), P(ParamKind::Ipv4)],
        "Set DNS server",
        IPCONFIG,
    );
    pc.add(
        &[L("ipconfig"), L("/dhcp")],
        "Acquire an address via DHCP",
        IPCONFIG,
    );
    pc.add(
        &[L("nslookup"), P(ParamKind::Word)],
        "Resolve a name via DNS",
        NSLOOKUP,
    );
    pc.add(
        &[L("nslookup"), P(ParamKind::Word), P(ParamKind::Ipv4)],
        "Resolve a name via a specific DNS server",
        NSLOOKUP,
    );
    pc.add(
        &[L("ping"), P(ParamKind::Word)],
        "Send ICMP echo requests to an IPv4 address or hostname",
        PING,
    );
    pc.add(&[L("arp")], "Show the ARP cache", ARP_PC);
    pc.add(&[L("arp"), L("-a")], "Show the ARP cache", ARP_PC);
    pc.add(
        &[L("show"), L("interfaces")],
        "Interface status and counters",
        SHOW_INTERFACES,
    );
    pc.add(&[L("exit")], "Close the console", EXIT);

    iface.add(
        &[L("no"), L("switchport")],
        "Convert to a routed interface",
        crate::channel::ROUTED,
    );
    iface.add(
        &[L("switchport")],
        "Return to Layer 2 switching",
        crate::channel::BRIDGED,
    );
    crate::secure::register(&mut global, &mut iface);
    iface.add(
        &[L("mtu"), P(ParamKind::Number)],
        "Maximum Ethernet payload 1500-9216 bytes",
        crate::physical::FRAME_MTU,
    );
    iface.add(
        &[L("no"), L("mtu")],
        "Restore Ethernet MTU",
        crate::physical::RESET_MTU,
    );
    crate::span::register(&mut global);
    crate::inspection::register(&mut global, &mut iface);
    let mut channel_config = iface.clone();
    channel_config.add(
        &[L("port-channel"), L("min-links"), P(ParamKind::Number)],
        "Require synchronized LACP members before forwarding",
        MIN_LINKS,
    );
    channel_config.add(
        &[L("no"), L("port-channel"), L("min-links")],
        "Allow one synchronized member",
        NO_MIN_LINKS,
    );
    ModeTables {
        user_exec: user,
        priv_exec: priv_,
        global_config: global,
        channel_config,
        interface_config: iface,
        ospf_config,
        rip_config: rip,
        dhcp6_pool_config: crate::ipv6::pool_table(),
        dhcp_pool_config: pool,
        line_config: line,
        svi_config: svi,
        mst_config: crate::mst::table(),
        vlan_config: vlan,
        pc_console: pc,
    }
}

fn add_switch_show(t: &mut Node) {
    crate::secure::show(t);
    crate::span::show(t);
    crate::inspection::show(t);
    for (name, h) in [("lacp", SHOW_LACP_NEIGHBOR), ("pagp", SHOW_PAGP_NEIGHBOR)] {
        t.add(
            &[L("show"), L(name), L("neighbor")],
            "Show received partner identities and age",
            h,
        );
    }
    t.add(
        &[L("show"), L("etherchannel"), L("summary")],
        "Logical channel membership",
        SHOW_CHANNEL,
    );
    t.add(
        &[L("show"), L("ip"), L("dhcp"), L("snooping")],
        "DHCP trust policy and leases",
        SHOW_SNOOP,
    );
    t.add(
        &[L("show"), L("ip"), L("dhcp"), L("snooping"), L("binding")],
        "Observed DHCP leases",
        SHOW_SNOOP,
    );
    t.add(
        &[
            L("show"),
            L("spanning-tree"),
            L("vlan"),
            Token::Param(ParamKind::Number),
        ],
        "Inspect one VLAN instance",
        SHOW_TREE_VLAN,
    );
    t.add(
        &[L("show"), L("spanning-tree")],
        "Common tree root, path cost and port roles",
        SHOW_TREE,
    );
    t.add(
        &[L("show"), L("port-security")],
        "Secure MAC counts and violations",
        SHOW_SECURITY,
    );
    t.add(
        &[L("show"), L("interfaces"), L("trunk")],
        "Native VLAN and allowed VLANs",
        SHOW_TRUNK,
    );
    use Token::Lit as L;
    t.add(
        &[L("show"), L("mac"), L("address-table")],
        "MAC address table",
        SHOW_MAC_TABLE,
    );
    t.add(
        &[L("show"), L("mac-address-table")],
        "MAC address table",
        SHOW_MAC_TABLE,
    );
    t.add(
        &[L("show"), L("vlan"), L("brief")],
        "VLAN database",
        SHOW_VLAN_BRIEF,
    );
}

fn add_router_show(t: &mut Node) {
    crate::ospf::show(t);
    t.add(
        &[L("show"), L("ip"), L("protocols")],
        "RIP timers and configured networks",
        SHOW_RIP,
    );
    crate::acl::show(t);
    t.add(
        &[L("show"), L("ip"), L("dhcp"), L("relay")],
        "Show DHCP helper addresses",
        SHOW_HELPERS,
    );
    use Token::{Lit as L, Param as P};
    t.add(
        &[L("show"), L("ip"), L("route")],
        "IPv4 routing table",
        SHOW_IP_ROUTE,
    );
    t.add(&[L("show"), L("arp")], "ARP cache", SHOW_ARP);
    t.add(&[L("show"), L("ip"), L("arp")], "ARP cache", SHOW_ARP);
    t.add(
        &[L("show"), L("ip"), L("dhcp"), L("binding")],
        "DHCP bindings",
        SHOW_DHCP_BINDING,
    );
    t.add(
        &[L("show"), L("ip"), L("host"), L("table")],
        "Static DNS host table",
        SHOW_IP_HOST,
    );
    t.add(
        &[L("show"), L("interfaces"), P(ParamKind::Interface)],
        "One interface",
        SHOW_IFACE_ONE,
    );
}

// ----------------------------------------------------------------------
// Device access helpers
// ----------------------------------------------------------------------

pub fn with_router<T>(host: &mut dyn CliHost, f: impl FnOnce(&mut Router) -> T) -> Option<T> {
    let node = host.node();
    let net = host.network();
    net.device_as_mut::<Router>(node).map(f)
}

pub fn with_switch<T>(host: &mut dyn CliHost, f: impl FnOnce(&mut Switch) -> T) -> Option<T> {
    let node = host.node();
    let net = host.network();
    net.device_as_mut::<Switch>(node).map(f)
}

pub fn with_pc<T>(host: &mut dyn CliHost, f: impl FnOnce(&mut Pc) -> T) -> Option<T> {
    let node = host.node();
    let net = host.network();
    net.device_as_mut::<Pc>(node).map(f)
}

/// The device kind of the session's node.
pub fn device_kind(host: &mut dyn CliHost) -> DeviceKind {
    let node = host.node();
    let net = host.network();
    match net.device(node) {
        Some(d) => match d.kind_name() {
            "Router" => DeviceKind::Router,
            "Switch" => DeviceKind::Switch,
            _ => DeviceKind::Pc,
        },
        None => DeviceKind::Pc,
    }
}

/// Formats a MAC in Cisco dotted style.
pub fn cisco_mac(mac: MacAddr) -> String {
    mac.to_cisco_string()
}

/// Resolves an interface argument to a port index on the current device.
pub fn resolve_iface(host: &mut dyn CliHost, name: &str) -> Option<u16> {
    let node = host.node();
    let net = host.network();
    if let Some(r) = net.device_as::<Router>(node) {
        return r.stack.logical_port(name);
    }
    net.device(node)
        .map(|d| sund_devices::naming::resolve_port(d.ports(), name))
        .unwrap_or(None)
}

/// The full interface list of the current device.
#[allow(dead_code)]
pub fn ports_of(host: &mut dyn CliHost) -> Vec<sund_sim::device::PortDesc> {
    let node = host.node();
    let net = host.network();
    net.device(node)
        .map(|d| d.ports().to_vec())
        .unwrap_or_default()
}

/// Runs a ping to completion and returns the outcome. Schedules the ping
/// through the device and drives the simulation until it finishes.
pub fn run_ping(host: &mut dyn CliHost, dst: Ipv4Addr) -> Result<OutcomeView, String> {
    use sund_protocols::ping::PingOutcome;
    let node = host.node();
    let net = host.network();
    let id = net
        .act_on_device(node, |dev, ctx| {
            if let Some(pc) = dev.as_any_mut().downcast_mut::<Pc>() {
                pc.ping(ctx, dst).ok()
            } else if let Some(sw) = dev.as_any_mut().downcast_mut::<Switch>() {
                sw.ping(ctx, dst).ok()
            } else {
                dev.as_any_mut()
                    .downcast_mut::<Router>()?
                    .ping(ctx, dst)
                    .ok()
            }
        })
        .flatten()
        .ok_or_else(|| format!("ping to {dst} could not start (check interface and route)"))?;
    if !net.run_until_done(APP_MAX_EVENTS, |n| {
        n.device_as::<Pc>(node)
            .map(|p| &p.stack)
            .or_else(|| n.device_as::<Router>(node).map(|r| &r.stack))
            .or_else(|| {
                n.device_as::<Switch>(node)?
                    .kernel
                    .svis
                    .as_ref()
                    .map(|s| &s.stack)
            })
            .is_some_and(|s| !s.ping_sessions.iter().any(|p| p.id == id))
    }) {
        return Err("Ping exceeded the event budget".into());
    }
    // Finish co-timed probe timers so stepping and synchronous execution agree.
    net.run_bounded(std::time::Duration::ZERO, APP_MAX_EVENTS);
    let outcome: Option<PingOutcome> = net
        .act_on_device(node, |dev, _ctx| {
            if let Some(pc) = dev.as_any().downcast_ref::<Pc>() {
                pc.stack.last_outcome_for(dst).cloned()
            } else if let Some(r) = dev.as_any().downcast_ref::<Router>() {
                r.stack.last_outcome_for(dst).cloned()
            } else if let Some(sw) = dev.as_any().downcast_ref::<Switch>() {
                sw.kernel
                    .svis
                    .as_ref()?
                    .stack
                    .last_outcome_for(dst)
                    .cloned()
            } else {
                None
            }
        })
        .flatten();
    outcome
        .map(|outcome| OutcomeView { dst, outcome })
        .ok_or_else(|| format!("ping to {dst} did not complete"))
}

/// Event budget for application commands (DHCP/DNS). The state machines
/// are bounded, so this is generous without allowing a runaway run.
const APP_MAX_EVENTS: usize = 100_000;

/// Runs a DHCP acquisition to completion on the current PC/router.
pub fn run_dhcp(host: &mut dyn CliHost) -> Result<DhcpAttemptResult, String> {
    let node = host.node();
    let net = host.network();
    let started = net.act_on_device(node, |dev, ctx| {
        if let Some(pc) = dev.as_any_mut().downcast_mut::<Pc>() {
            pc.stack.dhcp_start(ctx, 0)
        } else if let Some(r) = dev.as_any_mut().downcast_mut::<Router>() {
            r.stack.dhcp_start(ctx, 0)
        } else {
            Err("this device has no DHCP client".to_string())
        }
    });
    let id = started.ok_or_else(|| "device is not attached to the simulation".to_string())??;
    if !net.run_until_done(APP_MAX_EVENTS, |n| {
        n.device_as::<Pc>(node)
            .map(|p| &p.stack)
            .or_else(|| n.device_as::<Router>(node).map(|r| &r.stack))
            .is_some_and(|s| !s.dhcp_sessions.iter().any(|x| x.session.xid() == id))
    }) {
        return Err("DHCP did not settle".to_string());
    }
    // Keep the PC console's DNS view in sync with the advertised servers.
    net.act_on_device(node, |dev, _ctx| {
        if let Some(pc) = dev.as_any_mut().downcast_mut::<Pc>()
            && let Some(result) = pc.stack.last_dhcp_result()
            && let Some(outcome) = &result.outcome
        {
            pc.dns_server = outcome.dns.first().copied();
        }
    });
    net.act_on_device(node, |dev, _ctx| {
        if let Some(pc) = dev.as_any().downcast_ref::<Pc>() {
            pc.stack.last_dhcp_result().cloned()
        } else if let Some(r) = dev.as_any().downcast_ref::<Router>() {
            r.stack.last_dhcp_result().cloned()
        } else {
            None
        }
    })
    .flatten()
    .ok_or_else(|| "DHCP produced no result".to_string())
}

/// Runs one DNS `A` lookup to completion. `server` defaults to the PC's
/// configured DNS server.
pub fn run_nslookup(
    host: &mut dyn CliHost,
    name: &str,
    server: Option<Ipv4Addr>,
) -> Result<DnsLookupResult, String> {
    let node = host.node();
    let net = host.network();
    let configured = net
        .act_on_device(node, |dev, _ctx| {
            if let Some(pc) = dev.as_any().downcast_ref::<Pc>() {
                pc.dns_server
            } else {
                None
            }
        })
        .flatten();
    let Some(server) = server.or(configured) else {
        return Err("no DNS server configured (ipconfig /dns <ip>)".to_string());
    };
    let started = net.act_on_device(node, |dev, ctx| {
        if let Some(pc) = dev.as_any_mut().downcast_mut::<Pc>() {
            pc.stack.dns_start(ctx, server, name)
        } else if let Some(r) = dev.as_any_mut().downcast_mut::<Router>() {
            r.stack.dns_start(ctx, server, name)
        } else {
            Err("this device has no DNS client".to_string())
        }
    });
    let id = started.ok_or_else(|| "device is not attached to the simulation".to_string())??;
    if !net.run_until_done(APP_MAX_EVENTS, |n| {
        n.device_as::<Pc>(node)
            .map(|p| &p.stack)
            .or_else(|| n.device_as::<Router>(node).map(|r| &r.stack))
            .is_some_and(|s| !s.dns_queries.iter().any(|x| x.session.id() == id))
    }) {
        return Err("DNS lookup did not settle".to_string());
    }
    net.act_on_device(node, |dev, _ctx| {
        if let Some(pc) = dev.as_any().downcast_ref::<Pc>() {
            pc.stack.last_dns_result_for(name).cloned()
        } else if let Some(r) = dev.as_any().downcast_ref::<Router>() {
            r.stack.last_dns_result_for(name).cloned()
        } else {
            None
        }
    })
    .flatten()
    .ok_or_else(|| format!("DNS lookup for {name} produced no result"))
}

/// Rendered ping outcome for the console.
pub struct OutcomeView {
    pub dst: Ipv4Addr,
    pub outcome: sund_protocols::ping::PingOutcome,
}

impl OutcomeView {
    /// IOS-style marks: `!` reply, `.` timeout, `U` unreachable.
    pub fn marks(&self) -> String {
        self.outcome
            .probes
            .iter()
            .map(|p| match p {
                sund_protocols::ping::ProbeResult::Reply { .. } => '!',
                sund_protocols::ping::ProbeResult::Timeout => '.',
                sund_protocols::ping::ProbeResult::Error => 'U',
            })
            .collect()
    }

    /// Windows-style lines (PC console).
    pub fn windows_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.outcome.probes {
            match p {
                sund_protocols::ping::ProbeResult::Reply { rtt, ttl } => {
                    out.push(format!(
                        "Reply from {}: bytes=32 time={}ms TTL={}",
                        self.dst,
                        rtt.as_millis().max(1),
                        ttl
                    ));
                }
                sund_protocols::ping::ProbeResult::Timeout => {
                    out.push("Request timed out.".to_string());
                }
                sund_protocols::ping::ProbeResult::Error => {
                    out.push(format!("Destination host unreachable from {}.", self.dst));
                }
            }
        }
        let loss = if self.outcome.sent == 0 {
            0
        } else {
            100 - (self.outcome.received * 100 / self.outcome.sent)
        };
        out.push(format!(
            "Packets: Sent = {}, Received = {}, Lost = {} ({}% loss)",
            self.outcome.sent,
            self.outcome.received,
            self.outcome.sent - self.outcome.received,
            loss
        ));
        out
    }
}

/// Uptime string from virtual time.
pub fn uptime_string(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    if secs < 60 {
        format!("{secs} seconds")
    } else if secs < 3600 {
        format!("{} minutes {} seconds", secs / 60, secs % 60)
    } else {
        format!("{} hours {} minutes", secs / 3600, (secs % 3600) / 60)
    }
}

/// Renders `show ip interface brief` body rows for the current device.
pub fn ip_interface_brief_rows(host: &mut dyn CliHost) -> Vec<(String, String, String, String)> {
    let mut rows = Vec::new();
    match device_kind(host) {
        DeviceKind::Router => {
            with_router(host, |r| {
                for i in r.stack.configured_interfaces() {
                    let (status, proto) = if i.admin_up && !r.stack.operational(i.port) {
                        ("down", "down")
                    } else {
                        i.brief_status_pair()
                    };
                    rows.push((
                        i.name.clone(),
                        i.ip.map(|a| a.to_string())
                            .unwrap_or_else(|| "unassigned".into()),
                        status.to_string(),
                        proto.to_string(),
                    ));
                }
            });
        }
        DeviceKind::Switch => {
            let node = host.node();
            host.network().act_on_device(node, |dev, ctx| {
                let k = &mut dev.as_any_mut().downcast_mut::<Switch>().unwrap().kernel;
                k.sync_svis(ctx);
                if let Some(s) = &k.svis {
                    for (&key, &idx) in &s.routed {
                        use sund_devices::svi::Routed;
                        let enabled = match key {
                            Routed::Physical(j) if k.routed_key(j) == Some(key) => {
                                k.ports[j as usize].admin_up
                            }
                            Routed::Bundle(g)
                                if k.channels
                                    .members(g)
                                    .iter()
                                    .any(|&j| k.ports[j as usize].routed) =>
                            {
                                !k.channels.disabled.contains(&g)
                            }
                            _ => continue,
                        };
                        let i = s.stack.interface(idx).unwrap();
                        rows.push((
                            i.name.clone(),
                            i.ip.map_or_else(|| "unassigned".into(), |ip| ip.to_string()),
                            if !enabled {
                                "administratively down"
                            } else if i.admin_up {
                                "up"
                            } else {
                                "down"
                            }
                            .into(),
                            if i.admin_up { "up" } else { "down" }.into(),
                        ));
                    }
                    for (&v, &idx) in &s.vlans {
                        let i = s.stack.interface(idx).unwrap();
                        let status = if i.admin_up {
                            "up"
                        } else if s.enabled.contains(&v) {
                            "down"
                        } else {
                            "administratively down"
                        };
                        rows.push((
                            i.name.clone(),
                            i.ip.map_or_else(|| "unassigned".into(), |ip| ip.to_string()),
                            status.into(),
                            if i.admin_up { "up" } else { "down" }.into(),
                        ));
                    }
                }
            });
        }
        _ => {
            with_pc(host, |pc| {
                if let Some(i) = pc.stack.interface(0) {
                    let (status, proto) = i.brief_status_pair();
                    rows.push((
                        i.name.clone(),
                        i.ip.map(|a| a.to_string())
                            .unwrap_or_else(|| "unassigned".into()),
                        status.to_string(),
                        proto.to_string(),
                    ));
                }
            });
        }
    }
    rows
}

// ----------------------------------------------------------------------
// Individual show helpers used by session.rs
// ----------------------------------------------------------------------

/// The routing table rendered IOS-style.
pub fn ip_route_rows(host: &mut dyn CliHost) -> Vec<String> {
    if with_routing_stack(host, |stack| !stack.forwarding) == Some(true) {
        return vec!["IP routing disabled".into()];
    }
    // Gather table data first (device borrows), then render.
    struct Row {
        kind: sund_devices::ip_stack::RouteKind,
        dst: Ipv4Addr,
        mask: Ipv4Addr,
        gateway: Option<Ipv4Addr>,
        distance: u8,
        metric: u32,
        iface_name: String,
    }
    let rows: Vec<Row> = with_routing_stack(host, |stack| {
        let mut rows = Vec::new();
        for rt in stack.installed_routes() {
            rows.push(Row {
                metric: if rt.kind == sund_devices::RouteKind::Ospf {
                    stack
                        .ospf
                        .as_ref()
                        .and_then(|p| p.cost(rt.dst, rt.mask))
                        .unwrap_or_default()
                } else {
                    stack
                        .rip
                        .as_ref()
                        .and_then(|rip| rip.metric(rt.dst, rt.mask))
                        .unwrap_or_default()
                        .into()
                },
                kind: rt.kind,
                dst: rt.dst,
                mask: rt.mask,
                gateway: rt.gateway,
                distance: rt.distance,
                iface_name: stack
                    .interface(rt.out_iface)
                    .map(|i| i.name.clone())
                    .unwrap_or_default(),
            });
        }
        rows
    })
    .unwrap_or_default();
    let has_default = rows
        .iter()
        .any(|rt| rt.dst == Ipv4Addr::UNSPECIFIED && rt.mask == Ipv4Addr::UNSPECIFIED);

    let mut lines = vec![
        "Codes: C - connected, S - static, R - RIP, O - OSPF".to_string(),
        if has_default {
            "Gateway of last resort is set".to_string()
        } else {
            "Gateway of last resort is not set".to_string()
        },
    ];
    for rt in rows
        .iter()
        .filter(|rt| rt.kind == sund_devices::ip_stack::RouteKind::Connected)
    {
        lines.push(format!(
            "C    {}/{} is directly connected, {}",
            rt.dst,
            prefix_len(rt.mask),
            rt.iface_name
        ));
    }
    for rt in rows.iter().filter(|rt| {
        matches!(
            rt.kind,
            sund_devices::RouteKind::Rip | sund_devices::RouteKind::Ospf
        )
    }) {
        lines.push(format!(
            "{}    {}/{} [{}/{}] via {}, {}",
            if rt.kind == sund_devices::RouteKind::Rip {
                "R"
            } else {
                "O"
            },
            rt.dst,
            prefix_len(rt.mask),
            rt.distance,
            rt.metric,
            rt.gateway.unwrap(),
            rt.iface_name
        ));
    }
    for rt in rows
        .iter()
        .filter(|rt| rt.kind == sund_devices::ip_stack::RouteKind::Static)
    {
        match rt.gateway {
            Some(g) => lines.push(format!(
                "S    {}/{} [{}/0] via {}",
                rt.dst,
                prefix_len(rt.mask),
                rt.distance,
                g
            )),
            None => lines.push(format!(
                "S    {}/{} [{}/0] is directly connected, {}",
                rt.dst,
                prefix_len(rt.mask),
                rt.distance,
                rt.iface_name
            )),
        }
    }
    lines
}

#[allow(dead_code)]
fn iface_name(host: &mut dyn CliHost, port: u16) -> Option<String> {
    let node = host.node();
    let net = host.network();
    net.device(node)
        .and_then(|d| d.ports().get(port as usize))
        .map(|p| p.name.clone())
}

pub fn prefix_len(mask: Ipv4Addr) -> u8 {
    mask.octets().iter().map(|b| b.count_ones() as u8).sum()
}

/// ARP rows for routers and PCs.
pub fn arp_rows(host: &mut dyn CliHost) -> Vec<(String, String, String, String, String)> {
    // (address, age, mac, type, interface)
    let now = host.network().now();
    let kind = device_kind(host);
    let mut rows: Vec<(String, String, String, String, String)> = Vec::new();
    match kind {
        DeviceKind::Router | DeviceKind::Switch => {
            with_routing_stack(host, |stack| {
                for (ip, e) in stack.arp.iter() {
                    let age = now.as_duration().saturating_sub(e.learned_at);
                    let iface = stack
                        .interface(e.port)
                        .map(|i| i.name.clone())
                        .unwrap_or_default();
                    rows.push((
                        ip.to_string(),
                        format!("{}", age.as_secs().min(9999)),
                        cisco_mac(e.mac),
                        "ARPA".to_string(),
                        iface,
                    ));
                }
            });
        }
        _ => {
            with_pc(host, |pc| {
                for (ip, e) in pc.stack.arp.iter() {
                    let iface = pc
                        .stack
                        .interface(e.port)
                        .map(|i| i.name.clone())
                        .unwrap_or_default();
                    rows.push((
                        ip.to_string(),
                        "dynamic".to_string(),
                        cisco_mac(e.mac),
                        "dynamic".to_string(),
                        iface,
                    ));
                }
            });
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

/// Interface detail lines for `show interfaces`.
pub fn interface_detail(host: &mut dyn CliHost, port: u16) -> Vec<String> {
    if let Some(Some(lines)) = with_router(host, |r| {
        let sub = r.stack.dot1q.get(&port)?;
        let i = r.stack.interface(port)?;
        Some(vec![
            format!(
                "{} is {}",
                i.name,
                if r.stack.operational(port) {
                    "up"
                } else {
                    "down"
                }
            ),
            format!(
                "  802.1Q VLAN {}{}",
                sub.vlan.map_or("unassigned".into(), |v| v.to_string()),
                if sub.native { " native" } else { "" }
            ),
            format!(
                "  {} packets input, {} packets output",
                i.counters.packets_in, i.counters.packets_out
            ),
        ])
    }) {
        return lines;
    }
    // Phase 1: static port facts (single network borrow).
    let (name, state, ptype, is_switch) = {
        let node = host.node();
        let net = host.network();
        let Some(dev) = net.device(node) else {
            return Vec::new();
        };
        let Some(pdesc) = dev.ports().get(port as usize) else {
            return Vec::new();
        };
        let (status, proto) = match dev.port_state(port) {
            sund_sim::device::PortState::Up => ("up", "up"),
            sund_sim::device::PortState::AdminDown => ("administratively down", "down"),
            sund_sim::device::PortState::Down => ("up", "down"),
        };
        (
            pdesc.name.clone(),
            (status, proto),
            pdesc.port_type,
            dev.kind_name() == "Switch",
        )
    };

    let node = host.node();
    let physical = host.network().physical_link(node, port).map(|l| {
        (
            l.rate,
            l.half,
            l.collisions,
            l.excessive_drops,
            l.late_drops[usize::from(l.b == (node.0, port))],
        )
    });
    let state = if state.0 == "up" && physical.is_some_and(|(rate, ..)| rate == 0) {
        ("down", "down")
    } else {
        state
    };
    let mut lines = vec![
        format!("{name} is {}", state.0),
        format!("  {} protocol is {}", ptype.short_name(), state.1),
    ];

    if let Some((_, _, collisions, drops, late)) = physical {
        lines.push(format!(
            "  {collisions} collisions, {drops} excessive collision drops, {late} late collisions"
        ));
    }
    if let Some((rate, half, ..)) = physical
        && matches!(
            ptype,
            sund_sim::device::PortType::Ethernet | sund_sim::device::PortType::GigabitEthernet
        )
    {
        lines.push(if rate == 0 {
            "  Ethernet negotiation failed".into()
        } else {
            format!(
                "  {}-duplex, {} Mb/s",
                if half { "Half" } else { "Full" },
                rate / 1_000_000
            )
        });
    }
    if is_switch {
        let mtu = host
            .network()
            .device(node)
            .unwrap()
            .ethernet(port)
            .mtu
            .map_or_else(|| "automatic".into(), |n| format!("{n} bytes"));
        let p = with_switch(host, |s| s.kernel.ports.get(port as usize).cloned()).flatten();
        if let Some(p) = p {
            lines.push(format!(
                "  Description: {}",
                if p.description.is_empty() {
                    "(none)"
                } else {
                    &p.description
                }
            ));
            lines.push(format!("  MTU {mtu}, BW {} Kbit", p.bandwidth_bps / 1000));
            lines.push(format!(
                "  address is {} (bia {})",
                cisco_mac(p.mac),
                cisco_mac(p.mac)
            ));
            lines.push(format!(
                "  {} packets input, {} bytes",
                p.counters.packets_in, p.counters.bytes_in
            ));
            lines.push(format!(
                "  {} packets output, {} bytes",
                p.counters.packets_out, p.counters.bytes_out
            ));
        }
        return lines;
    }

    // PC or Router: use the IP stack interface.
    let node = host.node();
    let data = host
        .network()
        .act_on_device(node, |dev, _ctx| {
            if let Some(pc) = dev.as_any().downcast_ref::<Pc>() {
                pc.stack
                    .interface(port)
                    .map(|i| (i.clone(), i.counters, pc.stack.mtu(port)))
            } else if let Some(r) = dev.as_any().downcast_ref::<Router>() {
                r.stack
                    .interface(port)
                    .map(|i| (i.clone(), i.counters, r.stack.mtu(port)))
            } else {
                None
            }
        })
        .flatten();
    if let Some((iface, c, mtu)) = data {
        lines.push(format!(
            "  Description: {}",
            if iface.description.is_empty() {
                "(none)"
            } else {
                &iface.description
            }
        ));
        lines.push(format!(
            "  MTU {mtu} bytes, BW {} Kbit",
            iface.bandwidth_bps / 1000
        ));
        lines.push(format!(
            "  Internet address is {}/{}",
            iface
                .ip
                .map(|a| a.to_string())
                .unwrap_or_else(|| "unassigned".into()),
            iface
                .mask
                .map(|m| prefix_len(m).to_string())
                .unwrap_or_default()
        ));
        lines.push(format!(
            "  address is {} (bia {})",
            cisco_mac(iface.mac),
            cisco_mac(iface.mac)
        ));
        lines.push(format!(
            "  {} packets input, {} bytes",
            c.packets_in, c.bytes_in
        ));
        lines.push(format!(
            "  {} packets output, {} bytes",
            c.packets_out, c.bytes_out
        ));
    }
    lines
}

/// Share verification and configuration across routed ports and VLAN interfaces.
pub fn with_routing_stack<T>(
    host: &mut dyn CliHost,
    f: impl FnOnce(&mut sund_devices::IpStack) -> T,
) -> Option<T> {
    let node = host.node();
    host.network()
        .act_on_device(node, |d, c| {
            if let Some(r) = d.as_any_mut().downcast_mut::<Router>() {
                return Some(f(&mut r.stack));
            }
            let k = &mut d.as_any_mut().downcast_mut::<Switch>()?.kernel;
            k.sync_svis(c);
            Some(f(&mut k.svis.as_mut()?.stack))
        })
        .flatten()
}
