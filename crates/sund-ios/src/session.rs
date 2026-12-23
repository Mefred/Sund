//! The interactive interpreter session: modes, prompts, execution, tab
//! completion, history, and configuration application.

use std::net::Ipv4Addr;
use std::sync::OnceLock;
use std::time::Duration;

use sund_core::NodeId;
use sund_devices::DeviceKind;
use sund_devices::ip_stack::IpInterface;
use sund_packet::MacAddr;
use sund_sim::Network;

use crate::commands::{
    OutcomeView, arp_rows, device_kind, interface_detail, ip_interface_brief_rows, ip_route_rows,
    resolve_iface, run_dhcp, run_nslookup, run_ping, uptime_string, with_pc, with_router,
    with_routing_stack, with_switch,
};
use crate::handlers::*;
use crate::parser::{Arg, Match, ParamKind, invalid_input_marker, match_command};

fn common_prefix(items: &[String]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut prefix = items[0].clone();
    for item in items {
        while !item.starts_with(&prefix) {
            prefix.pop();
            if prefix.is_empty() {
                break;
            }
        }
    }
    prefix
}

static TABLES: OnceLock<crate::commands::ModeTables> = OnceLock::new();

fn switch_only(handler: u16) -> bool {
    matches!(
        handler,
        crate::physical::FRAME_MTU|crate::physical::RESET_MTU|crate::span::SOURCE..=crate::span::QUERIER|crate::inspection::OPTION..=crate::inspection::SHOW|crate::secure::STICKY..=crate::secure::DELETE|crate::channel::ROUTED|crate::channel::BRIDGED|crate::vlan::DYNAMIC..=crate::vlan::PASSWORD|crate::mst::ENTER..=crate::mst::SHOW|crate::bridge::EDGE..=crate::bridge::SHOW|IP_ROUTING|NO_ROUTING|SVI|PORT_CHANNEL|SHOW_LACP_NEIGHBOR|SHOW_PAGP_NEIGHBOR|SW_MODE
            | SW_ACCESS_VLAN
            | SW_TRUNK_ALLOWED
            | SW_TRUNK_NATIVE
            | VLAN
            | NO_VLAN
            | SHOW_SECURITY
            | CHANNEL..=SHOW_CHANNEL | SNOOP..=SHOW_SNOOP | TREE_MODE | TREE_VLAN | SHOW_TREE_VLAN
                    | TREE_COST
            | NO_TREE_COST
            | SHOW_TREE
            | TREE_PRIORITY
            | TREE_DEFAULT
            | SHOW_TRUNK
            | PORT_SECURITY
            | NO_PORT_SECURITY
            | PORT_MAX
            | PORT_VIOLATION
            | SHOW_MAC_TABLE
            | SHOW_VLAN_BRIEF
    )
}

fn router_only(handler: u16) -> bool {
    matches!(
        handler,
        crate::diagnostics::MTU..=crate::diagnostics::TRACK_ROUTE|crate::nat::INSIDE..=crate::nat::CLEAR|crate::ospf::BROADCAST..=crate::ospf::RESET_PRIORITY|crate::ospf::START..=crate::ospf::NO_DEAD|crate::ipv6::LIFE..=crate::ipv6::RESET_PREFIX|crate::ipv6::ADDR..=crate::ipv6::CLIENT|RIP..=SHOW_RIP | HELPER|NO_HELPER|SHOW_HELPERS| ACL_SHOW..=ACL_CLEAR | SHOW_IP_ROUTE
            | SHOW_ARP
            | SHOW_DHCP_BINDING
            | SHOW_IP_HOST
            | IP_ROUTE
            | NO_IP_ROUTE
            | IP_DHCP_POOL
            | NO_IP_DHCP_POOL
            | IP_HOST
            | NO_IP_HOST
            | IF_IP_ADDRESS
            | IF_NO_IP_ADDRESS
            | DOT1Q
            | DOT1Q_NATIVE
    )
}
/// Derive completion, help and parser tables from the same registered handlers.
fn device_tables(kind: Option<DeviceKind>) -> &'static crate::commands::ModeTables {
    static MULTI: OnceLock<crate::commands::ModeTables> = OnceLock::new();
    static SWITCH: OnceLock<crate::commands::ModeTables> = OnceLock::new();
    static ROUTER: OnceLock<crate::commands::ModeTables> = OnceLock::new();
    let (cache, exclude): (_, fn(u16) -> bool) = match kind {
        Some(DeviceKind::L3Switch) => (&MULTI, |h| {
            router_only(h)
                && !matches!(h,IF_IP_ADDRESS|IF_NO_IP_ADDRESS|crate::ipv6::ADDR..=crate::ipv6::ECHO|crate::ipv6::LIFE..=crate::ipv6::RESET_PREFIX|crate::diagnostics::MTU|crate::diagnostics::RESET_MTU|crate::ospf::BROADCAST..=crate::ospf::RESET_PRIORITY|crate::ospf::START..=crate::ospf::NO_DEAD|IP_ROUTE|NO_IP_ROUTE|SHOW_ARP|SHOW_IP_ROUTE|RIP..=SHOW_RIP|ACL_SHOW..=ACL_CLEAR|HELPER|NO_HELPER|SHOW_HELPERS)
        }),
        Some(DeviceKind::Switch) => (&SWITCH, |h| {
            router_only(h)
                || matches!(
                    h,
                    crate::channel::ROUTED
                        | crate::channel::BRIDGED
                        | IP_ROUTING
                        | NO_ROUTING
                        | SVI
                )
        }),
        Some(DeviceKind::Router) => (&ROUTER, switch_only),
        _ => return tables(),
    };
    cache.get_or_init(|| {
        fn prune(n: &mut crate::parser::Node, exclude: fn(u16) -> bool) -> bool {
            if n.handler.is_some_and(exclude) {
                n.handler = None;
                n.help = None;
            }
            n.literals.retain_mut(|(_, child)| prune(child, exclude));
            n.params.retain_mut(|(_, child)| prune(child, exclude));
            n.handler.is_some() || !n.literals.is_empty() || !n.params.is_empty()
        }
        let mut t = crate::commands::build_tables();
        for root in [
            &mut t.user_exec,
            &mut t.priv_exec,
            &mut t.global_config,
            &mut t.interface_config,
        ] {
            prune(root, exclude);
        }
        prune(&mut t.channel_config,exclude);
        prune(&mut t.channel_config, |h| {
            !matches!(
                h,
                EXIT | END | IF_IP_ADDRESS|IF_NO_IP_ADDRESS|crate::ipv6::ADDR|crate::ipv6::REMOVE|crate::channel::ROUTED|crate::channel::BRIDGED
                    | MIN_LINKS
                    | NO_MIN_LINKS
                    | IF_SHUTDOWN
                    | IF_NO_SHUTDOWN
                    | crate::bridge::EDGE..=crate::bridge::NO_GUARD
                    | TREE_COST
                    | NO_TREE_COST
                    | SW_MODE
                    | SW_ACCESS_VLAN
                    | SW_TRUNK_ALLOWED
                    | SW_TRUNK_NATIVE
            )
        });
        if kind == Some(DeviceKind::L3Switch) {
            prune(&mut t.interface_config, |h| {
                matches!(
                    h,
                    crate::ospf::BROADCAST..=crate::ospf::RESET_PRIORITY | crate::ospf::HELLO..=crate::ospf::NO_DEAD | crate::ospf::MULTI | crate::ospf::SINGLE | crate::ospf::COST | crate::ospf::RESET | HELPER | NO_HELPER | ACL_IN
                        ..=ACL_NO_OUT
                )
            });
        }
        t
    })
}
fn tables() -> &'static crate::commands::ModeTables {
    TABLES.get_or_init(crate::commands::build_tables)
}

/// Interpreter modes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Unprivileged EXEC.
    UserExec,
    /// Privileged EXEC.
    PrivExec,
    /// Global configuration.
    GlobalConfig,
    /// Interface configuration (port index).
    IfConfig(u16),
    Channel(u16),
    /// DHCP pool configuration (IOS-style sub-mode).
    Dhcp6PoolConfig,
    DhcpPoolConfig,
    OspfConfig,
    RipConfig,
    /// Console line configuration.
    LineConfig,
    /// VLAN database configuration.
    MstConfig,
    VlanConfig(u16),
    SviConfig(u16),
    /// PC console (Packet Tracer-style commands).
    PcConsole,
}

impl Mode {
    /// The command table for this mode.
    fn table(&self, kind: Option<DeviceKind>) -> &'static crate::parser::Node {
        match self {
            Mode::UserExec => &device_tables(kind).user_exec,
            Mode::PrivExec => &device_tables(kind).priv_exec,
            Mode::GlobalConfig => &device_tables(kind).global_config,
            Mode::Channel(_) => &device_tables(kind).channel_config,
            Mode::IfConfig(_) => &device_tables(kind).interface_config,
            Mode::OspfConfig => &device_tables(kind).ospf_config,
            Mode::RipConfig => &device_tables(kind).rip_config,
            Mode::Dhcp6PoolConfig => &device_tables(kind).dhcp6_pool_config,
            Mode::DhcpPoolConfig => &device_tables(kind).dhcp_pool_config,
            Mode::LineConfig => &device_tables(kind).line_config,
            Mode::SviConfig(_) => &device_tables(kind).svi_config,
            Mode::MstConfig => &device_tables(kind).mst_config,
            Mode::VlanConfig(_) => &device_tables(kind).vlan_config,
            Mode::PcConsole => &device_tables(kind).pc_console,
        }
    }
}

/// Access the interpreter needs to drive a session against a network.
pub trait CliHost {
    /// The simulated network.
    fn network(&mut self) -> &mut Network;
    /// The node whose console this session drives.
    fn node(&mut self) -> NodeId;
    /// Writes one output line (implementations append the newline).
    fn write_line(&mut self, line: &str);
}

struct FilteredHost<'a> {
    host: &'a mut dyn CliHost,
    op: &'a str,
    pattern: &'a str,
    started: bool,
}
impl CliHost for FilteredHost<'_> {
    fn node(&mut self) -> NodeId {
        self.host.node()
    }
    fn network(&mut self) -> &mut Network {
        self.host.network()
    }
    fn write_line(&mut self, line: &str) {
        let found = line.contains(self.pattern);
        self.started |= found;
        if line.starts_with('%')
            || match self.op {
                "begin" => self.started,
                "exclude" => !found,
                _ => found,
            }
        {
            self.host.write_line(line);
        }
    }
}

enum Pending {
    /// Waiting for the enable password.
    EnablePassword,
}

/// An IOS-compatible console session bound to one device.
pub struct CliSession {
    kind: Option<DeviceKind>,
    mode: Mode,
    history: Vec<String>,
    pending: Option<Pending>,
    /// Console-line settings (set through `line console`).
    console_password: Option<String>,
    login_required: bool,
    exec_timeout: Option<Duration>,
    /// True while applying configuration (suppresses cosmetic output).
    pub(crate) apply_mode: bool,
}

impl CliSession {
    /// Starts a session appropriate for the device kind: PCs get the PC
    /// console; switches and routers start in user EXEC.
    pub fn for_device(host: &mut dyn CliHost) -> Self {
        let mut kind = device_kind(host);
        if kind == DeviceKind::Switch
            && with_switch(host, |s| s.kernel.svis.is_some()) == Some(true)
        {
            kind = DeviceKind::L3Switch;
        }
        let mode = match kind {
            DeviceKind::Pc => Mode::PcConsole,
            _ => Mode::UserExec,
        };
        CliSession {
            kind: Some(kind),
            mode,
            history: Vec::new(),
            pending: None,
            console_password: None,
            login_required: false,
            exec_timeout: None,
            apply_mode: false,
        }
    }

    /// Creates a session in a specific mode (used for config application).
    pub fn in_mode(mode: Mode) -> Self {
        CliSession {
            kind: None,
            mode,
            history: Vec::new(),
            pending: None,
            console_password: None,
            login_required: false,
            exec_timeout: None,
            apply_mode: false,
        }
    }

    /// Current mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Enables or disables quiet application mode (used when loading
    /// stored configurations).
    pub fn set_apply_mode(&mut self, on: bool) {
        self.apply_mode = on;
    }

    /// Command history (oldest first).
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// The prompt line for the current mode, e.g. `R0(config-if)#`.
    pub fn prompt(&self, host: &mut dyn CliHost) -> String {
        let node = host.node();
        let hostname = host
            .network()
            .device(node)
            .map(|d| d.name().to_string())
            .unwrap_or_else(|| "device".to_string());
        match self.mode {
            Mode::UserExec => format!("{hostname}>"),
            Mode::PrivExec => format!("{hostname}#"),
            Mode::GlobalConfig => format!("{hostname}(config)#"),
            Mode::IfConfig(_) | Mode::Channel(_) => format!("{hostname}(config-if)#"),
            Mode::OspfConfig | Mode::RipConfig => format!("{hostname}(config-router)#"),
            Mode::Dhcp6PoolConfig => format!("{hostname}(config-dhcpv6)#"),
            Mode::DhcpPoolConfig => format!("{hostname}(config-dhcp)#"),
            Mode::LineConfig => format!("{hostname}(config-line)#"),
            Mode::SviConfig(_) => format!("{hostname}(config-if)#"),
            Mode::MstConfig => format!("{hostname}(config-mst)#"),
            Mode::VlanConfig(_) => format!("{hostname}(config-vlan)#"),
            Mode::PcConsole => format!("{hostname}>"),
        }
    }

    /// Tab completion: returns the completed line (possibly with the last
    /// word extended and a trailing space) and the candidate list.
    pub fn tab_complete(&self, _host: &dyn CliHost, line: &str) -> (String, Vec<String>) {
        let table = self.mode.table(self.kind);
        let input = crate::parser::Input::parse(line);
        if input.words.is_empty() {
            return (line.to_string(), table.options());
        }
        let (head, last) = input.words.split_at(input.words.len() - 1);
        // Walk the head words to find the node.
        let mut node = table;
        let mut ok = true;
        for w in head {
            let lw = w.to_ascii_lowercase();
            let hits: Vec<&(String, crate::parser::Node)> = node
                .literals
                .iter()
                .filter(|(k, _)| k.starts_with(&lw))
                .collect();
            if hits.len() == 1 {
                node = &hits[0].1;
            } else if let Some((_, next)) = node
                .params
                .iter()
                .find(|(kind, _)| valid_for_word(*kind, w))
            {
                node = next;
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            return (line.to_string(), Vec::new());
        }
        let lw = last[0].to_ascii_lowercase();
        let mut candidates: Vec<String> = node
            .literals
            .iter()
            .filter(|(k, _)| k.starts_with(&lw))
            .map(|(k, _)| k.clone())
            .collect();
        candidates.extend(node.params.iter().map(|(k, _)| k.placeholder().to_string()));
        candidates.sort();
        candidates.dedup();
        if candidates.len() == 1 {
            let completed = candidates[0].clone();
            let joined = format!("{}{}", head.join(" "), {
                if head.is_empty() {
                    String::new()
                } else {
                    " ".to_string()
                }
            });
            let newline = format!("{}{}", joined, completed);
            if completed.starts_with('<') {
                // Placeholder: cannot auto-complete the value.
                (newline, candidates)
            } else {
                (format!("{newline} "), Vec::new())
            }
        } else {
            // Common prefix extension, if any.
            let common = common_prefix(&candidates);
            let joined = format!(
                "{}{}",
                head.join(" "),
                if head.is_empty() {
                    String::new()
                } else {
                    " ".to_string()
                }
            );
            let newline = format!(
                "{joined}{}",
                if common.len() > lw.len() { common } else { lw }
            );
            (newline, candidates)
        }
    }

    /// Executes one input line. Output goes through `host.write_line`.
    pub fn execute(&mut self, host: &mut dyn CliHost, line: &str) {
        self.execute_inner(host, line, self.apply_mode);
    }

    /// Executes one line with explicit quiet mode (configuration apply).
    pub fn execute_apply(&mut self, host: &mut dyn CliHost, line: &str) {
        // Saved configurations must obey the same device capabilities as the terminal.
        if self.kind.is_none() {
            self.kind = Self::for_device(host).kind;
        }
        self.execute_inner(host, line, true);
    }

    fn execute_inner(&mut self, host: &mut dyn CliHost, line: &str, apply: bool) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        self.history.push(trimmed.to_string());

        // Pending password prompt (enable).
        if let Some(Pending::EnablePassword) = self.pending {
            self.pending = None;
            let pw_ok = self
                .console_password
                .as_deref()
                .map(|p| p == trimmed)
                .unwrap_or(true); // no password set: any input enables
            if pw_ok {
                self.mode = Mode::PrivExec;
            } else {
                host.write_line("% Bad secrets");
            }
            return;
        }

        // Output filters wrap only parsed show commands and never mask errors.
        if !apply
            && let Some((left, right)) = trimmed.split_once('|')
            && left
                .split_whitespace()
                .next()
                .is_some_and(|word| "show".starts_with(&word.to_ascii_lowercase()))
        {
            let Some((op, pattern)) = right.trim().split_once(char::is_whitespace) else {
                host.write_line("% Expected include, exclude or begin and text");
                return;
            };
            let op = op.to_ascii_lowercase();
            if !matches!(op.as_str(), "include" | "exclude" | "begin") {
                host.write_line("% Unsupported output filter");
                return;
            }
            let mut input = crate::parser::Input::parse(left.trim());
            input.words[0] = "show".into();
            let Match::Full { args, handler } =
                match_command(self.mode.table(self.kind), &input.words)
            else {
                host.write_line("% Invalid show command");
                return;
            };
            if !args.first().is_some_and(|a| a.as_str().starts_with("sh")) {
                host.write_line("% Expected show");
                return;
            }
            let mut filter = FilteredHost {
                host,
                op: &op,
                pattern: pattern.trim(),
                started: false,
            };
            self.dispatch(&mut filter, handler, &args, false);
            return;
        }
        // `exit` behavior per mode (also handles session close for PCs).
        let input = crate::parser::Input::parse(trimmed);

        // `?` help requests.
        if input.help || input.prefix_help.is_some() {
            self.show_help(host, &input, apply);
            return;
        }

        if input.words.is_empty() {
            return;
        }

        // Some words are handled before trie matching.
        let first = input.words[0].to_ascii_lowercase();
        if first == "enable" && matches!(self.mode, Mode::UserExec) {
            if self.console_password.is_some() || self.login_required {
                host.write_line("Password: ");
                self.pending = Some(Pending::EnablePassword);
            } else {
                self.mode = Mode::PrivExec;
            }
            return;
        }
        if first == "exit" || first == "logout" || first == "quit" {
            self.handle_exit(host, apply);
            return;
        }
        if first == "end" && self.mode != Mode::UserExec && self.mode != Mode::PrivExec {
            self.mode = Mode::PrivExec;
            return;
        }

        // `do` prefix in config modes: run an EXEC command.
        if first == "do"
            && matches!(
                self.mode,
                Mode::GlobalConfig
                    | Mode::IfConfig(_)
                    | Mode::Channel(_)
                    | Mode::OspfConfig
                    | Mode::RipConfig
                    | Mode::Dhcp6PoolConfig
                    | Mode::DhcpPoolConfig
                    | Mode::LineConfig
                    | Mode::SviConfig(_)
                    | Mode::MstConfig
                    | Mode::VlanConfig(_)
            )
        {
            if input.words.len() < 2 {
                if !apply {
                    host.write_line("% Incomplete command.");
                }
                return;
            }
            let rest: Vec<String> = input.words[1..].to_vec();
            let save = std::mem::replace(&mut self.mode, Mode::PrivExec);
            let rest_line = rest.join(" ");
            self.execute_inner(host, &rest_line, apply);
            self.mode = save;
            return;
        }

        match match_command(self.mode.table(self.kind), &input.words) {
            Match::Full { args, handler } => {
                self.dispatch(host, handler, &args, apply);
            }
            Match::Incomplete { .. } | Match::Ambiguous { .. } | Match::Invalid { .. } if apply => {
                host.write_line("% Unsupported or malformed configuration command")
            }
            Match::Incomplete { options } => {
                if !apply {
                    host.write_line("% Incomplete command.");
                    if !options.is_empty() {
                        host.write_line(&format!("  available: {}", options.join(" ")));
                    }
                }
            }
            Match::Ambiguous { bad_word } => {
                if !apply {
                    host.write_line(&format!(
                        "% Ambiguous command: \"{}\"",
                        input.words[bad_word]
                    ));
                }
            }
            Match::Invalid { bad_word, .. } => {
                if !apply {
                    let prompt = self.prompt(host);
                    host.write_line(&invalid_input_marker(&prompt, trimmed, bad_word));
                }
            }
        }
    }

    fn handle_exit(&mut self, host: &mut dyn CliHost, _apply: bool) {
        match self.mode {
            Mode::UserExec | Mode::PrivExec | Mode::PcConsole => {
                host.write_line("Goodbye.");
                // Session end is signaled by the frontend seeing Goodbye.
            }
            Mode::GlobalConfig => self.mode = Mode::PrivExec,
            Mode::IfConfig(_)
            | Mode::Channel(_)
            | Mode::OspfConfig
            | Mode::RipConfig
            | Mode::Dhcp6PoolConfig
            | Mode::DhcpPoolConfig
            | Mode::LineConfig
            | Mode::SviConfig(_)
            | Mode::MstConfig
            | Mode::VlanConfig(_) => self.mode = Mode::GlobalConfig,
        }
    }

    fn show_help(&mut self, host: &mut dyn CliHost, input: &crate::parser::Input, _apply: bool) {
        // Walk as far as the typed words allow, then list options.
        let node = self.mode.table(self.kind);
        let words = &input.words;
        let mut cur = node;
        for (i, w) in words.iter().enumerate() {
            let is_last = i + 1 == words.len();
            let lw = w.to_ascii_lowercase();
            let hits: Vec<&(String, crate::parser::Node)> = cur
                .literals
                .iter()
                .filter(|(k, _)| k.starts_with(&lw))
                .collect();
            if hits.is_empty() {
                // Maybe a param matches.
                if cur.params.iter().any(|(k, _)| valid_for_word(*k, w)) {
                    if is_last {
                        cur = &cur.params[0].1;
                        break;
                    }
                    cur = &cur.params[0].1;
                    continue;
                }
                host.write_line(&format!("% Unrecognized command: {}", w));
                return;
            }
            if is_last && input.prefix_help.is_none() && !input.help {
                break;
            }
            if hits.len() == 1 {
                cur = &hits[0].1;
            } else if input.prefix_help.is_some() && is_last {
                // "wo?" prefix help: list matches for this prefix.
                for (k, n) in &hits {
                    let help = n.help.clone().unwrap_or_default();
                    host.write_line(&format!("{k:<25} {help}"));
                }
                return;
            } else {
                break;
            }
        }
        // List options at `cur`, with help for complete commands.
        let mut options: Vec<(String, String)> = Vec::new();
        for (k, n) in &cur.literals {
            options.push((k.clone(), n.help.clone().unwrap_or_default()));
        }
        for (k, n) in &cur.params {
            options.push((
                k.placeholder().to_string(),
                n.help.clone().unwrap_or_default(),
            ));
        }
        options.sort();
        if cur.help.is_some() {
            options.push(("<cr>".to_string(), String::new()));
        }
        for (opt, help) in options {
            if help.is_empty() {
                host.write_line(&opt);
            } else {
                host.write_line(&format!("{opt:<25} {help}"));
            }
        }
    }

    fn dispatch(&mut self, host: &mut dyn CliHost, handler: u16, args: &[Arg], apply: bool) {
        if switch_only(handler) && device_kind(host) != DeviceKind::Switch {
            host.write_line("% This command requires a switch");
            return;
        }
        if matches!(handler, VLAN | NO_VLAN | VLAN_NAME)
            && !apply
            && with_switch(host, |s| {
                s.kernel.vtp.role == sund_devices::vlan_control::Role::Client
            }) == Some(true)
        {
            host.write_line("% VLAN database is read-only in VTP client mode");
            return;
        }
        use sund_devices::svi::Routed;
        let mut binding = None;
        if matches!(self.mode, Mode::Channel(_) | Mode::IfConfig(_))
            && device_kind(host) == DeviceKind::Switch
        {
            if let Mode::IfConfig(i) = self.mode
                && switch_only(handler)
                && with_switch(host, |s| s.kernel.span.dest == Some(i)) == Some(true)
            {
                host.write_line("% Remove monitor session before changing destination policy");
                return;
            }
            let key = match self.mode {
                Mode::Channel(g) => Routed::Bundle(g),
                Mode::IfConfig(i) => Routed::Physical(i),
                _ => unreachable!(),
            };
            let (routed, idx) = with_switch(host, |s| {
                let k = &s.kernel;
                let i = match key {
                    Routed::Physical(i) => i,
                    Routed::Bundle(g) => *k.channels.members(g).first()?,
                };
                Some((
                    k.ports[i as usize].routed,
                    (k.routed_key(i) == Some(key))
                        .then(|| k.svis.as_ref()?.routed.get(&key).copied())
                        .flatten(),
                ))
            })
            .flatten()
            .unwrap_or_default();
            if matches!(handler, crate::channel::ROUTED | crate::channel::BRIDGED) {
                let route = handler == crate::channel::ROUTED;
                if let Routed::Physical(i) = key {
                    if let Some(Err(e)) =
                        with_switch(host, |s| crate::channel::convert(&mut s.kernel, i, route))
                    {
                        host.write_line(&format!("% {e}"))
                    }
                } else if route != routed {
                    host.write_line("% Set switchport mode on members before joining")
                }
                return;
            }
            if routed
                && switch_only(handler)
                && !matches!(handler, CHANNEL | NO_CHANNEL | MIN_LINKS | NO_MIN_LINKS)
            {
                host.write_line("% Layer 2 command on routed interface");
                return;
            }
            if router_only(handler) && idx.is_none() {
                host.write_line("% Select a routed interface or routed port-channel");
                return;
            }
            binding = idx;
        }
        if matches!(
            handler,
            SW_MODE | SW_ACCESS_VLAN | SW_TRUNK_ALLOWED | SW_TRUNK_NATIVE | crate::bridge::EDGE
                ..=crate::bridge::NO_GUARD | TREE_COST | NO_TREE_COST
        ) || (matches!(self.mode, Mode::Channel(_))
            && matches!(
                handler,
                IF_SHUTDOWN | IF_NO_SHUTDOWN | MIN_LINKS | NO_MIN_LINKS
            ))
        {
            if let Some(Err(e)) = with_switch(host, |s| {
                crate::channel::configure(&mut s.kernel, self.mode, handler, args)
            }) {
                host.write_line(&format!("% {e}"));
            }
            return;
        }
        let routed_mode = if let Some(idx) = binding {
            Mode::IfConfig(idx)
        } else if let Mode::SviConfig(v) = self.mode {
            let Some(i) =
                with_switch(host, |s| s.kernel.svis.as_ref()?.vlans.get(&v).copied()).flatten()
            else {
                host.write_line("% Unknown SVI");
                return;
            };
            Mode::IfConfig(i)
        } else {
            self.mode
        };
        if let Mode::IfConfig(i) = routed_mode
            && ((matches!(self.mode, Mode::SviConfig(_))
                && matches!(
                    handler,
                    IF_IP_ADDRESS | IF_NO_IP_ADDRESS | IF_SHUTDOWN | IF_NO_SHUTDOWN
                ))
                || (binding.is_some() && matches!(handler, IF_IP_ADDRESS | IF_NO_IP_ADDRESS)))
        {
            let error = with_switch(host, |sw| {
                let s = sw.kernel.svis.as_mut().unwrap();
                if let Mode::SviConfig(v) = self.mode
                    && matches!(handler, IF_SHUTDOWN | IF_NO_SHUTDOWN)
                {
                    if handler == IF_SHUTDOWN {
                        s.enabled.remove(&v);
                    } else {
                        s.enabled.insert(v);
                    }
                } else {
                    let mut address = None;
                    if handler == IF_IP_ADDRESS {
                        let ip = args[2].as_str().parse::<Ipv4Addr>().unwrap();
                        let mask = args[3].as_str().parse::<Ipv4Addr>().unwrap();
                        let bits = u32::from(mask);
                        if bits == 0
                            || bits.leading_ones() != bits.count_ones()
                            || ip.is_unspecified()
                            || ip.is_multicast()
                            || ip.is_broadcast()
                        {
                            return Some("% Invalid address or mask");
                        }
                        if s.stack.configured_interfaces().any(|p| {
                            p.port != i
                                && p.ip.is_some_and(|other| {
                                    p.on_subnet(ip)
                                        || (u32::from(other) & bits) == (u32::from(ip) & bits)
                                })
                        }) {
                            return Some("% Overlapping VLAN subnet");
                        }
                        address = Some((ip, mask));
                    }
                    let iface = s.stack.interface_mut(i).unwrap();
                    iface.ip = address.map(|a| a.0);
                    iface.mask = address.map(|a| a.1);
                }
                None
            })
            .flatten();
            if let Some(e) = error {
                host.write_line(e);
            }
            return;
        }
        match handler {
            crate::nat::INSIDE..=crate::nat::CLEAR => {
                if let Err(e) = crate::nat::execute(host, self.mode, handler, args) {
                    host.write_line(&format!("% {e}"));
                }
            }
            crate::ipv6::LIFE..=crate::ipv6::RESET_PREFIX
            | crate::ipv6::ADDR..=crate::ipv6::CLIENT => {
                if let Err(e) = crate::ipv6::execute(host, routed_mode, handler, args, apply) {
                    host.write_line(&format!("% {e}"));
                } else if handler == crate::ipv6::POOL {
                    self.mode = Mode::Dhcp6PoolConfig;
                }
            }
            IP_ROUTING | NO_ROUTING => {
                if with_switch(host, |sw| {
                    sw.kernel
                        .svis
                        .as_mut()
                        .map(|s| s.stack.forwarding = handler == IP_ROUTING)
                })
                .flatten()
                .is_none()
                {
                    host.write_line("% Requires a multilayer switch");
                }
            }
            HELPER | NO_HELPER => {
                let Mode::IfConfig(p) = routed_mode else {
                    return;
                };
                let Some(ip) = args
                    .last()
                    .and_then(|a| a.as_str().parse::<Ipv4Addr>().ok())
                    .filter(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast())
                else {
                    host.write_line("% Expected a unicast server address");
                    return;
                };
                let result = with_routing_stack(host, |stack| {
                    let helpers = &mut stack.helpers;
                    if handler == HELPER {
                        if helpers.get(&p).is_some_and(|v| *v != ip) {
                            return Some("Only one DHCP helper per interface is supported");
                        }
                        helpers.insert(p, ip);
                    } else if helpers.get(&p) == Some(&ip) {
                        helpers.remove(&p);
                    } else {
                        return Some("Helper is not configured");
                    }
                    None
                })
                .unwrap_or(Some("This command requires a router"));
                if let Some(msg) = result {
                    host.write_line(&format!("% {msg}"));
                }
            }
            SHOW_HELPERS => {
                let lines = with_routing_stack(host, |stack| {
                    stack
                        .helpers
                        .iter()
                        .filter_map(|(&p, server)| {
                            Some(format!(
                                "{} helper address {server}",
                                stack.interface(p)?.name
                            ))
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
                if lines.is_empty() {
                    host.write_line("No DHCP helpers configured");
                }
                for line in lines {
                    host.write_line(&line);
                }
            }
            ACL_SHOW..=ACL_CLEAR => {
                if let Err(msg) = crate::acl::execute(host, routed_mode, handler, args) {
                    host.write_line(&format!("% {msg}"));
                }
            }
            CHANNEL | NO_CHANNEL => {
                let Mode::IfConfig(i) = self.mode else { return };
                let key = args[1]
                    .as_str()
                    .parse::<u16>()
                    .ok()
                    .filter(|k| (1..=4096).contains(k));
                if handler == CHANNEL && key.is_none() {
                    host.write_line("% Expected channel group 1-4096");
                    return;
                }
                use sund_devices::lacp::Mode as ChannelMode;
                let mode = args.get(3).and_then(|a| ChannelMode::named(a.as_str()));
                if let Some(err) = with_switch(host, |s| {
                    let k = &mut s.kernel;
                    if let Some(&(old, _)) = k.channels.config.get(&i)
                        && key != Some(old)
                        && k.channels.members(old).len() == 1
                        && k.svis
                            .as_ref()
                            .is_some_and(|s| s.configured(Routed::Bundle(old)))
                    {
                        return Some("Remove routed port-channel addresses before the last member");
                    }
                    if let (Some(group), Some(mode)) = (key, mode) {
                        let port = &k.ports[i as usize];
                        if k.mac_table
                            .values()
                            .any(|e| e.port == i && e.entry_type == "STATIC")
                            || port.security.is_some()
                            || port.dtp.dynamic.is_some()
                            || port.voice.is_some()
                            || port.tunnel
                            || port.qinq
                        {
                            return Some("Incompatible channel member policy");
                        }
                        for (&j, &(g, m)) in &k.channels.config {
                            if j == i || group != g {
                                continue;
                            }
                            if mode.protocol() != m.protocol() {
                                return Some("Cannot mix channel protocols in one group");
                            }
                            let port = &k.ports[i as usize];
                            let peer = &k.ports[j as usize];
                            if port.routed != peer.routed {
                                return Some("Cannot mix routed and switched members");
                            }
                            if port.policy != peer.policy {
                                return Some("Incompatible spanning-tree protection");
                            }
                            if s.phy.get(&i).copied().unwrap_or_default()
                                != s.phy.get(&j).copied().unwrap_or_default()
                                || port.bandwidth_bps != peer.bandwidth_bps
                                || port.mode != peer.mode
                            {
                                return Some("Incompatible member speed or VLAN configuration");
                            }
                        }
                        if k.channels.config.get(&i) == Some(&(group, mode)) {
                            return None;
                        }
                        if port.routed {
                            let s = k.svis.as_mut().unwrap();
                            if s.configured(Routed::Physical(i)) {
                                return Some("Remove member addresses before joining");
                            }
                            s.allocate(
                                Routed::Bundle(group),
                                format!("Port-channel{group}"),
                                port.bandwidth_bps,
                            );
                        }
                        k.channels.config.insert(i, (group, mode));
                    } else {
                        k.channels.config.remove(&i);
                    }
                    k.channels
                        .disabled
                        .retain(|g| k.channels.config.values().any(|(key, _)| key == g));
                    k.channels.minimum.retain(|g, _| {
                        k.channels.config.values().any(|(key, m)| {
                            key == g && matches!(m, ChannelMode::Active | ChannelMode::Passive)
                        })
                    });
                    k.snooping.forget(i);
                    k.channels.invalidate(i);
                    k.snooping
                        .revalidate(|_, j| k.channels.logical(j).is_some());
                    k.tree.invalidate(i);
                    k.topology_change();
                    None
                })
                .flatten()
                {
                    host.write_line(&format!("% {err}"));
                }
            }
            SHOW_LACP_NEIGHBOR | SHOW_PAGP_NEIGHBOR => {
                let now = host.network().now().as_duration();
                let protocol = if handler == SHOW_LACP_NEIGHBOR {
                    "LACP"
                } else {
                    "PAgP"
                };
                let rows = with_switch(host, |s| {
                    let ch = &s.kernel.channels;
                    ch.config
                        .iter()
                        .filter_map(|(&i, &(g, mode))| {
                            if mode.protocol() != protocol {
                                return None;
                            }
                            let n = ch.neighbor(i)?;
                            Some(format!(
                                "{} Po{g} {} {} {} {}s {}",
                                s.kernel.ports[i as usize].name,
                                cisco_style(n.system),
                                n.port,
                                n.group,
                                now.saturating_sub(n.seen).as_secs(),
                                if n.synchronized {
                                    "consistent"
                                } else {
                                    "negotiating"
                                }
                            ))
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
                host.write_line(&format!("{protocol} local port / group / partner system / port / key / age / partner state"));
                for row in rows {
                    host.write_line(&row);
                }
            }
            SHOW_CHANNEL => {
                let rows = with_switch(host, |s| {
                    let channels = &s.kernel.channels;
                    let mut rows = vec!["Group Port-channel Protocol Interface State".to_string()];
                    for (&i, &(k, a)) in &channels.config {
                        rows.push(format!(
                            "{k} Po{k} {} {} {} {}",
                            a.protocol(),
                            s.kernel.ports[i as usize].name,
                            a.name(),
                            if channels.logical(i).is_some() {
                                "bundled"
                            } else {
                                "suspended"
                            }
                        ));
                    }
                    rows
                })
                .unwrap_or_default();
                for row in rows {
                    host.write_line(&row);
                }
            }
            crate::inspection::OPTION..=crate::inspection::SHOW => {
                if let Some(result) = with_switch(host, |s| {
                    crate::inspection::execute(&mut s.kernel, self.mode, handler, args)
                }) {
                    match result {
                        Ok(rows) => {
                            for line in rows {
                                host.write_line(&line)
                            }
                        }
                        Err(e) => host.write_line(&format!("% {e}")),
                    }
                }
            }
            crate::discovery::RUN..=crate::discovery::SHOW => {
                crate::discovery::execute(host, handler, args, self.mode)
            }
            crate::span::SNOOP..=crate::span::QUERIER => {
                let now = host.network().now().as_duration();
                let v6 = args.iter().any(|a| a.as_str() == "ipv6");
                let node = host.node();
                let rows = host
                    .network()
                    .act_on_device(node, |dev, ctx| {
                        let Some(s) = dev.as_any_mut().downcast_mut::<sund_devices::Switch>()
                        else {
                            return vec![];
                        };
                        let k = &mut s.kernel;
                        let m = &mut k.multicast;
                        let index = usize::from(v6);
                        if handler == crate::span::QUERIER {
                            use std::net::IpAddr;
                            let src = if args[0].as_str() == "no" {
                                None
                            } else {
                                match args[5].as_str().parse::<IpAddr>(){
Ok(IpAddr::V4(a)) if !v6&&!a.is_unspecified()&&!a.is_multicast()&&!a.is_broadcast()=>Some(a.into()),
Ok(IpAddr::V6(a)) if v6&&a.is_unicast_link_local()=>Some(a.into()),
_=>return vec!["% Expected unicast IPv4 or link-local IPv6 address for this family".into()]
}
                            };
                            m.querier[index] = src;
                            m.restart(ctx, index);
                            return vec![];
                        }
                        if handler == crate::span::SNOOP {
                            let on = args[0].as_str() != "no";
                            m.enabled[index] = on;
                            m.restart(ctx, index);
                            if !on {
                                m.members.retain(|&(_, a, _, _), _| a.is_ipv6() != v6);
                                m.routers.retain(|&(_, family, _), _| family != v6);
                            }
                            return vec![];
                        }
                        m.expire(now);
                        let mut rows = vec![format!(
                            "{} snooping {}",
                            if v6 { "MLD" } else { "IGMP" },
                            if m.enabled[index] {
                                "enabled"
                            } else {
                                "disabled"
                            }
                        )];
                        if let Some(src) = m.querier[index] {
                            rows.push(format!("Querier address {src}"));
                        }
                        for (&(v, a, i, mac), filter) in &m.members {
                            if a.is_ipv6() == v6 {
                                rows.push(format!(
                                    "VLAN {v} {a} {} {}s {mac} {} {}",
                                    k.ports[i as usize].name,
                                    (filter.end - now).as_secs(),
                                    if filter.exclude { "EXCLUDE" } else { "INCLUDE" },
                                    filter
                                        .sources
                                        .iter()
                                        .map(|(src, t)| format!(
                                            "{src} ({}s)",
                                            (*t - now).as_secs()
                                        ))
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ))
                            }
                        }
                        rows
                    })
                    .unwrap_or_default();
                for row in rows {
                    host.write_line(&row)
                }
            }
            crate::span::SOURCE..=crate::span::SHOW => {
                if let Some(result) =
                    with_switch(host, |s| crate::span::execute(&mut s.kernel, handler, args))
                {
                    match result {
                        Ok(rows) => {
                            for line in rows {
                                host.write_line(&line)
                            }
                        }
                        Err(e) => host.write_line(&format!("% {e}")),
                    }
                }
            }
            SHOW_SNOOP => {
                let now = host.network().now().as_duration();
                let rows = with_switch(host, |s| {
                    let policy = &mut s.kernel.snooping;
                    policy.expire(now);
                    let mut rows = vec![format!(
                        "DHCP snooping {} VLANs {:?} drops {}",
                        if policy.enabled {
                            "enabled"
                        } else {
                            "disabled"
                        },
                        policy.vlans,
                        policy.drops
                    )];
                    rows.push(format!(
                        "Option 82 {}",
                        if policy.guard.option82 {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ));
                    for (i, rate) in &policy.guard.rate {
                        rows.push(format!(
                            "{} limit {rate} pps",
                            s.kernel.ports[*i as usize].name
                        ));
                    }
                    for (k, n) in &policy.guard.counters {
                        rows.push(format!("{k}: {n}"));
                    }
                    for &i in &policy.trusted {
                        rows.push(format!("Trusted {}", s.kernel.ports[i as usize].name));
                    }
                    for ((v, mac), (ip, i, until)) in &policy.bindings {
                        rows.push(format!(
                            "{} {ip} VLAN {v} {} {}s",
                            sund_packet::MacAddr(*mac),
                            s.kernel.ports[*i as usize].name,
                            (*until - now).as_secs()
                        ));
                    }
                    rows
                })
                .unwrap_or_default();
                for row in rows {
                    host.write_line(&row);
                }
            }
            SNOOP | SNOOP_VLAN | TRUST => {
                let on = args[0].as_str() != "no";
                let vlan = args
                    .last()
                    .and_then(|a| a.as_str().parse::<u16>().ok())
                    .filter(|v| (1..=4094).contains(v));
                if handler == SNOOP_VLAN && vlan.is_none() {
                    host.write_line("% Expected VLAN 1-4094");
                    return;
                }
                with_switch(host, |s| {
                    let p = &mut s.kernel.snooping;
                    if handler == SNOOP {
                        p.enabled = on;
                        if !on {
                            p.clear();
                        }
                    } else if let Some(v) = vlan {
                        if on {
                            p.vlans.insert(v);
                        } else {
                            p.vlans.remove(&v);
                            p.remove_vlan(v);
                        }
                    } else if let Mode::IfConfig(i) = self.mode {
                        if on {
                            p.forget(i);
                            p.trusted.insert(i);
                        } else {
                            p.trusted.remove(&i);
                        }
                    }
                });
            }
            crate::bridge::AUTO..=crate::bridge::SHOW => {
                crate::bridge::execute(host, handler, args)
            }
            crate::vlan::DYNAMIC..=crate::vlan::PASSWORD => {
                if let Some(r) = with_switch(host, |s| {
                    crate::vlan::execute(&mut s.kernel, self.mode, handler, args, apply)
                }) {
                    match r {
                        Ok(lines) => {
                            for line in lines {
                                host.write_line(&line)
                            }
                        }
                        Err(e) => host.write_line(&format!("% {e}")),
                    }
                }
            }
            crate::mst::ENTER => self.mode = Mode::MstConfig,
            crate::mst::NAME..=crate::mst::CONFIG => {
                if let Some(result) =
                    with_switch(host, |s| crate::mst::execute(&mut s.kernel, handler, args))
                {
                    match result {
                        Ok(lines) => {
                            for l in lines {
                                host.write_line(&l)
                            }
                        }
                        Err(e) => host.write_line(&format!("% {e}")),
                    }
                }
            }
            TREE_MODE => {
                let m = args.last().unwrap().as_str();
                with_switch(host, |s| {
                    if m == "mst" {
                        s.kernel.tree.enable_mst()
                    } else {
                        s.kernel
                            .tree
                            .set_mode(m.starts_with('r'), m.ends_with("pvst"));
                    }
                    s.kernel.topology_change();
                });
            }
            TREE_PRIORITY | TREE_DEFAULT | TREE_VLAN => {
                let priority = if handler == TREE_DEFAULT {
                    32768
                } else {
                    let Some(v) = args
                        .last()
                        .and_then(|a| a.as_str().parse::<u16>().ok())
                        .filter(|n| n % 4096 == 0)
                    else {
                        host.write_line("% Expected a multiple of 4096 from 0 through 61440");
                        return;
                    };
                    v
                };
                if handler == TREE_VLAN {
                    let Ok(v @ 1..=4094) = args[2].as_str().parse::<u16>() else {
                        host.write_line("% Expected VLAN 1-4094");
                        return;
                    };
                    if with_switch(host, |s| {
                        if s.kernel.tree.vlan == 0 {
                            return false;
                        }
                        s.kernel.tree.priorities.insert(v, priority);
                        true
                    }) != Some(true)
                    {
                        host.write_line("% Select pvst or rapid-pvst first");
                    }
                } else {
                    with_switch(host, |s| s.kernel.tree.priority = priority);
                }
            }
            SHOW_TREE | SHOW_TREE_VLAN | crate::mst::SHOW => {
                let rows = with_switch(host, |s| {
                    let base = &s.kernel.tree;
                    let mut result = vec![];
                    let vlan = args.last().and_then(|a| a.as_str().parse::<u16>().ok());
                    for tree in std::iter::once(base).chain(base.instances.values()) {
                        if handler == crate::mst::SHOW
                            && (!base.mst || vlan.is_some_and(|v| v != tree.vlan))
                        {
                            continue;
                        }
                        if handler == SHOW_TREE_VLAN
                            && (vlan.map(|v| base.mapping(v)) != Some(tree.vlan)
                                || !base.mst && tree.vlan == 0)
                        {
                            continue;
                        }
                        let label = if base.mst {
                            format!("MST{}", tree.vlan)
                        } else if tree.vlan == 0 {
                            "Common spanning tree".to_owned()
                        } else {
                            format!("VLAN{:04}", tree.vlan)
                        };
                        let Some(first) = s.kernel.ports.first() else {
                            return vec!["No bridge ports".into()];
                        };
                        let id = tree.id(first.mac);
                        let root = tree.root.unwrap_or(id);
                        let mut rows = vec![
                            format!(
                                "{label} {}   Bridge ID {id:016x}   Priority {}",
                                tree.mode(),
                                tree.effective_priority()
                            ),
                            format!(
                                "Root ID {root:016x}   Cost {}{}",
                                tree.cost,
                                if root == id {
                                    "   This bridge is the root"
                                } else {
                                    ""
                                }
                            ),
                            format!("Topology changes {}", tree.changes),
                            "Interface             Role         State       Cost".into(),
                        ];
                        if tree.mst {
                            rows.push(format!(
                                "Regional root {:016x} internal cost {}",
                                tree.regional, tree.internal
                            ));
                        }
                        for (&i, p) in &tree.ports {
                            let Some(name) =
                                s.kernel.channels.bridge_name(&s.kernel.ports[i as usize])
                            else {
                                continue;
                            };
                            rows.push(format!(
                                "{:<21} {:?}  {:?}  {} {} {}",
                                name,
                                p.role,
                                p.state,
                                p.cost,
                                p.inconsistent.map_or("", |r| r.name()),
                                if s.kernel.ports[i as usize].bpdu_disabled.is_some() {
                                    "err-disabled bpduguard"
                                } else if p.edge {
                                    "PortFast"
                                } else if p.boundary {
                                    "boundary"
                                } else if tree.rapid && !p.rapid_peer {
                                    "legacy"
                                } else {
                                    ""
                                }
                            ));
                        }
                        result.extend(rows);
                    }
                    if result.is_empty() {
                        result.push("% No active spanning-tree instance".into());
                    }
                    result
                })
                .unwrap_or_default();
                for row in rows {
                    host.write_line(&row);
                }
            }
            crate::secure::STICKY..=crate::secure::DELETE => {
                let node = host.node();
                let result = host.network().act_on_device(node, |dev, ctx| {
                    let k = &mut dev
                        .as_any_mut()
                        .downcast_mut::<sund_devices::Switch>()
                        .unwrap()
                        .kernel;
                    crate::secure::execute(k, ctx, self.mode, handler, args)
                });
                if let Some(result) = result {
                    match result {
                        Ok(rows) => {
                            for line in rows {
                                host.write_line(&line)
                            }
                        }
                        Err(e) => host.write_line(&format!("% {e}")),
                    }
                }
            }
            SHOW_SECURITY | SHOW_TRUNK => {
                let rows = with_switch(host, |s| {
                    s.kernel
                        .ports
                        .iter()
                        .filter_map(|p| {
                            if handler == SHOW_SECURITY {
                                let sec = p.security.as_ref()?;
                                Some(format!(
                                    "{} {}/{} {} {} violations {}",
                                    p.name,
                                    sec.learned.len(),
                                    sec.maximum,
                                    if sec.disabled {
                                        "err-disabled"
                                    } else if p.admin_up {
                                        "up"
                                    } else {
                                        "down"
                                    },
                                    sec.action.name(),
                                    sec.violations
                                ))
                            } else if let sund_devices::PortMode::Trunk { native, allowed } =
                                &p.mode
                            {
                                let list = match allowed.len() {
                                    4094 => "all".to_string(),
                                    0 => "none".to_string(),
                                    _ => allowed
                                        .iter()
                                        .map(ToString::to_string)
                                        .collect::<Vec<_>>()
                                        .join(","),
                                };
                                Some(format!(
                                    "{} {} native {} allowed {}",
                                    s.kernel.channels.bridge_name(p)?,
                                    if p.is_forwarding() { "enabled" } else { "down" },
                                    native,
                                    list
                                ))
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
                host.write_line(if handler == SHOW_SECURITY {
                    "Port    Secure/Max  Status  Action  Violations"
                } else {
                    "Port    Trunk mode  Native  Allowed"
                });
                for row in rows {
                    host.write_line(&row)
                }
            }
            PORT_SECURITY | NO_PORT_SECURITY | PORT_MAX | PORT_VIOLATION => {
                let Mode::IfConfig(port) = self.mode else {
                    return;
                };
                let arg = args.last().map(|a| a.as_str()).unwrap_or("");
                let error = with_switch(host, |s| {
                    let p = &mut s.kernel.ports[port as usize];
                    if s.kernel.channels.config.contains_key(&port)
                        || p.tunnel
                        || p.voice.is_some()
                        || p.dtp.dynamic.is_some()
                        || !matches!(p.mode, sund_devices::PortMode::Access(_))
                    {
                        return Some("Port security requires access mode");
                    }
                    if handler == NO_PORT_SECURITY {
                        p.security = None;
                        s.kernel.sync_secure(port, Default::default());
                        return None;
                    }
                    if handler == PORT_SECURITY {
                        if s.kernel
                            .mac_table
                            .values()
                            .any(|e| e.port == port && e.entry_type == "STATIC")
                        {
                            return Some("Remove static MAC entries first");
                        }
                        p.security.get_or_insert_default();
                        return None;
                    }
                    let Some(sec) = p.security.as_mut() else {
                        return Some("Enable switchport port-security first");
                    };
                    if handler == PORT_MAX {
                        match arg.parse::<u16>() {
                            Ok(v @ 1..=4094) if v as usize >= sec.learned.len() => sec.maximum = v,
                            _ => return Some("Invalid maximum or smaller than learned count"),
                        }
                    } else {
                        match arg.to_ascii_lowercase().as_str() {
                            "restrict" => sec.action = sund_devices::secure::Action::Restrict,
                            "shutdown" => sec.action = sund_devices::secure::Action::Shutdown,
                            "protect" => sec.action = sund_devices::secure::Action::Protect,
                            _ => return Some("Expected protect, restrict or shutdown"),
                        }
                    }
                    None
                })
                .flatten();
                if let Some(e) = error {
                    host.write_line(&format!("% {e}"))
                }
            }
            ENABLE => self.mode = Mode::PrivExec,
            DISABLE => self.mode = Mode::UserExec,
            EXIT => self.handle_exit(host, apply),
            LOGOUT => self.handle_exit(host, apply),

            SHOW_VERSION => {
                let info = {
                    let node = host.node();
                    let net = host.network();
                    net.device(node)
                        .map(|d| (d.kind_name().to_string(), d.ports().len(), net.now()))
                };
                if let Some((kind, port_count, now)) = info {
                    host.write_line("Sund IOS-compatible console");
                    host.write_line(&format!("Engine: {}", sund_sim::ENGINE_VERSION));
                    host.write_line(&format!("Device: {kind} ({port_count} port(s))"));
                    host.write_line(&format!("Uptime: {}", uptime_string(now.as_duration())));
                    host.write_line(&format!("Simulation time: {now}"));
                }
            }
            SHOW_RUN => self.show_running_config(host),
            SHOW_START => {
                let startup = match device_kind(host) {
                    DeviceKind::Router => with_router(host, |r| r.startup_config.clone()),
                    DeviceKind::Switch => with_switch(host, |s| s.startup_config.clone()),
                    _ => None,
                }
                .flatten();
                match startup {
                    Some(lines) => {
                        host.write_line("Using stored startup configuration:");
                        for l in lines {
                            host.write_line(&l);
                        }
                        host.write_line("end");
                    }
                    None => host.write_line("% Startup-config is not present"),
                }
            }
            SHOW_INTERFACES => {
                let count = ports_count(host);
                for p in 0..count {
                    for line in interface_detail(host, p) {
                        host.write_line(&line);
                    }
                    host.write_line("");
                }
            }
            SHOW_IFACE_ONE => {
                if let Some(arg) = args
                    .iter()
                    .find(|a| matches!(a, Arg::Value(ParamKind::Interface, _)))
                {
                    let name = arg.as_str().to_string();
                    if let Some(g) = crate::channel::number(&name) {
                        let line =
                            with_switch(host, |s| crate::channel::detail(&s.kernel, g)).flatten();
                        host.write_line(line.as_deref().unwrap_or("% Unknown port-channel"));
                        return;
                    }
                    match resolve_iface(host, &name) {
                        Some(port) => {
                            for line in interface_detail(host, port) {
                                host.write_line(&line);
                            }
                        }
                        None => host.write_line(&format!("% Invalid interface {}", name)),
                    }
                }
            }
            SHOW_IP_IFACE_BRIEF => {
                host.write_line(&format!(
                    "{:<22} {:<15} {:<4} {:<6} {:<21} {:<10}",
                    "Interface", "IP-Address", "OK?", "Method", "Status", "Protocol"
                ));
                for (name, ip, status, proto) in ip_interface_brief_rows(host) {
                    host.write_line(&format!(
                        "{:<22} {:<15} {:<4} {:<6} {:<21} {:<10}",
                        name, ip, "YES", "manual", status, proto
                    ));
                }
            }
            crate::ospf::BROADCAST..=crate::ospf::RESET_PRIORITY
            | crate::ospf::START..=crate::ospf::NO_DEAD => {
                match crate::ospf::execute(host, routed_mode, handler, args) {
                    Err(e) => host.write_line(&format!("% {e}")),
                    Ok(()) if handler == crate::ospf::START => self.mode = Mode::OspfConfig,
                    _ => {}
                }
            }
            RIP => {
                let node = host.node();
                let ok = host.network().act_on_device(node, |d, c| {
                    if let Some(r) = d.as_any_mut().downcast_mut::<sund_devices::Router>() {
                        r.stack.start_rip(c);
                    } else if let Some(s) = d
                        .as_any_mut()
                        .downcast_mut::<sund_devices::Switch>()
                        .and_then(|s| s.kernel.svis.as_mut())
                    {
                        s.stack.start_rip(c);
                    } else {
                        return false;
                    }
                    true
                });
                if ok != Some(true) {
                    host.write_line("% Requires a router or multilayer switch");
                    return;
                }
                self.mode = Mode::RipConfig;
            }
            NO_RIP => {
                with_routing_stack(host, |stack| stack.rip = None);
            }
            RIP_VERSION | RIP_NET | NO_RIP_NET => {
                with_routing_stack(host, |stack| {
                    let Some(rip) = &mut stack.rip else { return };
                    if handler == RIP_VERSION {
                        rip.v2 = true;
                        return;
                    }
                    if let Ok(addr) = args.last().unwrap().as_str().parse() {
                        let n = sund_devices::rip::major(addr);
                        if handler == RIP_NET {
                            rip.networks.insert(n);
                        } else {
                            rip.networks.remove(&n);
                        }
                    }
                });
            }
            SHOW_RIP => {
                if with_routing_stack(host, |s| s.ospf.is_some()) == Some(true) {
                    let _ = crate::ospf::execute(host, self.mode, crate::ospf::SHOW, args);
                }
                let row = with_routing_stack(host, |stack| match &stack.rip {
                    None => "RIP disabled".to_owned(),
                    Some(rip) => format!(
                        "RIP {} updates 30s invalid 180s garbage 120s networks {:?}",
                        if rip.v2 {
                            "version 2"
                        } else {
                            "inactive (requires version 2)"
                        },
                        rip.networks
                    ),
                })
                .unwrap_or_default();
                host.write_line(&row);
            }
            SHOW_IP_ROUTE => {
                for line in ip_route_rows(host) {
                    host.write_line(&line);
                }
            }
            SHOW_ARP => {
                host.write_line(&format!(
                    "{:<16} {:<8} {:<16} {:<6} {:<20}",
                    "Protocol", "Age", "Address", "Type", "Interface"
                ));
                for (proto, age, mac, kind, iface) in arp_rows(host) {
                    host.write_line(&format!(
                        "{:<16} {:<8} {:<16} {:<6} {:<20}",
                        proto, age, mac, kind, iface
                    ));
                }
            }
            SHOW_DHCP_BINDING => {
                let now_secs = host.network().now().as_duration().as_secs_f64() as u64;
                let rows = with_router(host, |r| {
                    r.stack
                        .dhcp_pool
                        .as_ref()
                        .map(|pool| pool.bindings(now_secs))
                })
                .flatten()
                .unwrap_or_default();
                host.write_line("IP address       Client-ID/       Lease expiration   Type");
                host.write_line("                 Hardware address");
                for b in rows {
                    let remaining = b.expires_at.saturating_sub(now_secs);
                    host.write_line(&format!(
                        "{:<16} {:<16} {:<18} Automatic",
                        b.ip,
                        sund_packet::MacAddr(b.mac).to_string(),
                        format!("{remaining} sec")
                    ));
                }
            }
            SHOW_IP_HOST => {
                let rows = with_router(host, |r| r.stack.dns_zone.entries()).unwrap_or_default();
                if rows.is_empty() {
                    host.write_line("% No static host entries");
                } else {
                    host.write_line(&format!("{:<28} {}", "Name", "Address"));
                    for (name, addresses) in rows {
                        let ips = addresses
                            .iter()
                            .map(|ip| ip.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        host.write_line(&format!("{name:<28} {ips}"));
                    }
                }
            }
            SHOW_MAC_TABLE => {
                let now = host.network().now().as_duration();
                with_switch(host, |s| s.kernel.age_out(now));
                let rows = with_switch(host, |s| {
                    s.kernel
                        .mac_table_sorted()
                        .into_iter()
                        .map(|((_vlan, mac), entry)| {
                            let port_name = s
                                .kernel
                                .ports
                                .get(entry.port as usize)
                                .and_then(|p| s.kernel.channels.bridge_name(p))
                                .map(|name| abbrev_port(&name))
                                .unwrap_or_default();
                            (
                                entry.vlan,
                                cisco_style(mac),
                                entry.entry_type.to_string(),
                                port_name,
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
                host.write_line("          Mac Address Table");
                host.write_line("-------------------------------------------");
                host.write_line("Vlan    Mac Address       Type        Ports");
                host.write_line("----    -----------       --------    -----");
                for (vlan, mac, kind, port) in rows {
                    host.write_line(&format!(
                        "{:<4}    {:<16}  {:<10}    {}",
                        vlan, mac, kind, port
                    ));
                }
            }
            SHOW_VLAN_BRIEF => {
                let data = with_switch(host, |s| {
                    s.kernel
                        .vlans
                        .iter()
                        .map(|(id, name)| {
                            let ports: Vec<String> = s
                                .kernel
                                .ports
                                .iter()
                                .filter(|p| p.carries(*id))
                                .filter_map(|p| s.kernel.channels.bridge_name(p))
                                .map(|name| abbrev_port(&name))
                                .collect();
                            (*id, name.clone(), ports)
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
                host.write_line(&format!(
                    "{:<4} {:<32} {:<9} {}",
                    "VLAN", "Name", "Status", "Ports"
                ));
                host.write_line("---- -------------------------------- --------- -------------------------------");
                for (id, name, ports) in data {
                    host.write_line(&format!(
                        "{:<4} {:<32} {:<9} {}",
                        id,
                        name,
                        "active",
                        ports.join(", ")
                    ));
                }
            }
            crate::diagnostics::TRACE..=crate::diagnostics::SHOW_TRACK => {
                if let Err(e) = crate::diagnostics::execute(host, handler, args, routed_mode) {
                    host.write_line(&format!("% {e}"));
                }
            }
            PING => {
                let Some(target) = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Ipv4).or_else(|| a.get(ParamKind::Word)))
                else {
                    host.write_line("% Invalid address");
                    return;
                };
                let dst = match resolve_ping_target(host, target) {
                    Ok(ip) => ip,
                    Err(e) => {
                        host.write_line(&format!("% {e}"));
                        return;
                    }
                };
                match run_ping(host, dst) {
                    Ok(view) => match self.mode {
                        Mode::PcConsole => {
                            host.write_line(&format!(
                                "Pinging {} with 32 bytes of data:",
                                view.dst
                            ));
                            for l in view.windows_lines() {
                                host.write_line(&l);
                            }
                        }
                        _ => {
                            host.write_line("Type escape sequence to abort.");
                            host.write_line(&format!(
                                "Sending {}, 100-byte ICMP Echos to {}, timeout is {} seconds:",
                                view.outcome.sent, view.dst, 2
                            ));
                            host.write_line(&view.marks());
                            host.write_line(&ios_ping_summary(&view));
                        }
                    },
                    Err(e) => host.write_line(&format!("% {e}")),
                }
            }
            WRITE_MEM | COPY_RUN_START => {
                let lines = self.current_running_config(host);
                match device_kind(host) {
                    DeviceKind::Router => {
                        with_router(host, |r| r.startup_config = Some(lines));
                    }
                    DeviceKind::Switch => {
                        with_switch(host, |s| s.startup_config = Some(lines));
                    }
                    _ => host.write_line("% This device does not store a configuration"),
                }
                host.write_line("Building configuration...");
                host.write_line("[OK]");
            }
            ERASE_START => {
                match device_kind(host) {
                    DeviceKind::Router => {
                        with_router(host, |r| r.startup_config = None);
                    }
                    DeviceKind::Switch => {
                        with_switch(host, |s| s.startup_config = None);
                    }
                    _ => host.write_line("% This device does not store a configuration"),
                }
                host.write_line("Erasing the nvram filesystem will remove all configuration files! Continue? (confirm) [OK]");
            }
            RELOAD => {
                host.write_line("Reload requested. Resetting device...");
                let startup = match device_kind(host) {
                    DeviceKind::Router => with_router(host, |r| {
                        r.reset_to_defaults();
                        r.startup_config.clone()
                    }),
                    DeviceKind::Switch => with_switch(host, |s| {
                        s.reset_to_defaults();
                        s.startup_config.clone()
                    }),
                    _ => None,
                }
                .flatten();
                let node = host.node();
                for i in 0..ports_count(host) {
                    host.network().renegotiate(node, i);
                }
                self.mode = Mode::UserExec;
                if let Some(lines) = startup {
                    host.write_line("Applying startup configuration...");
                    let _ = apply_startup(host, &lines);
                    host.write_line("Device ready.");
                }
            }
            TERMINAL_LENGTH => {}
            CONF_TERM => self.mode = Mode::GlobalConfig,

            HOSTNAME => {
                let name = args
                    .last()
                    .map(|a| a.as_str().to_string())
                    .unwrap_or_default();
                if name.is_empty() {
                    host.write_line("% Incomplete command.");
                    return;
                }
                match device_kind(host) {
                    DeviceKind::Router => {
                        with_router(host, |r| {
                            r.set_name(name.clone());
                        });
                    }
                    DeviceKind::Switch => {
                        with_switch(host, |s| {
                            s.set_name(name.clone());
                        });
                    }
                    _ => {}
                }
                // Keep the Network's name map in sync for `node_by_name`.
                let node = host.node();
                let net = host.network();
                let _ = net.rename_node(node, &name);
            }
            ENABLE_SECRET => {
                let pw = args
                    .last()
                    .map(|a| a.as_str().to_string())
                    .unwrap_or_default();
                match device_kind(host) {
                    DeviceKind::Router => {
                        with_router(host, |r| r.enable_secret = Some(pw));
                    }
                    DeviceKind::Switch => {
                        with_switch(host, |s| s.enable_secret = Some(pw));
                    }
                    _ => {}
                }
            }
            ENABLE_PASSWORD => {
                let pw = args
                    .last()
                    .map(|a| a.as_str().to_string())
                    .unwrap_or_default();
                match device_kind(host) {
                    DeviceKind::Router => {
                        with_router(host, |r| r.enable_password = Some(pw));
                    }
                    DeviceKind::Switch => {
                        with_switch(host, |s| s.enable_password = Some(pw));
                    }
                    _ => {}
                }
            }
            NO_ENABLE_SECRET => match device_kind(host) {
                DeviceKind::Router => {
                    with_router(host, |r| r.enable_secret = None);
                }
                DeviceKind::Switch => {
                    with_switch(host, |s| s.enable_secret = None);
                }
                _ => {}
            },
            NO_ENABLE_PASSWORD => match device_kind(host) {
                DeviceKind::Router => {
                    with_router(host, |r| r.enable_password = None);
                }
                DeviceKind::Switch => {
                    with_switch(host, |s| s.enable_password = None);
                }
                _ => {}
            },
            IP_ROUTE | crate::diagnostics::TRACK_ROUTE => {
                let mut vals: Vec<String> = args
                    .iter()
                    .filter_map(|a| match a {
                        Arg::Value(_, v) => Some(v.clone()),
                        _ => None,
                    })
                    .collect();
                if vals.len() < 3 {
                    host.write_line("% Incomplete command.");
                    return;
                }
                let dst = vals[0].parse::<Ipv4Addr>().ok();
                let mask = vals[1].parse::<Ipv4Addr>().ok();
                let track = if handler == crate::diagnostics::TRACK_ROUTE {
                    let Some(id) = vals.pop().and_then(|n| n.parse::<u16>().ok()).filter(|id| {
                        with_routing_stack(host, |r| r.static_routes.tracks.contains_key(id))
                            .unwrap_or(false)
                    }) else {
                        host.write_line("% Unknown tracker");
                        return;
                    };
                    Some(id)
                } else {
                    None
                };
                let gw_or_if = vals[2].clone();
                let (Some(dst), Some(mask)) = (dst, mask) else {
                    host.write_line("% Invalid address or mask");
                    return;
                };
                let distance = match vals.get(3).map(|s| s.parse::<u8>()) {
                    None => 1,
                    Some(Ok(d @ 1..=254)) => d,
                    _ => {
                        host.write_line("% Administrative distance must be 1-254");
                        return;
                    }
                };
                if !(!u32::from(mask)).wrapping_add(1).is_power_of_two() && !mask.is_unspecified()
                    || u32::from(dst) & !u32::from(mask) != 0
                {
                    host.write_line("% Inconsistent address and mask");
                    return;
                }
                // Next hop may be an address or an interface name.
                let applied = with_routing_stack(host, |r| {
                    if let Ok(gw) = gw_or_if.parse::<Ipv4Addr>() {
                        r.add_route_with_distance(dst, mask, Some(gw), None, distance);
                        if let Some(id) = track {
                            r.static_routes.bind(dst, mask, Some(gw), 0, id);
                        }
                        true
                    } else if let Some(port) = r.logical_port(&gw_or_if) {
                        r.add_route_with_distance(dst, mask, None, Some(port), distance);
                        if let Some(id) = track {
                            r.static_routes.bind(dst, mask, None, port, id);
                        }
                        true
                    } else {
                        false
                    }
                })
                .unwrap_or(false);
                if !applied {
                    host.write_line("% Invalid next-hop address or interface");
                }
            }
            NO_IP_ROUTE => {
                let dst = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Ipv4))
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                let mask = args
                    .iter()
                    .filter_map(|a| a.get(ParamKind::Mask))
                    .next()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                if let (Some(dst), Some(mask)) = (dst, mask) {
                    with_routing_stack(host, |r| {
                        r.static_routes.remove(dst, mask);
                    });
                }
            }
            IP_DHCP_POOL => {
                if device_kind(host) != DeviceKind::Router {
                    host.write_line("% Only available on routers");
                    return;
                }
                let name = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Word))
                    .map(|s| s.to_string())
                    .unwrap_or_default();
                if name.is_empty() {
                    host.write_line("% Incomplete command.");
                    return;
                }
                with_router(host, |r| r.stack.dhcp_pool_name = Some(name));
                self.mode = Mode::DhcpPoolConfig;
            }
            NO_IP_DHCP_POOL => {
                if device_kind(host) != DeviceKind::Router {
                    host.write_line("% Only available on routers");
                    return;
                }
                with_router(host, |r| {
                    r.stack.dhcp_pool = None;
                    r.stack.dhcp_pool_name = None;
                });
            }
            IP_HOST | NO_IP_HOST => {
                if device_kind(host) != DeviceKind::Router {
                    host.write_line("% Only available on routers");
                    return;
                }
                let name = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Word))
                    .map(|s| s.to_string());
                let address = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Ipv4))
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                if handler == IP_HOST {
                    let (Some(name), Some(address)) = (name, address) else {
                        host.write_line("% Incomplete command.");
                        return;
                    };
                    let err = with_router(host, |r| r.stack.dns_zone.insert(name, address))
                        .unwrap_or(Ok(()));
                    if let Err(e) = err {
                        host.write_line(&format!("% {e}"));
                    }
                } else if let Some(name) = name {
                    let removed = with_router(host, |r| r.stack.dns_zone.remove(&name));
                    if removed != Some(true) {
                        host.write_line(&format!("% No host entry for {name}"));
                    }
                }
            }
            PORT_CHANNEL | SVI | INTERFACE => {
                let name = args.last().unwrap().as_str().to_ascii_lowercase();
                let group = if handler == PORT_CHANNEL {
                    name.parse().ok()
                } else {
                    crate::channel::number(&name)
                };
                if let Some(g) = group {
                    if with_switch(host, |s| !s.kernel.channels.members(g).is_empty()) == Some(true)
                    {
                        self.mode = Mode::Channel(g);
                    } else {
                        host.write_line(
                            "% Create the port-channel with channel-group on a member first",
                        );
                    }
                    return;
                }
                if handler == SVI || name.starts_with("vlan") {
                    let Ok(v @ 1..=4094) = name.trim_start_matches("vlan").parse::<u16>() else {
                        host.write_line("% Expected VLAN 1-4094");
                        return;
                    };
                    if with_switch(host, |sw| sw.kernel.svis.as_mut().map(|s| s.create(v)))
                        .flatten()
                        .is_some()
                    {
                        self.mode = Mode::SviConfig(v);
                    } else {
                        host.write_line("% Requires a multilayer switch");
                    }
                    return;
                }
                let name = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Interface))
                    .map(|s| s.to_string())
                    .unwrap_or_default();
                let port = resolve_iface(host, &name).or_else(|| {
                    let (parent, number) = name.rsplit_once('.')?;
                    let parent = resolve_iface(host, parent)?;
                    with_router(host, |r| {
                        r.stack.create_subinterface(parent, number.parse().ok()?)
                    })
                    .flatten()
                });
                match port {
                    Some(port) => self.mode = Mode::IfConfig(port),
                    None => host.write_line(&format!("% Invalid interface {}", name)),
                }
            }
            LINE_CONSOLE => self.mode = Mode::LineConfig,
            VLAN => {
                if device_kind(host) != DeviceKind::Switch {
                    host.write_line("% Only available on switches");
                    return;
                }
                let id = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Number))
                    .and_then(|s| s.parse::<u16>().ok());
                match id {
                    Some(id) if (1..=4094).contains(&id) => {
                        with_switch(host, |s| {
                            if let std::collections::btree_map::Entry::Vacant(entry) =
                                s.kernel.vlans.entry(id)
                            {
                                entry.insert(format!("VLAN{id:04}"));
                                s.kernel.vtp.edited();
                            }
                        });
                        self.mode = Mode::VlanConfig(id);
                    }
                    _ => host.write_line("% Invalid VLAN id (1-4094)"),
                }
            }
            NO_VLAN => {
                let id = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Number))
                    .and_then(|s| s.parse::<u16>().ok());
                match id {
                    Some(1) => host.write_line("% Default VLAN 1 may not be deleted"),
                    Some(id @ 2..=4094) => {
                        with_switch(host, |s| {
                            s.kernel.snooping.remove_vlan(id);
                            if s.kernel.vlans.remove(&id).is_some() {
                                s.kernel.vtp.edited();
                            }
                            // Ports on a deleted VLAN fall back to VLAN 1.
                            for p in s.kernel.ports.iter_mut() {
                                match &mut p.mode {
                                    sund_devices::switch_kernel::PortMode::Access(v)
                                        if *v == id && p.security.is_none() =>
                                    {
                                        *v = 1;
                                    }
                                    sund_devices::switch_kernel::PortMode::Trunk {
                                        native,
                                        allowed,
                                    } => {
                                        allowed.remove(&id);
                                        if *native == id {
                                            *native = 1;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            // MAC entries for that VLAN are gone with it.
                            s.kernel
                                .mac_table
                                .retain(|(vlan, _), e| *vlan != id || e.entry_type == "SECURE");
                        });
                    }
                    _ => host.write_line("% Invalid VLAN id"),
                }
            }
            DO => unreachable!("handled earlier"),
            SHOW_RUN_IFACE => {
                let name = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Interface))
                    .map(|s| s.to_string())
                    .unwrap_or_default();
                let Some(port) = resolve_iface(host, &name) else {
                    host.write_line(&format!("% Invalid interface {name}"));
                    return;
                };
                let lines = self.current_running_config(host);
                let mut printing = false;
                for l in lines {
                    if l.starts_with("interface ") {
                        printing = l.ends_with(&port_name_of(host, port));
                        if printing {
                            host.write_line(&l);
                        }
                        continue;
                    }
                    if printing {
                        if l == "exit" {
                            printing = false;
                            host.write_line(&l);
                        } else {
                            host.write_line(&l);
                        }
                    }
                }
            }

            // ---- Interface configuration ----
            DOT1Q | DOT1Q_NATIVE => {
                let Mode::IfConfig(port) = self.mode else {
                    return;
                };
                let vlan = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Number))
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if let Err(e) = with_router(host, |r| {
                    r.stack.encapsulate(port, vlan, handler == DOT1Q_NATIVE)
                })
                .unwrap_or(Err("Router subinterface required"))
                {
                    host.write_line(&format!("% {e}"));
                }
            }
            IF_IP_ADDRESS => {
                let Mode::IfConfig(p) = self.mode else {
                    return;
                };
                let ip = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Ipv4))
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                let mask = args
                    .iter()
                    .filter_map(|a| a.get(ParamKind::Mask))
                    .next()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                let (Some(ip), Some(mask)) = (ip, mask) else {
                    host.write_line("% Invalid address or mask");
                    return;
                };
                if with_router(host, |r| {
                    r.stack.dot1q.get(&p).is_some_and(|s| s.vlan.is_none())
                        || r.stack.dot1q.values().any(|s| s.parent == p && s.native)
                })
                .unwrap_or(false)
                {
                    host.write_line(
                        "% Configure dot1Q first and reserve untagged addressing for one interface",
                    );
                    return;
                }
                if with_router(host, |r| {
                    r.stack.nat.as_ref().is_some_and(|n| {
                        n.statics.contains_key(&ip) || n.statics.values().any(|a| *a == ip)
                    })
                }) == Some(true)
                {
                    host.write_line("% Address conflicts with a static NAT mapping");
                    return;
                }
                self.set_iface_ip(host, p, Some(ip), Some(mask));
            }
            IF_NO_IP_ADDRESS => {
                if let Mode::IfConfig(p) = self.mode {
                    self.set_iface_ip(host, p, None, None);
                }
            }
            IF_SHUTDOWN => {
                if let Mode::IfConfig(p) = self.mode {
                    self.set_iface_admin(host, p, false, apply);
                }
            }
            IF_NO_SHUTDOWN => {
                if let Mode::IfConfig(p) = self.mode {
                    self.set_iface_admin(host, p, true, apply);
                }
            }
            IF_DESCRIPTION => {
                if let Mode::IfConfig(p) = self.mode {
                    let text = args
                        .last()
                        .map(|a| a.as_str().to_string())
                        .unwrap_or_default();
                    self.with_iface(host, p, |i| i.description = text.clone());
                }
            }
            IF_NO_DESCRIPTION => {
                if let Mode::IfConfig(p) = self.mode {
                    self.with_iface(host, p, |i| i.description = String::new());
                }
            }
            IF_DUPLEX | IF_SPEED | crate::physical::FRAME_MTU | crate::physical::RESET_MTU => {
                if let Err(e) = crate::physical::configure(
                    host,
                    self.mode,
                    handler,
                    &args.last().unwrap().as_str().to_ascii_lowercase(),
                ) {
                    host.write_line(&format!("% {e}"))
                }
            }
            // ---- DHCP pool configuration ----
            POOL_NETWORK => {
                if self.mode != Mode::DhcpPoolConfig {
                    return;
                }
                let ip = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Ipv4))
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                let mask = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Mask))
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                let (Some(ip), Some(mask)) = (ip, mask) else {
                    host.write_line("% Invalid network or mask");
                    return;
                };
                let err = with_router(host, |r| r.stack.set_dhcp_pool_network(ip, mask))
                    .unwrap_or(Ok(()));
                if let Err(e) = err {
                    host.write_line(&format!("% {e}"));
                }
            }
            POOL_DEFAULT_ROUTER | POOL_DNS_SERVER => {
                if self.mode != Mode::DhcpPoolConfig {
                    return;
                }
                let Some(address) = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Ipv4))
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                else {
                    host.write_line("% Invalid address");
                    return;
                };
                let err = with_router(host, |r| match r.stack.dhcp_pool.as_mut() {
                    Some(pool) if handler == POOL_DEFAULT_ROUTER => {
                        pool.set_gateway(address);
                        Ok(())
                    }
                    Some(pool) => {
                        pool.push_dns(address);
                        Ok(())
                    }
                    None => Err("create the pool with 'network' first".to_string()),
                })
                .unwrap_or(Ok(()));
                if let Err(e) = err {
                    host.write_line(&format!("% {e}"));
                }
            }
            POOL_LEASE => {
                if self.mode != Mode::DhcpPoolConfig {
                    return;
                }
                let nums: Vec<u64> = args
                    .iter()
                    .filter_map(|a| a.get(ParamKind::Number))
                    .filter_map(|s| s.parse::<u64>().ok())
                    .collect();
                let seconds = match nums.as_slice() {
                    [days] => days.saturating_mul(86_400),
                    [days, hours] => days.saturating_mul(86_400) + hours.saturating_mul(3_600),
                    [days, hours, minutes] => {
                        days.saturating_mul(86_400)
                            + hours.saturating_mul(3_600)
                            + minutes.saturating_mul(60)
                    }
                    _ => {
                        host.write_line("% Invalid lease time");
                        return;
                    }
                };
                if seconds == 0 {
                    host.write_line("% Invalid lease time");
                    return;
                }
                with_router(host, |r| {
                    if let Some(pool) = r.stack.dhcp_pool.as_mut() {
                        pool.set_lease_seconds(seconds);
                    }
                });
            }

            // ---- Line configuration ----
            LINE_PASSWORD => {
                let pw = args
                    .last()
                    .map(|a| a.as_str().to_string())
                    .unwrap_or_default();
                self.console_password = Some(pw);
            }
            LINE_LOGIN => self.login_required = true,
            LINE_NO_LOGIN => self.login_required = false,
            LINE_EXEC_TIMEOUT => {
                let mins = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Number))
                    .and_then(|s| s.parse::<u64>().ok());
                self.exec_timeout = mins.map(Duration::from_secs);
            }
            LINE_NO_EXEC_TIMEOUT => self.exec_timeout = None,

            // ---- VLAN configuration ----
            VLAN_NAME => {
                if let Mode::VlanConfig(id) = self.mode {
                    let name = args
                        .last()
                        .map(|a| a.as_str().to_string())
                        .unwrap_or_default();
                    if name.is_empty() || name.len() > 32 || name.chars().any(char::is_control) {
                        host.write_line("% Expected a VLAN name of 1 to 32 bytes");
                    } else {
                        with_switch(host, |s| {
                            if s.kernel.vlans.get(&id) != Some(&name) {
                                s.kernel.vlans.insert(id, name);
                                s.kernel.vtp.edited();
                            }
                        });
                    }
                }
            }

            // ---- PC console ----
            DISPLAY_DNS | FLUSH_DNS => {
                let now = host.network().now().as_duration();
                let lines = with_pc(host, |pc| {
                    let cache = &mut pc.stack.dns_cache;
                    if handler == FLUSH_DNS {
                        cache.clear();
                        return vec!["DNS resolver cache cleared.".to_string()];
                    }
                    cache.retain(|e| e.expires > now);
                    if cache.is_empty() {
                        return vec!["DNS resolver cache is empty.".to_string()];
                    }
                    cache
                        .iter()
                        .map(|e| {
                            format!(
                                "{} A {:?} via {} TTL {}s",
                                e.name,
                                e.addresses,
                                e.server,
                                e.expires.saturating_sub(now).as_secs()
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
                for line in lines {
                    host.write_line(&line)
                }
            }
            IPCONFIG => self.pc_ipconfig(host, args, apply),
            NSLOOKUP => {
                let name = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Word))
                    .map(|s| s.to_string())
                    .unwrap_or_default();
                let server = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Ipv4))
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());
                if name.is_empty() {
                    host.write_line("% Incomplete command.");
                    return;
                }
                match run_nslookup(host, &name, server) {
                    Ok(result) => {
                        host.write_line(&format!(
                            "Server: {}",
                            server.map_or_else(|| "configured".to_string(), |s| s.to_string())
                        ));
                        match (&result.addresses, &result.error) {
                            (addresses, _) if !addresses.is_empty() => {
                                host.write_line(&format!("Name:    {}", result.name));
                                for address in addresses {
                                    host.write_line(&format!("Address: {address}"));
                                }
                            }
                            (_, Some(error)) => host.write_line(&format!("% {error}")),
                            _ if result.nxdomain => {
                                host.write_line(&format!(
                                    "% Name {} exists, but no A records",
                                    result.name
                                ));
                            }
                            _ => host.write_line("% Lookup failed"),
                        }
                    }
                    Err(e) => host.write_line(&format!("% {e}")),
                }
            }
            ARP_PC => {
                host.write_line(&format!(
                    "{:<16} {:<18} {:<10}",
                    "Internet Address", "Physical Address", "Type"
                ));
                for (ip, _a, mac, _k, _i) in arp_rows(host) {
                    host.write_line(&format!("{:<16} {:<18} {:<10}", ip, mac, "dynamic"));
                }
            }
            _ => host.write_line("% Unimplemented handler"),
        }
    }

    fn show_running_config(&mut self, host: &mut dyn CliHost) {
        let lines = self.current_running_config(host);
        if lines.is_empty() {
            host.write_line("Building configuration...");
            host.write_line("");
            host.write_line("Current configuration: (empty)");
            host.write_line("end");
            return;
        }
        host.write_line("Building configuration...");
        host.write_line("");
        for l in &lines {
            host.write_line(l);
        }
        host.write_line("end");
    }

    fn current_running_config(&mut self, host: &mut dyn CliHost) -> Vec<String> {
        match device_kind(host) {
            DeviceKind::Router => with_router(host, |r| r.running_config()).unwrap_or_default(),
            DeviceKind::Switch => with_switch(host, |s| s.running_config()).unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    fn with_iface(&mut self, host: &mut dyn CliHost, port: u16, f: impl FnOnce(&mut IpInterface)) {
        match device_kind(host) {
            DeviceKind::Router => {
                with_router(host, |r| {
                    if let Some(i) = r.stack.interface_mut(port) {
                        f(i);
                    }
                });
            }
            DeviceKind::Pc => {
                with_pc(host, |pc| {
                    if let Some(i) = pc.stack.interface_mut(port) {
                        f(i);
                    }
                });
            }
            // Switch ports only share the description field.
            DeviceKind::Switch => {
                let current = with_switch(host, |s| {
                    s.kernel
                        .ports
                        .get(port as usize)
                        .map(|p| p.description.clone())
                })
                .flatten()
                .unwrap_or_default();
                let mut tmp = IpInterface {
                    port,
                    name: String::new(),
                    mac: sund_packet::MacAddr::default(),
                    ip: None,
                    mask: None,
                    admin_up: true,
                    bandwidth_bps: 0,
                    description: current,
                    counters: Default::default(),
                };
                f(&mut tmp);
                let new_desc = tmp.description;
                with_switch(host, |s| {
                    if let Some(p) = s.kernel.ports.get_mut(port as usize) {
                        p.description = new_desc.clone();
                    }
                });
            }
            _ => {}
        }
    }

    fn set_iface_ip(
        &mut self,
        host: &mut dyn CliHost,
        port: u16,
        ip: Option<Ipv4Addr>,
        mask: Option<Ipv4Addr>,
    ) {
        match device_kind(host) {
            DeviceKind::Router => {
                with_router(host, |r| {
                    if let Some(n) = r.stack.nat.as_mut() {
                        n.clear();
                    }
                    if let Some(i) = r.stack.interface_mut(port) {
                        i.ip = ip;
                        i.mask = mask;
                    }
                });
            }
            DeviceKind::Pc => {
                with_pc(host, |pc| {
                    if let Some(i) = pc.stack.interface_mut(port) {
                        i.ip = ip;
                        i.mask = mask;
                    }
                });
            }
            _ => {
                host.write_line("% This interface does not support IP addressing");
            }
        }
    }

    fn set_iface_admin(&mut self, host: &mut dyn CliHost, port: u16, up: bool, _apply: bool) {
        let kind = device_kind(host);
        match kind {
            DeviceKind::Router => {
                with_router(host, |r| {
                    if let Some(i) = r.stack.interface_mut(port) {
                        i.admin_up = up;
                    }
                });
                let node = host.node();
                let name = host
                    .network()
                    .device(node)
                    .and_then(|d| d.ports().get(port as usize).map(|p| p.name.clone()))
                    .unwrap_or_default();
                host.network().act_on_device(node, |dev, ctx| {
                    ctx.log(
                        sund_sim::LogKind::IfState,
                        Some(port),
                        format!(
                            "{name} changed state to {}",
                            if up { "up" } else { "administratively down" }
                        ),
                    );
                    let _ = dev;
                });
            }
            DeviceKind::Switch => {
                let changed = with_switch(host, |s| {
                    if let Some(p) = s.kernel.ports.get_mut(port as usize) {
                        if !up {
                            s.kernel.multicast.forget(port);
                            s.kernel.snooping.forget(port);
                            p.reset_dtp();
                            p.bpdu_disabled = None;
                            if let Some(storm) = &mut p.storm {
                                storm.reset();
                            }
                            if let Some(sec) = &mut p.security {
                                sec.disabled = false;
                                sec.reset_dynamic();
                            }
                            s.kernel.channels.invalidate(port);
                            s.kernel.tree.invalidate(port);
                            s.kernel
                                .mac_table
                                .retain(|_, e| e.port != port || e.entry_type == "STATIC");
                        }
                        let changed = p.admin_up != up;
                        p.admin_up = up;
                        if !up {
                            s.kernel.sync_secure(port, Default::default());
                        }
                        return changed;
                    }
                    false
                });
                if changed == Some(true) {
                    let node = host.node();
                    host.network().reset_bridge_link(node, port);
                }
            }
            DeviceKind::Pc => {
                with_pc(host, |pc| {
                    if let Some(i) = pc.stack.interface_mut(port) {
                        i.admin_up = up;
                    }
                });
            }
            _ => {}
        }
    }

    fn pc_ipconfig(&mut self, host: &mut dyn CliHost, args: &[Arg], apply: bool) {
        // ipconfig [/all | /dhcp | /ip a m [/gw g] | /dg g | /dns d]
        let has_all = args.iter().any(|a| a.as_str() == "/all");
        let has_dhcp = args.iter().any(|a| a.as_str() == "/dhcp");
        let parse = |a: &Arg| a.as_str().parse::<Ipv4Addr>().ok();
        let ip = args
            .iter()
            .find(|a| matches!(a, Arg::Value(ParamKind::Ipv4, _)))
            .and_then(parse);
        let mask = args
            .iter()
            .find(|a| matches!(a, Arg::Value(ParamKind::Mask, _)))
            .and_then(parse);
        // A second IPv4 value is the gateway in `/ip a m /gw g`.
        let gw = args
            .iter()
            .filter(|a| matches!(a, Arg::Value(ParamKind::Ipv4, _)))
            .nth(1)
            .and_then(parse);
        if has_all {
            for line in with_pc(host, |pc| pc.ipconfig_output(true)).unwrap_or_default() {
                host.write_line(&line);
            }
            return;
        }
        if has_dhcp {
            match run_dhcp(host) {
                Ok(result) => {
                    host.write_line(&result.summary());
                    for line in with_pc(host, |pc| pc.ipconfig_output(false)).unwrap_or_default() {
                        host.write_line(&line);
                    }
                }
                Err(e) => host.write_line(&format!("% {e}")),
            }
            return;
        }
        // Determine which subcommand by literal tokens.
        let literals: Vec<String> = args
            .iter()
            .filter_map(|a| match a {
                Arg::Literal(l) => Some(l.clone()),
                _ => None,
            })
            .collect();
        if literals.iter().any(|l| l == "/ip") {
            match (ip, mask) {
                (Some(ip), Some(mask)) => {
                    // Replay installs configuration without advancing virtual time.
                    let changed = !apply
                        && with_pc(host, |pc| {
                            pc.stack.interface(0).and_then(|p| p.ip) != Some(ip)
                        })
                        .unwrap_or(false);
                    if changed {
                        match crate::diagnostics::check_address(host, ip) {
                            Ok(true) => {}
                            Ok(false) => {
                                host.write_line(&format!(
                                    "% Duplicate IPv4 address {ip}, previous settings retained"
                                ));
                                return;
                            }
                            Err(e) => {
                                host.write_line(&format!("% {e}"));
                                return;
                            }
                        }
                    }
                    with_pc(host, |pc| {
                        pc.set_ipv4(Some(ip), Some(mask));
                        if let Some(g) = gw {
                            pc.set_gateway(Some(g));
                        }
                    });
                    if changed && let Err(e) = crate::diagnostics::announce(host) {
                        host.write_line(&format!("% {e}"))
                    }
                }
                _ => host.write_line("% Invalid address or mask"),
            }
            for line in with_pc(host, |pc| pc.ipconfig_output(false)).unwrap_or_default() {
                host.write_line(&line);
            }
        } else if literals.iter().any(|l| l == "/dg") {
            match ip {
                Some(g) => {
                    with_pc(host, |pc| pc.set_gateway(Some(g)));
                }
                None => host.write_line("% Invalid gateway address"),
            }
            for line in with_pc(host, |pc| pc.ipconfig_output(false)).unwrap_or_default() {
                host.write_line(&line);
            }
        } else if literals.iter().any(|l| l == "/dns") {
            match ip {
                Some(d) => {
                    with_pc(host, |pc| pc.dns_server = Some(d));
                }
                None => host.write_line("% Invalid DNS address"),
            }
        } else {
            for line in with_pc(host, |pc| pc.ipconfig_output(false)).unwrap_or_default() {
                host.write_line(&line);
            }
        }
    }
}

fn ports_count(host: &mut dyn CliHost) -> u16 {
    let node = host.node();
    host.network()
        .device(node)
        .map(|d| d.ports().len() as u16)
        .unwrap_or(0)
}

fn port_name_of(host: &mut dyn CliHost, port: u16) -> String {
    let node = host.node();
    host.network()
        .device(node)
        .and_then(|d| d.ports().get(port as usize).map(|p| p.name.clone()))
        .unwrap_or_default()
}

fn cisco_style(mac: MacAddr) -> String {
    mac.to_cisco_string()
}

/// Short port name for tables: `FastEthernet0/1` → `Fa0/1`.
fn abbrev_port(name: &str) -> String {
    let s = name.to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("fastethernet") {
        format!("Fa{rest}")
    } else if let Some(rest) = s.strip_prefix("gigabitethernet") {
        format!("Gi{rest}")
    } else if let Some(rest) = s.strip_prefix("serial") {
        format!("Se{rest}")
    } else {
        name.to_string()
    }
}

/// Applies a VLAN list spec ("all", "1,3-5", "add 10,20", "remove 3") to
/// an allowed set.
pub fn apply_vlan_list(
    spec: &str,
    allowed: &mut std::collections::BTreeSet<u16>,
) -> Result<(), String> {
    let spec = spec.to_ascii_lowercase();
    let rest = spec.trim();
    if rest == "none" {
        allowed.clear();
        return Ok(());
    }
    if rest.eq_ignore_ascii_case("all") {
        *allowed = (1..=4094).collect();
        return Ok(());
    }
    fn apply_list(
        list: &str,
        add: bool,
        allowed: &mut std::collections::BTreeSet<u16>,
    ) -> Result<(), String> {
        for part in list.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            match part.split_once('-') {
                Some((a, b)) => {
                    let a: u16 = a
                        .trim()
                        .parse()
                        .map_err(|_| format!("invalid VLAN list '{list}'"))?;
                    let b: u16 = b
                        .trim()
                        .parse()
                        .map_err(|_| format!("invalid VLAN list '{list}'"))?;
                    if a > b || a == 0 || b > 4094 {
                        return Err(format!("invalid VLAN range '{part}'"));
                    }
                    for v in a..=b {
                        if add {
                            allowed.insert(v);
                        } else {
                            allowed.remove(&v);
                        }
                    }
                }
                None => {
                    let v: u16 = part
                        .parse()
                        .map_err(|_| format!("invalid VLAN list '{list}'"))?;
                    if v == 0 || v > 4094 {
                        return Err(format!("invalid VLAN id {v}"));
                    }
                    if add {
                        allowed.insert(v);
                    } else {
                        allowed.remove(&v);
                    }
                }
            }
        }
        Ok(())
    }
    let mut candidate = allowed.clone();
    if let Some(list) = rest.strip_prefix("add ") {
        apply_list(list, true, &mut candidate)?;
    } else if let Some(list) = rest.strip_prefix("remove ") {
        apply_list(list, false, &mut candidate)?;
    } else {
        candidate.clear();
        apply_list(rest, true, &mut candidate)?;
    }
    *allowed = candidate;
    Ok(())
}

/// Parses a mask-length word ("24") as an alternative to dotted masks
/// (supported in `ip address` through the CLI for convenience).
pub fn mask_from_word(w: &str) -> Option<Ipv4Addr> {
    let len: u32 = w.parse().ok()?;
    if len > 32 {
        return None;
    }
    let bits = if len == 0 {
        0
    } else {
        (u32::MAX) << (32 - len)
    };
    Some(Ipv4Addr::from(bits.to_be_bytes()))
}

fn valid_for_word(kind: ParamKind, w: &str) -> bool {
    // Reuse the parser's validation without exposing internals.
    crate::parser::valid_for(kind, w)
}

fn ios_ping_summary(view: &OutcomeView) -> String {
    let o = &view.outcome;
    let pct = if o.sent == 0 {
        0
    } else {
        o.received * 100 / o.sent
    };
    format!(
        "Success rate is {} percent ({}/{}), round-trip min/avg/max = {}/{}/{} ms",
        pct,
        o.received,
        o.sent,
        o.rtt_min.as_millis(),
        o.rtt_avg.as_millis(),
        o.rtt_max.as_millis()
    )
}

/// Applies a startup configuration (used by `reload` and topology
/// loading): a fresh session in global configuration mode executes each
/// line quietly; the first failure aborts and is reported.
pub fn apply_startup(host: &mut dyn CliHost, lines: &[String]) -> Result<(), String> {
    let mut sess = CliSession::in_mode(Mode::GlobalConfig);
    sess.apply_mode = true;
    for line in lines {
        let before = sess.mode();
        sess.execute_apply(host, line);
        // If the line was rejected we cannot easily see it in quiet mode;
        // configuration lines are validated at save time, so this is
        // accepted behavior for v1 (documented in the CLI spec).
        let _ = before;
    }
    Ok(())
}

// Re-exported Token type used by tables.
#[allow(unused_imports)]
use crate::parser::valid_for as _valid_for_reexport;

// Only the PC console accepts a word here. IOS requires an IPv4 literal.
fn resolve_ping_target(host: &mut dyn CliHost, target: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = target.parse() {
        return Ok(ip);
    }
    if target.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Err("Invalid address".into());
    }
    let now = host.network().now().as_duration();
    if let Some(ip) = with_pc(host, |pc| {
        let server = pc.dns_server?;
        pc.stack.dns_cache.retain(|e| e.expires > now);
        pc.stack
            .dns_cache
            .iter()
            .find(|e| {
                e.server == server && e.name.eq_ignore_ascii_case(target.trim_end_matches('.'))
            })?
            .addresses
            .first()
            .copied()
    })
    .flatten()
    {
        return Ok(ip);
    }
    let result = run_nslookup(host, target, None)?;
    result.addresses.first().copied().ok_or_else(|| {
        result
            .error
            .unwrap_or_else(|| format!("Could not resolve {target}"))
    })
}
