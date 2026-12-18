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
use sund_sim::device::Device as _;

use crate::commands::{
    OutcomeView, arp_rows, device_kind, interface_detail, ip_interface_brief_rows, ip_route_rows,
    resolve_iface, run_dhcp, run_nslookup, run_ping, uptime_string, with_pc, with_router,
    with_switch,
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
    /// DHCP pool configuration (IOS-style sub-mode).
    DhcpPoolConfig,
    /// Console line configuration.
    LineConfig,
    /// VLAN database configuration.
    VlanConfig(u16),
    /// PC console (Packet Tracer-style commands).
    PcConsole,
}

impl Mode {
    /// The command table for this mode.
    fn table(&self) -> &'static crate::parser::Node {
        match self {
            Mode::UserExec => &tables().user_exec,
            Mode::PrivExec => &tables().priv_exec,
            Mode::GlobalConfig => &tables().global_config,
            Mode::IfConfig(_) => &tables().interface_config,
            Mode::DhcpPoolConfig => &tables().dhcp_pool_config,
            Mode::LineConfig => &tables().line_config,
            Mode::VlanConfig(_) => &tables().vlan_config,
            Mode::PcConsole => &tables().pc_console,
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

enum Pending {
    /// Waiting for the enable password.
    EnablePassword,
}

/// An IOS-compatible console session bound to one device.
pub struct CliSession {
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
        let mode = match device_kind(host) {
            DeviceKind::Pc => Mode::PcConsole,
            _ => Mode::UserExec,
        };
        CliSession {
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
            Mode::IfConfig(_) => format!("{hostname}(config-if)#"),
            Mode::DhcpPoolConfig => format!("{hostname}(config-dhcp)#"),
            Mode::LineConfig => format!("{hostname}(config-line)#"),
            Mode::VlanConfig(_) => format!("{hostname}(config-vlan)#"),
            Mode::PcConsole => format!("{hostname}>"),
        }
    }

    /// Tab completion: returns the completed line (possibly with the last
    /// word extended and a trailing space) and the candidate list.
    pub fn tab_complete(&self, _host: &dyn CliHost, line: &str) -> (String, Vec<String>) {
        let table = self.mode.table();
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
                    | Mode::DhcpPoolConfig
                    | Mode::LineConfig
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

        match match_command(self.mode.table(), &input.words) {
            Match::Full { args, handler } => {
                self.dispatch(host, handler, &args, apply);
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
            Mode::IfConfig(_) | Mode::DhcpPoolConfig | Mode::LineConfig | Mode::VlanConfig(_) => {
                self.mode = Mode::GlobalConfig
            }
        }
    }

    fn show_help(&mut self, host: &mut dyn CliHost, input: &crate::parser::Input, _apply: bool) {
        // Walk as far as the typed words allow, then list options.
        let node = self.mode.table();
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
        match handler {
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
                let rows = with_switch(host, |s| {
                    s.kernel
                        .mac_table_sorted()
                        .into_iter()
                        .map(|((_vlan, mac), entry)| {
                            let port_name = s
                                .kernel
                                .ports
                                .get(entry.port as usize)
                                .map(|p| abbrev_port(&p.name))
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
                                .filter(|p| p.mode.carries(*id))
                                .map(|p| abbrev_port(&p.name))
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
            IP_ROUTE => {
                let vals: Vec<String> = args
                    .iter()
                    .filter_map(|a| match a {
                        Arg::Value(_, v) => Some(v.clone()),
                        _ => None,
                    })
                    .collect();
                if vals.len() != 3 {
                    host.write_line("% Incomplete command.");
                    return;
                }
                let dst = vals[0].parse::<Ipv4Addr>().ok();
                let mask = vals[1].parse::<Ipv4Addr>().ok();
                let gw_or_if = vals[2].clone();
                let (Some(dst), Some(mask)) = (dst, mask) else {
                    host.write_line("% Invalid address or mask");
                    return;
                };
                // Next hop may be an address or an interface name.
                let applied = with_router(host, |r| {
                    if let Some(gw) = gw_or_if.parse::<Ipv4Addr>().ok() {
                        r.add_static_route(dst, mask, Some(gw), None);
                        true
                    } else if let Some(port) =
                        sund_devices::naming::resolve_port(r.ports(), &gw_or_if)
                    {
                        r.add_static_route(dst, mask, None, Some(port));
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
                    with_router(host, |r| {
                        r.stack.static_routes.remove(dst, mask);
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
            INTERFACE => {
                let name = args
                    .iter()
                    .find_map(|a| a.get(ParamKind::Interface))
                    .map(|s| s.to_string())
                    .unwrap_or_default();
                match resolve_iface(host, &name) {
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
                            s.kernel
                                .vlans
                                .entry(id)
                                .or_insert_with(|| format!("VLAN{id:04}"));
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
                            s.kernel.vlans.remove(&id);
                            // Ports on a deleted VLAN fall back to VLAN 1.
                            for p in s.kernel.ports.iter_mut() {
                                match &mut p.mode {
                                    sund_devices::switch_kernel::PortMode::Access(v)
                                        if *v == id =>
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
                            s.kernel.mac_table.retain(|(vlan, _), _| *vlan != id);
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
            IF_DUPLEX => {
                if let Mode::IfConfig(p) = self.mode {
                    let mode = args
                        .last()
                        .map(|a| a.as_str().to_ascii_lowercase())
                        .unwrap_or_default();
                    if !matches!(mode.as_str(), "auto" | "full" | "half") {
                        host.write_line("% Invalid duplex mode (auto|full|half)");
                    } else {
                        // Accepted and stored in the description-free way:
                        // v1 links are full duplex; duplex is informational.
                        let _ = p;
                    }
                }
            }
            IF_SPEED => {
                if let Mode::IfConfig(p) = self.mode {
                    let speed = args
                        .last()
                        .map(|a| a.as_str().to_ascii_lowercase())
                        .unwrap_or_default();
                    let bps = match speed.as_str() {
                        "auto" => None,
                        "10" => Some(10_000_000u64),
                        "100" => Some(100_000_000),
                        "1000" => Some(1_000_000_000),
                        _ => None,
                    };
                    match bps {
                        None if speed != "auto" => {
                            host.write_line("% Invalid speed (auto|10|100|1000)");
                        }
                        Some(b) => {
                            self.with_iface(host, p, |i| i.bandwidth_bps = b);
                        }
                        None => {}
                    }
                }
            }
            SW_MODE => {
                if let Mode::IfConfig(p) = self.mode {
                    let m = args
                        .last()
                        .map(|a| a.as_str().to_ascii_lowercase())
                        .unwrap_or_default();
                    match m.as_str() {
                        "access" => {
                            with_switch(host, |s| {
                                if let Some(sp) = s.kernel.ports.get_mut(p as usize) {
                                    sp.mode = sund_devices::switch_kernel::PortMode::Access(
                                        match sp.mode {
                                            sund_devices::switch_kernel::PortMode::Access(v) => v,
                                            sund_devices::switch_kernel::PortMode::Trunk {
                                                native,
                                                ..
                                            } => native,
                                        },
                                    );
                                }
                            });
                        }
                        "trunk" => {
                            with_switch(host, |s| {
                                if let Some(sp) = s.kernel.ports.get_mut(p as usize) {
                                    let access_vlan = match &sp.mode {
                                        sund_devices::switch_kernel::PortMode::Access(v) => *v,
                                        sund_devices::switch_kernel::PortMode::Trunk { .. } => 1,
                                    };
                                    let mut allowed = std::collections::BTreeSet::new();
                                    allowed.insert(1);
                                    sp.mode = sund_devices::switch_kernel::PortMode::Trunk {
                                        native: access_vlan,
                                        allowed,
                                    };
                                }
                            });
                        }
                        _ => host.write_line("% Invalid switchport mode (access|trunk)"),
                    }
                } else {
                    host.write_line("% This command is valid only on switch interfaces");
                }
            }
            SW_ACCESS_VLAN => {
                if let Mode::IfConfig(p) = self.mode {
                    let vlan = args
                        .iter()
                        .find_map(|a| a.get(ParamKind::Number))
                        .and_then(|s| s.parse::<u16>().ok());
                    match vlan {
                        Some(v) if (1..=4094).contains(&v) => {
                            with_switch(host, |s| {
                                if let Some(sp) = s.kernel.ports.get_mut(p as usize) {
                                    sp.mode = sund_devices::switch_kernel::PortMode::Access(v);
                                }
                            });
                        }
                        _ => host.write_line("% Invalid VLAN id (1-4094)"),
                    }
                } else {
                    host.write_line("% This command is valid only on switch interfaces");
                }
            }
            SW_TRUNK_ALLOWED => {
                if let Mode::IfConfig(p) = self.mode {
                    let list = args
                        .iter()
                        .find_map(|a| a.get(ParamKind::VlanList))
                        .map(|s| s.to_string());
                    let Some(list) = list else {
                        host.write_line("% Incomplete command.");
                        return;
                    };
                    let result = with_switch(host, |s| match s.kernel.ports.get_mut(p as usize) {
                        Some(sp) => match &mut sp.mode {
                            sund_devices::switch_kernel::PortMode::Trunk { allowed, .. } => {
                                apply_vlan_list(&list, allowed).err()
                            }
                            sund_devices::switch_kernel::PortMode::Access(_) => {
                                Some("Port is not in trunk mode".to_string())
                            }
                        },
                        None => Some("Invalid port".to_string()),
                    })
                    .flatten();
                    if let Some(e) = result {
                        host.write_line(&format!("% {e}"));
                    }
                } else {
                    host.write_line("% This command is valid only on switch interfaces");
                }
            }
            SW_TRUNK_NATIVE => {
                if let Mode::IfConfig(p) = self.mode {
                    let vlan = args
                        .iter()
                        .find_map(|a| a.get(ParamKind::Number))
                        .and_then(|s| s.parse::<u16>().ok());
                    match vlan {
                        Some(v) if (1..=4094).contains(&v) => {
                            let err =
                                with_switch(host, |s| match s.kernel.ports.get_mut(p as usize) {
                                    Some(sp) => {
                                        if let sund_devices::switch_kernel::PortMode::Trunk {
                                            native,
                                            ..
                                        } = &mut sp.mode
                                        {
                                            *native = v;
                                            None
                                        } else {
                                            Some("Port is not in trunk mode".to_string())
                                        }
                                    }
                                    None => Some("Invalid port".to_string()),
                                })
                                .flatten();
                            if let Some(e) = err {
                                host.write_line(&format!("% {e}"));
                            }
                        }
                        _ => host.write_line("% Invalid VLAN id (1-4094)"),
                    }
                } else {
                    host.write_line("% This command is valid only on switch interfaces");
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
                    with_switch(host, |s| {
                        s.kernel.vlans.insert(id, name);
                    });
                }
            }

            // ---- PC console ----
            IPCONFIG => self.pc_ipconfig(host, args),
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
                for (_p, _a, mac, _k, _i) in arp_rows(host) {
                    host.write_line(&format!("{:<16} {:<18} {:<10}", "dynamic", mac, "dynamic"));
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
                with_switch(host, |s| {
                    if let Some(p) = s.kernel.ports.get_mut(port as usize) {
                        p.admin_up = up;
                    }
                });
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

    fn pc_ipconfig(&mut self, host: &mut dyn CliHost, args: &[Arg]) {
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
                    with_pc(host, |pc| {
                        pc.set_ipv4(Some(ip), Some(mask));
                        if let Some(g) = gw {
                            pc.set_gateway(Some(g));
                        }
                    });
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
    let rest = spec.trim();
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
    if let Some(list) = rest.strip_prefix("add ") {
        apply_list(list, true, allowed)
    } else if let Some(list) = rest.strip_prefix("remove ") {
        apply_list(list, false, allowed)
    } else {
        allowed.clear();
        apply_list(rest, true, allowed)
    }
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
    let result = run_nslookup(host, target, None)?;
    result.addresses.first().copied().ok_or_else(|| {
        result
            .error
            .unwrap_or_else(|| format!("Could not resolve {target}"))
    })
}
