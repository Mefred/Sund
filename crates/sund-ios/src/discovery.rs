use crate::{Arg, CliHost, Mode, Node, Token::Lit as L};
use sund_devices::{Router, Switch};
use sund_packet::discovery::Protocol;
use sund_sim::device::PortType;
pub const RUN: u16 = 620;
const CDP: u16 = 621;
const TX: u16 = 622;
const RX: u16 = 623;
pub const SHOW: u16 = 624;
pub fn register(g: &mut Node, f: &mut Node, user: &mut Node) {
    for name in ["cdp", "lldp"] {
        g.add(
            &[L(name), L("run")],
            "Enable Ethernet neighbor discovery",
            RUN,
        );
        g.add(
            &[L("no"), L(name), L("run")],
            "Stop discovery and clear neighbors",
            RUN,
        );
        user.add(
            &[L("show"), L(name), L("neighbors")],
            "List live advertisements",
            SHOW,
        );
        user.add(
            &[L("show"), L(name), L("neighbors"), L("detail")],
            "Include source MAC and capabilities",
            SHOW,
        );
    }
    for (name, cmd, h) in [
        ("cdp", "enable", CDP),
        ("lldp", "transmit", TX),
        ("lldp", "receive", RX),
    ] {
        f.add(
            &[L(name), L(cmd)],
            "Enable interface discovery direction",
            h,
        );
        f.add(
            &[L("no"), L(name), L(cmd)],
            "Disable interface discovery direction",
            h,
        );
    }
}
pub fn execute(host: &mut dyn CliHost, h: u16, args: &[Arg], mode: Mode) {
    let node = host.node();
    let ports = crate::commands::ports_of(host);
    let now = host.network().now().as_duration();
    let p = if args.iter().any(|a| a.as_str() == "cdp") {
        Protocol::Cdp
    } else {
        Protocol::Lldp
    };
    let on = args[0].as_str() != "no";
    let mut rows = vec![];
    host.network().act_on_device(node, |dev, ctx| {
        let agent = if let Some(s) = dev.as_any_mut().downcast_mut::<Switch>() {
            &mut s.discovery
        } else if let Some(r) = dev.as_any_mut().downcast_mut::<Router>() {
            &mut r.discovery
        } else {
            return;
        };
        if h == RUN {
            agent.configure(ctx, p, on);
            return;
        }
        if h == SHOW {
            if !agent.enabled.contains(&p) {
                rows.push(format!("{} is disabled", p.name()));
                return;
            }
            rows.push("Device ID  Local interface  Holdtime  Port ID".into());
            for (&(kind, i), n) in &agent.neighbors {
                if kind != p || n.expires <= now {
                    continue;
                }
                let detail = if args.len() == 4 {
                    format!(" {} {}", if n.router { "Router" } else { "Bridge" }, n.mac)
                } else {
                    String::new()
                };
                rows.push(format!(
                    "{} {} {}s {}{detail}",
                    n.system,
                    ports[i as usize].name,
                    (n.expires - now).as_secs(),
                    n.port
                ));
            }
            return;
        }
        let Mode::IfConfig(i) = mode else { return };
        if !ports
            .get(i as usize)
            .is_some_and(|d| matches!(d.port_type, PortType::Ethernet | PortType::GigabitEthernet))
        {
            rows.push("% Discovery requires physical Ethernet".into());
            return;
        }
        if h != RX {
            if on {
                agent.no_tx.remove(&(p, i));
            } else {
                agent.no_tx.insert((p, i));
            }
        }
        if h != TX {
            if on {
                agent.no_rx.remove(&(p, i));
            } else {
                agent.no_rx.insert((p, i));
                agent.neighbors.remove(&(p, i));
            }
        }
    });
    for row in rows {
        host.write_line(&row)
    }
}
