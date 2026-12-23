//! Negotiation and service VLAN commands.
use crate::{
    Arg, Mode, Node,
    ParamKind::{Number, Word},
    Token::{Lit as L, Param as P},
};
use sund_devices::{PortMode, SwitchKernel, vlan_control::Role};
use sund_packet::vlan::Offer;
pub const DYNAMIC: u16 = 550;
const SILENT: u16 = 551;
const NEGOTIATE: u16 = 552;
const VOICE: u16 = 553;
const NO_VOICE: u16 = 554;
const TUNNEL: u16 = 555;
const QINQ: u16 = 556;
const NO_QINQ: u16 = 557;
const DOMAIN: u16 = 558;
const ROLE: u16 = 559;
const REV: u16 = 560;
const STATUS: u16 = 561;
const PORTS: u16 = 562;
const SET_BALANCE: u16 = 563;
const RESET_BALANCE: u16 = 564;
pub const SHOW_BALANCE: u16 = 565;
pub const PASSWORD: u16 = 566;
use sund_devices::lacp::Balance;

pub fn register(g: &mut Node, f: &mut Node, user: &mut Node) {
    for balance in Balance::ALL {
        g.add(
            &[L("port-channel"), L("load-balance"), L(balance.name())],
            "Select EtherChannel flow hash",
            SET_BALANCE,
        );
    }
    g.add(
        &[L("no"), L("port-channel"), L("load-balance")],
        "Restore source and destination MAC hashing",
        RESET_BALANCE,
    );
    user.add(
        &[L("show"), L("etherchannel"), L("load-balance")],
        "Show EtherChannel flow hash",
        SHOW_BALANCE,
    );
    for mode in ["auto", "desirable"] {
        f.add(
            &[L("switchport"), L("mode"), L("dynamic"), L(mode)],
            "Negotiate trunking",
            DYNAMIC,
        );
    }
    f.add(&[L("switchport"), L("nonegotiate")], "Suppress DTP", SILENT);
    f.add(
        &[L("no"), L("switchport"), L("nonegotiate")],
        "Permit DTP",
        NEGOTIATE,
    );
    f.add(
        &[L("switchport"), L("voice"), L("vlan"), P(Number)],
        "Accept tagged voice traffic",
        VOICE,
    );
    f.add(
        &[L("no"), L("switchport"), L("voice"), L("vlan")],
        "Disable voice VLAN",
        NO_VOICE,
    );
    f.add(
        &[L("switchport"), L("mode"), L("dot1q-tunnel")],
        "Tunnel customer tags using the access VLAN",
        TUNNEL,
    );
    f.add(
        &[L("switchport"), L("trunk"), L("qinq")],
        "Allow stacked service tags on provider trunk",
        QINQ,
    );
    f.add(
        &[L("no"), L("switchport"), L("trunk"), L("qinq")],
        "Reject stacked tags",
        NO_QINQ,
    );
    g.add(
        &[L("vtp"), L("password"), P(Word)],
        "Authenticate Sund VTP updates (lab password)",
        PASSWORD,
    );
    g.add(
        &[L("no"), L("vtp"), L("password")],
        "Disable Sund VTP authentication",
        PASSWORD,
    );
    g.add(&[L("vtp"), L("domain"), P(Word)], "VTP domain", DOMAIN);
    for role in ["server", "client", "transparent", "off"] {
        g.add(
            &[L("vtp"), L("mode"), L(role)],
            "Select VLAN database role",
            ROLE,
        );
    }
    g.add(
        &[L("vtp"), L("revision"), P(Number)],
        "Set Sund database revision",
        REV,
    );
    user.add(
        &[L("show"), L("vtp"), L("status")],
        "VLAN database revision and updates",
        STATUS,
    );
    user.add(
        &[L("show"), L("dtp"), L("interface")],
        "Negotiation and peer state",
        PORTS,
    );
    user.add(
        &[L("show"), L("interfaces"), L("switchport")],
        "Switchport policy and operational state",
        PORTS,
    );
}
pub fn execute(
    k: &mut SwitchKernel,
    mode: Mode,
    h: u16,
    args: &[Arg],
    apply: bool,
) -> Result<Vec<String>, String> {
    let last = args.last().unwrap().as_str();
    let v = &mut k.vtp;
    match h {
        SET_BALANCE => {
            k.channels.balance = Balance::ALL
                .into_iter()
                .find(|b| b.name() == last)
                .ok_or("Invalid hash")?
        }
        RESET_BALANCE => k.channels.balance = Balance::default(),
        SHOW_BALANCE => {
            return Ok(vec![format!(
                "EtherChannel load balancing: {}",
                k.channels.balance.name()
            )]);
        }
        PASSWORD => {
            let key = if args[0].as_str() == "no" { "" } else { last };
            if key.len() > 64 || key.chars().any(char::is_control) {
                return Err("Expected at most 64 bytes".into());
            }
            v.password(key);
        }
        DOMAIN => {
            if last.len() > 32 || last.chars().any(char::is_control) {
                return Err("Expected domain up to 32 bytes".into());
            }
            if v.domain != last {
                v.domain = last.into();
                v.reset();
                if v.role == Role::Server {
                    v.edited();
                }
                for p in &mut k.ports {
                    p.reset_dtp();
                }
                k.topology_change();
            }
        }
        ROLE => {
            let role = match last {
                "server" => Role::Server,
                "client" => Role::Client,
                "transparent" => Role::Transparent,
                _ => Role::Off,
            };
            if v.role != role {
                v.role = role;
                v.reset();
                v.edited();
            }
        }
        REV => {
            if v.role == Role::Client && !apply {
                return Err("Cannot set the revision on a VTP client".into());
            }
            let revision = last
                .parse::<u32>()
                .map_err(|_| "Expected 32-bit revision")?;
            v.reset();
            v.revision = revision;
        }
        STATUS => {
            return Ok(vec![format!(
                "VTP {} domain [{}] revision {} VLANs {} accepted {} rejected {} authentication {} failures {}",
                v.role.name(),
                v.domain,
                v.revision,
                k.vlans.len(),
                v.accepted,
                v.rejected,
                if v.protected() { "Sund HMAC" } else { "off" },
                v.auth_failures
            )]);
        }
        PORTS => {
            return Ok(k
                .ports
                .iter()
                .map(|p| {
                    if p.routed {
                        return format!("{} switchport disabled (routed)", p.name);
                    }
                    format!(
                        "{} admin {} operational {} peer {}{}{}{}",
                        p.name,
                        p.offer().name(),
                        if matches!(p.mode, PortMode::Trunk { .. }) {
                            "trunk"
                        } else {
                            "access"
                        },
                        p.dtp.peer.map_or("none", |(o, _)| o.name()),
                        if p.dtp.silent { " nonegotiate" } else { "" },
                        p.voice
                            .map_or(String::new(), |v| format!(" voice VLAN {v}")),
                        if p.tunnel {
                            " dot1q-tunnel"
                        } else if p.qinq {
                            " qinq"
                        } else {
                            ""
                        }
                    )
                })
                .collect());
        }
        _ => {
            let Mode::IfConfig(i) = mode else {
                return Err("Select a physical switchport".into());
            };
            if k.channels.config.contains_key(&i) {
                return Err("Remove channel membership first".into());
            }
            let p = &mut k.ports[i as usize];
            match h {
                DYNAMIC => {
                    if p.dtp.silent
                        || p.security.is_some()
                        || p.voice.is_some()
                        || p.tunnel
                        || p.qinq
                    {
                        return Err("Incompatible switchport policy for dynamic trunk".into());
                    }
                    p.reset_dtp();
                    p.dtp.access = match p.mode {
                        PortMode::Access(a) => a,
                        PortMode::Trunk { native, .. } => native,
                    };
                    p.dtp.dynamic = Some(if last == "auto" {
                        Offer::Auto
                    } else {
                        Offer::Desirable
                    });
                    p.reset_dtp();
                }
                SILENT | NEGOTIATE => {
                    if p.dtp.dynamic.is_some() {
                        return Err("Set a static mode first".into());
                    }
                    p.dtp.silent = h == SILENT;
                    p.reset_dtp();
                }
                VOICE | TUNNEL => {
                    let PortMode::Access(data) = p.mode else {
                        return Err("Requires static access mode".into());
                    };
                    if p.dtp.dynamic.is_some() || p.security.is_some() {
                        return Err("Incompatible access policy".into());
                    }
                    if h == VOICE {
                        let id = last
                            .parse::<u16>()
                            .ok()
                            .filter(|n| (1..=4094).contains(n) && *n != data)
                            .ok_or("Expected a distinct voice VLAN 1-4094")?;
                        if p.tunnel {
                            return Err("Disable tunneling first".into());
                        }
                        if v.role != Role::Client && !k.vlans.contains_key(&id) {
                            k.vlans.insert(id, format!("VLAN{id:04}"));
                            v.edited();
                        }
                        p.voice = Some(id);
                    } else {
                        if p.voice.is_some() {
                            return Err("Remove voice VLAN first".into());
                        }
                        p.tunnel = true;
                    }
                }
                NO_VOICE => p.voice = None,
                QINQ | NO_QINQ => {
                    if p.dtp.dynamic.is_some() || !matches!(p.mode, PortMode::Trunk { .. }) {
                        return Err("Requires a static provider trunk".into());
                    }
                    p.qinq = h == QINQ;
                }
                _ => return Err("Unsupported VLAN command".into()),
            }
            k.tree.invalidate(i);
            k.topology_change();
        }
    }
    Ok(vec![])
}
