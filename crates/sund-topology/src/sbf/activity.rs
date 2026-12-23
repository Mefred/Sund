//! Optional activity tail. A rule contains one typed predicate.
use super::*;
use sund_activity::{Activity, Objective, Task};

pub(super) fn write(b: &mut Vec<u8>, a: &Activity) -> Result<()> {
    a.validate()?;
    string(b, &a.instructions);
    string(b, &a.feedback);
    put(b, a.attempts.into());
    put(b, a.best.into());
    put(b, a.objectives.len() as u64);
    for o in &a.objectives {
        string(b, &o.title);
        string(b, &o.hint);
        put(b, o.points.into());
        put(b, o.requires.map_or(0, |i| i as u64 + 1));
        match &o.check {
            Task::EtherChannel {
                device,
                group,
                mode,
                members,
            } => {
                b.push(13);
                string(b, device);
                put(b, (*group).into());
                b.push(
                    sund_devices::lacp::Mode::ALL
                        .iter()
                        .position(|m| m.name() == mode)
                        .ok_or("invalid channel mode")? as u8,
                );
                put(b, (*members).into());
            }
            Task::OspfElection {
                device,
                interface,
                dr,
                bdr,
            } => {
                b.push(16);
                string(b, device);
                string(b, interface);
                b.extend(dr.octets());
                b.extend(bdr.octets());
            }
            Task::OspfRoute {
                device,
                destination,
                gateway,
            } => {
                b.push(12);
                string(b, device);
                b.extend(destination.octets());
                b.extend(gateway.octets());
            }
            Task::PatEcho {
                device,
                from,
                to,
                global,
            } => {
                b.push(15);
                string(b, device);
                string(b, from);
                b.extend(to.octets());
                b.extend(global.octets());
            }
            Task::Dhcp6Lease { device, server } => {
                b.push(14);
                string(b, device);
                string(b, server);
            }
            Task::Ipv6Echo { device, to } => {
                b.push(11);
                string(b, device);
                b.extend(to.octets());
            }
            Task::DhcpLease {
                device,
                server,
                gateway,
            } => {
                b.push(9);
                string(b, device);
                b.extend(server.octets());
                b.extend(gateway.octets());
            }
            Task::DnsAnswer {
                device,
                name,
                address,
            } => {
                b.push(10);
                string(b, device);
                string(b, name);
                b.extend(address.octets());
            }
            Task::AclDeny {
                device,
                list,
                from,
                to,
            } => {
                b.push(8);
                string(b, device);
                put(b, (*list).into());
                string(b, from);
                b.extend(to.octets());
            }
            Task::GuardedAccess {
                device,
                interface,
                vlan,
            } => {
                b.push(22);
                string(b, device);
                write_port(b, interface);
                put(b, (*vlan).into());
            }
            Task::DiscoveryNeighbor {
                device,
                interface,
                protocol,
                neighbor,
            } => {
                b.push(23);
                string(b, device);
                write_port(b, interface);
                b.push(u8::from(protocol == "lldp"));
                string(b, neighbor);
            }
            Task::StpProtection {
                device,
                interface,
                state,
            } => {
                b.push(17);
                string(b, device);
                write_port(b, interface);
                string(b, state);
            }
            Task::MstRoot {
                device,
                vlan,
                instance,
            } => {
                b.push(18);
                string(b, device);
                put(b, (*vlan).into());
                put(b, (*instance).into());
            }
            Task::VtpLearned {
                device,
                domain,
                vlan,
            } => {
                b.push(19);
                string(b, device);
                string(b, domain);
                put(b, (*vlan).into());
            }
            Task::VoiceVlan {
                device,
                interface,
                vlan,
            }
            | Task::TunnelVlan {
                device,
                interface,
                vlan,
            } => {
                b.push(if matches!(o.check, Task::VoiceVlan { .. }) {
                    20
                } else {
                    21
                });
                string(b, device);
                write_port(b, interface);
                put(b, (*vlan).into());
            }
            Task::StpRoot { device } => {
                b.push(7);
                string(b, device);
            }
            Task::StpAlternate { device, interface } => {
                b.push(6);
                string(b, device);
                write_port(b, interface);
            }
            Task::Connectivity {
                from,
                to,
                min_success_pct,
            } => {
                b.push(0);
                string(b, from);
                b.extend(to.octets());
                b.push(*min_success_pct as u8)
            }
            Task::InterfaceAddress {
                device,
                interface,
                network,
                mask,
            } => {
                b.push(1);
                string(b, device);
                write_port(b, interface);
                b.extend(network.octets());
                b.extend(mask.octets());
            }
            Task::AccessVlan {
                device,
                interface,
                vlan,
            }
            | Task::TrunkVlan {
                device,
                interface,
                vlan,
            }
            | Task::PortSecurity {
                device,
                interface,
                maximum: vlan,
            } => {
                b.push(match o.check {
                    Task::AccessVlan { .. } => 2,
                    Task::TrunkVlan { .. } => 3,
                    _ => 4,
                });
                string(b, device);
                write_port(b, interface);
                put(b, (*vlan).into());
            }
            Task::Route {
                device,
                destination,
                gateway,
            } => {
                b.push(5);
                string(b, device);
                b.extend(destination.octets());
                b.extend(gateway.octets());
            }
        }
    }
    Ok(())
}

pub(super) fn read(r: &mut Reader) -> Result<Activity> {
    let mut a = Activity {
        instructions: r.text()?,
        feedback: r.text()?,
        attempts: r.count(u32::MAX as usize)? as u32,
        best: r.count(u32::MAX as usize)? as u32,
        objectives: vec![],
    };
    for i in 0..r.count(128)? {
        let title = r.text()?;
        let hint = r.text()?;
        let points = r.count(65535)? as u16;
        let requires = r.count(i)?.checked_sub(1);
        let tag = r.byte()?;
        let device = r.text()?;
        let check = match tag {
            22 => Task::GuardedAccess {
                device,
                interface: read_port(r)?,
                vlan: r.count(4094)? as u16,
            },
            23 => Task::DiscoveryNeighbor {
                device,
                interface: read_port(r)?,
                protocol: match r.byte()? {
                    0 => "cdp",
                    1 => "lldp",
                    _ => return Err("unknown discovery protocol"),
                }
                .into(),
                neighbor: r.text()?,
            },
            19 => Task::VtpLearned {
                device,
                domain: r.text()?,
                vlan: r.count(1005)? as u16,
            },
            20 => Task::VoiceVlan {
                device,
                interface: read_port(r)?,
                vlan: r.count(4094)? as u16,
            },
            21 => Task::TunnelVlan {
                device,
                interface: read_port(r)?,
                vlan: r.count(4094)? as u16,
            },
            18 => Task::MstRoot {
                device,
                vlan: r.count(4094)? as u16,
                instance: r.count(4094)? as u16,
            },
            17 => Task::StpProtection {
                device,
                interface: read_port(r)?,
                state: r.text()?,
            },
            16 => Task::OspfElection {
                device,
                interface: r.text()?,
                dr: r.ip()?,
                bdr: r.ip()?,
            },
            15 => Task::PatEcho {
                device,
                from: r.text()?,
                to: r.ip()?,
                global: r.ip()?,
            },
            14 => Task::Dhcp6Lease {
                device,
                server: r.text()?,
            },
            13 => Task::EtherChannel {
                device,
                group: r.count(4096)? as u16,
                mode: sund_devices::lacp::Mode::ALL
                    .get(r.byte()? as usize)
                    .ok_or("invalid channel mode")?
                    .name()
                    .into(),
                members: r.count(65535)? as u16,
            },
            12 => Task::OspfRoute {
                device,
                destination: r.ip()?,
                gateway: r.ip()?,
            },
            11 => Task::Ipv6Echo {
                device,
                to: std::net::Ipv6Addr::from(<[u8; 16]>::try_from(r.take(16)?).unwrap()),
            },
            9 => Task::DhcpLease {
                device,
                server: r.ip()?,
                gateway: r.ip()?,
            },
            10 => Task::DnsAnswer {
                device,
                name: r.text()?,
                address: r.ip()?,
            },
            0 => Task::Connectivity {
                from: device,
                to: r.ip()?,
                min_success_pct: r.byte()?.into(),
            },
            1 => Task::InterfaceAddress {
                device,
                interface: read_port(r)?,
                network: r.ip()?,
                mask: r.ip()?,
            },
            2..=4 => {
                let interface = read_port(r)?;
                let vlan = r.count(4094)? as u16;
                match tag {
                    2 => Task::AccessVlan {
                        device,
                        interface,
                        vlan,
                    },
                    3 => Task::TrunkVlan {
                        device,
                        interface,
                        vlan,
                    },
                    _ => Task::PortSecurity {
                        device,
                        interface,
                        maximum: vlan,
                    },
                }
            }
            8 => Task::AclDeny {
                device,
                list: r.count(2699)? as u16,
                from: r.text()?,
                to: r.ip()?,
            },
            7 => Task::StpRoot { device },
            6 => Task::StpAlternate {
                device,
                interface: read_port(r)?,
            },
            5 => Task::Route {
                device,
                destination: r.ip()?,
                gateway: r.ip()?,
            },
            _ => return Err("unknown objective type"),
        };
        a.objectives.push(Objective {
            title,
            hint,
            points,
            requires,
            check,
        });
    }
    a.validate()?;
    Ok(a)
}
