//! VLAN interfaces use dense internal indices, independent of physical port numbers.
use crate::{IpInterface, IpStack, SwitchKernel};
use std::collections::BTreeMap;
use sund_packet::{Frame, MacAddr};
use sund_sim::{NetCtx, device::DeviceTimerId};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Routed {
    Physical(u16),
    Bundle(u16),
}

#[derive(Clone, Debug)]
pub struct Svis {
    pub stack: IpStack,
    // Keep allocated slots stable across link failure and member reselection.
    pub routed: BTreeMap<Routed, u16>,
    pub vlans: BTreeMap<u16, u16>,
    pub enabled: std::collections::BTreeSet<u16>,
    mac: MacAddr,
}
impl Svis {
    pub fn new(name: String, mut mac: MacAddr) -> Self {
        mac.0[2] ^= 128;
        let mut stack = IpStack::new(name, 0, false);
        stack.bridge_output = Some(Vec::new());
        Self {
            stack,
            mac,
            routed: Default::default(),
            vlans: Default::default(),
            enabled: Default::default(),
        }
    }
    pub fn allocate(&mut self, key: Routed, name: String, rate: u64) {
        let next = (self.vlans.len() + self.routed.len()) as u16;
        let std::collections::btree_map::Entry::Vacant(entry) = self.routed.entry(key) else {
            return;
        };
        entry.insert(next);
        let mut mac = self.mac;
        let id = match key {
            Routed::Physical(i) => i,
            Routed::Bundle(g) => 0x8000 | g,
        };
        mac.0[2] ^= 64;
        mac.0[1] ^= (id >> 8) as u8;
        mac.0[5] = id as u8;
        self.stack.set_interface(IpInterface {
            port: next,
            name,
            mac,
            ip: None,
            mask: None,
            admin_up: false,
            bandwidth_bps: rate,
            description: String::new(),
            counters: Default::default(),
        });
    }
    pub fn configured(&self, key: Routed) -> bool {
        self.routed.get(&key).is_some_and(|&i| {
            let mut lines = vec![];
            self.stack.binding_config(&mut lines, i);
            !lines.is_empty() || self.stack.interface(i).unwrap().ip.is_some()
        })
    }
    pub fn create(&mut self, v: u16) {
        if self.vlans.contains_key(&v) {
            return;
        }
        let i = (self.vlans.len() + self.routed.len()) as u16;
        self.vlans.insert(v, i);
        self.stack.set_interface(IpInterface {
            port: i,
            name: format!("Vlan{v}"),
            mac: self.mac,
            ip: None,
            mask: None,
            admin_up: false,
            bandwidth_bps: 1_000_000_000,
            description: String::new(),
            counters: Default::default(),
        });
    }
    pub fn config(&self, lines: &mut Vec<String>) {
        if let Some(v) = &self.stack.v6 {
            lines.extend(v.config(false));
        }
        self.stack.ospf_config(lines);
        self.stack.acl_config(lines);
        self.stack.rip_config(lines);
        if self.stack.forwarding {
            lines.push("ip routing".into());
        }
        for (&v, &i) in &self.vlans {
            lines.push(format!("interface Vlan{v}"));
            self.stack.binding_config(lines, i);
            let iface = self.stack.interface(i).unwrap();
            if let (Some(ip), Some(mask)) = (iface.ip, iface.mask) {
                lines.push(format!(" ip address {ip} {mask}"));
            }
            if self.enabled.contains(&v) {
                lines.push(" no shutdown".into());
            }
            lines.push("exit".into());
        }
        for (&key, &i) in &self.routed {
            if !self.configured(key) {
                continue;
            }
            let iface = self.stack.interface(i).unwrap();
            lines.push(format!("interface {}", iface.name));
            self.stack.binding_config(lines, i);
            if let (Some(ip), Some(mask)) = (iface.ip, iface.mask) {
                lines.push(format!(" ip address {ip} {mask}"));
            }
            lines.push("exit".into());
        }
        self.stack.passive_config(lines);
        self.stack.static_config(lines);
    }
}
impl SwitchKernel {
    pub fn routed_key(&self, i: u16) -> Option<Routed> {
        self.ports.get(i as usize)?.routed.then(|| {
            self.channels
                .config
                .get(&i)
                .map_or(Routed::Physical(i), |(g, _)| Routed::Bundle(*g))
        })
    }
    pub(crate) fn routed_rx(&mut self, ctx: &mut NetCtx, port: u16, f: Frame) {
        let Some(key) = self.routed_key(port) else {
            return;
        };
        if !f.vlans.is_empty() {
            ctx.log(
                sund_sim::LogKind::FrameDrop,
                Some(port),
                "tagged frame on routed port",
            );
            return;
        }
        self.sync_svis(ctx);
        let Some(s) = &mut self.svis else { return };
        let Some(&i) = s.routed.get(&key) else { return };
        let iface = s.stack.interface(i).unwrap();
        if !iface.admin_up || !(f.dst == iface.mac || f.dst.0[0] & 1 == 1) {
            return;
        }
        s.stack.receive_frame(ctx, i, f);
        self.drain_svis(ctx);
    }
    pub fn sync_svis(&mut self, ctx: &NetCtx) {
        let Some(s) = &mut self.svis else { return };
        for (&key, &i) in &s.routed {
            let active = |p: &crate::SwitchPort| {
                p.routed && p.is_forwarding() && ctx.link_on_port(p.index).is_some()
            };
            let up = match key {
                Routed::Physical(j) => {
                    !self.channels.config.contains_key(&j) && active(&self.ports[j as usize])
                }
                Routed::Bundle(g) => {
                    !self.channels.disabled.contains(&g)
                        && self.channels.config.iter().any(|(&j, &(group, _))| {
                            group == g
                                && self.channels.logical(j) == Some(j)
                                && active(&self.ports[j as usize])
                        })
                }
            };
            s.stack.interface_mut(i).unwrap().admin_up = up;
        }
        for (&v, &i) in &s.vlans {
            let up = s.enabled.contains(&v)
                && self.vlans.contains_key(&v)
                && self.ports.iter().any(|p| {
                    p.is_forwarding()
                        && p.carries(v)
                        && ctx.link_on_port(p.index).is_some()
                        && self
                            .channels
                            .logical(p.index)
                            .is_some_and(|l| self.tree.allows(l, v, false))
                });
            s.stack.interface_mut(i).unwrap().admin_up = up;
        }
    }
    pub(crate) fn route_frame(&mut self, ctx: &mut NetCtx, v: u16, f: &Frame) -> bool {
        let Some(s) = self.svis.as_ref() else {
            return false;
        };
        let local = f.dst == s.mac;
        if !local
            && !(f.ethertype == sund_packet::EtherType::Ipv6 && f.dst.0[..2] == [51, 51])
            && !f.dst.is_broadcast()
            && f.dst != crate::rip::MAC
            && f.dst != sund_packet::ospf::MAC
            && f.dst != sund_packet::ospf::ALL_DR_MAC
        {
            return false;
        }
        let Some(&i) = s.vlans.get(&v) else {
            return local;
        };
        self.sync_svis(ctx);
        let mut copy = f.clone();
        copy.vlans.clear();
        self.svis
            .as_mut()
            .unwrap()
            .stack
            .receive_frame(ctx, i, copy);
        self.drain_svis(ctx);
        local
    }
    pub(crate) fn svi_timer(&mut self, ctx: &mut NetCtx, t: DeviceTimerId) {
        self.sync_svis(ctx);
        if let Some(s) = &mut self.svis {
            s.stack.handle_timer(ctx, t);
            self.drain_svis(ctx);
        }
    }
    pub(crate) fn drain_svis(&mut self, ctx: &mut NetCtx) {
        let s = self.svis.as_mut().unwrap();
        let mut frames = std::mem::take(s.stack.bridge_output.as_mut().unwrap());
        for (i, frame) in frames.drain(..) {
            let s = self.svis.as_ref().unwrap();
            if let Some((&key, _)) = s.routed.iter().find(|(_, idx)| **idx == i) {
                let leader = match key {
                    Routed::Physical(j) => Some(j),
                    Routed::Bundle(g) => {
                        self.channels.config.iter().find_map(|(&j, &(group, _))| {
                            (group == g && self.channels.logical(j) == Some(j)).then_some(j)
                        })
                    }
                };
                if let Some(j) = leader
                    && self.routed_key(j) == Some(key)
                    && s.stack.interface(i).unwrap().admin_up
                {
                    let out = self.channels.physical(j, &frame);
                    if self.ports[out as usize].is_forwarding() {
                        ctx.transmit(out, frame);
                    }
                }
                continue;
            }
            let v = self
                .svis
                .as_ref()
                .unwrap()
                .vlans
                .iter()
                .find_map(|(&v, &idx)| (i == idx).then_some(v))
                .unwrap();
            self.bridge_forward(ctx, v, u16::MAX, frame);
        }
        self.svis.as_mut().unwrap().stack.bridge_output = Some(frames);
    }
}
