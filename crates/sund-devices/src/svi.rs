//! VLAN interfaces use dense internal indices, independent of physical port numbers.
use crate::{IpInterface, IpStack, SwitchKernel};
use std::collections::BTreeMap;
use sund_packet::{Frame, MacAddr};
use sund_sim::{NetCtx, device::DeviceTimerId};

#[derive(Clone, Debug)]
pub struct Svis {
    pub stack: IpStack,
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
            vlans: Default::default(),
            enabled: Default::default(),
        }
    }
    pub fn create(&mut self, v: u16) {
        if self.vlans.contains_key(&v) {
            return;
        }
        let i = self.vlans.len() as u16;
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
        self.stack.passive_config(lines);
        self.stack.static_config(lines);
    }
}
impl SwitchKernel {
    pub fn sync_svis(&mut self, ctx: &NetCtx) {
        let Some(s) = &mut self.svis else { return };
        for (&v, &i) in &s.vlans {
            let up = s.enabled.contains(&v)
                && self.vlans.contains_key(&v)
                && self.ports.iter().any(|p| {
                    p.is_forwarding()
                        && p.mode.carries(v)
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
