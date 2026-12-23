//! Passive listener and multicast-router learning, scoped by VLAN.
use std::{collections::BTreeMap, net::IpAddr, time::Duration};
use sund_packet::{
    EtherType, Frame,
    membership::{self, Event},
};
#[derive(Default, Clone, Debug)]
pub struct Listeners {
    pub enabled: [bool; 2],
    pub members: BTreeMap<(u16, IpAddr, u16), Duration>,
    pub routers: BTreeMap<(u16, bool, u16), Duration>,
}
impl Listeners {
    pub fn expire(&mut self, now: Duration) {
        self.members.retain(|_, end| *end > now);
        self.routers.retain(|_, end| *end > now);
    }
    pub fn forget(&mut self, i: u16) {
        self.members.retain(|&(_, _, j), _| j != i);
        self.routers.retain(|&(_, _, j), _| j != i);
    }
    pub fn prune(&mut self, f: &Frame, v: u16, i: u16, ports: &mut Vec<u16>, now: Duration) {
        let v6 = f.ethertype == EtherType::Ipv6;
        if !self.enabled[usize::from(v6)]
            || !f.dst.is_multicast()
            || f.dst.is_broadcast()
            || f.vlans.len() > 1
        {
            return;
        }
        if let Some((event, group)) = membership::message(f) {
            self.expire(now);
            if i == u16::MAX {
                return;
            }
            let key = (v, group, i);
            match event {
                Event::Query => {
                    self.routers
                        .insert((v, v6, i), now + Duration::from_secs(255));
                }
                Event::Report if self.members.len() < 8192 || self.members.contains_key(&key) => {
                    self.members.insert(key, now + Duration::from_secs(260));
                }
                Event::Leave => {
                    if let Some(end) = self.members.get_mut(&key) {
                        *end = (*end).min(now + Duration::from_secs(2))
                    }
                }
                _ => {}
            }
            return;
        }
        let Some(group) = membership::destination(f) else {
            return;
        };
        // Unknown multicast continues to flood. Never suppress link-local control.
        if self
            .members
            .range((v, group, 0)..=(v, group, u16::MAX))
            .any(|(_, end)| *end > now)
        {
            ports.retain(|&j| {
                self.members.get(&(v, group, j)).is_some_and(|t| *t > now)
                    || self.routers.get(&(v, v6, j)).is_some_and(|t| *t > now)
            });
        }
    }
}
