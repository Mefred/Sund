//! Point-to-point trunk negotiation and bounded VTP subset assembly.
use crate::{PortMode, SwitchKernel, SwitchPort};
use std::{collections::BTreeMap, time::Duration};
use sund_packet::{
    Frame, MacAddr,
    vlan::{Message, Offer, advertisements},
};
use sund_sim::{LogKind, NetCtx};
#[derive(Clone, Debug, Default)]
pub struct Negotiation {
    pub dynamic: Option<Offer>,
    pub access: u16,
    pub silent: bool,
    pub peer: Option<(Offer, Duration)>,
    pub next: Duration,
}
impl SwitchPort {
    pub fn offer(&self) -> Offer {
        self.dtp
            .dynamic
            .unwrap_or(if matches!(self.mode, PortMode::Access(_)) {
                Offer::Access
            } else {
                Offer::Trunk
            })
    }
    pub fn carries(&self, v: u16) -> bool {
        !self.routed && (self.voice == Some(v) || self.mode.carries(v))
    }
    pub fn native(&self, v: u16) -> bool {
        self.voice != Some(v) && self.mode.is_native_for(v)
    }
    pub fn reset_dtp(&mut self) {
        if self.dtp.dynamic.is_some() {
            self.mode = PortMode::Access(self.dtp.access);
        }
        self.dtp.peer = None;
        self.dtp.next = Duration::ZERO;
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
    #[default]
    Off,
    Server,
    Client,
    Transparent,
}
impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Client => "client",
            Self::Server => "server",
            Self::Transparent => "transparent",
        }
    }
}
#[derive(Clone, Debug)]
struct Update {
    source: MacAddr,
    revision: u32,
    parts: u8,
    next: u8,
    expires: Duration,
    vlans: BTreeMap<u16, String>,
}
#[derive(Clone, Debug, Default)]
pub struct Database {
    pub domain: String,
    pub role: Role,
    pub revision: u32,
    pub accepted: u64,
    pub rejected: u64,
    updates: BTreeMap<u16, Update>,
    next: Duration,
}
impl Database {
    pub fn reset(&mut self) {
        self.revision = 0;
        self.accepted = 0;
        self.rejected = 0;
        self.updates.clear();
        self.next = Duration::ZERO;
    }
    pub fn edited(&mut self) {
        if self.role == Role::Server {
            self.revision = self.revision.saturating_add(1);
            self.next = Duration::ZERO;
        }
    }
    pub fn config(&self, lines: &mut Vec<String>) {
        if !self.domain.is_empty() {
            lines.push(format!("vtp domain {}", self.domain));
        }
        if self.role != Role::Off {
            lines.push(format!("vtp mode {}", self.role.name()));
        }
        if self.revision > 0 {
            lines.push(format!("vtp revision {}", self.revision));
        }
    }
}
impl SwitchKernel {
    fn trunk_ready(&self, i: u16) -> bool {
        let p = &self.ports[i as usize];
        p.is_forwarding()
            && self.channels.logical(i) == Some(i)
            && matches!(p.mode, PortMode::Trunk { .. })
            && self.tree.forwarding(i)
    }
    pub fn control_tick(&mut self, c: &mut NetCtx) {
        let now = c.now().as_duration();
        let mut expired = Vec::new();
        for &i in self.tree.ports.keys() {
            let p = &mut self.ports[i as usize];
            if p.dtp
                .peer
                .is_some_and(|(_, at)| now.saturating_sub(at) >= Duration::from_secs(90))
            {
                if p.dtp.dynamic.is_some() && matches!(p.mode, PortMode::Trunk { .. }) {
                    expired.push(i);
                    c.log(LogKind::IfState, Some(i), "DTP expired, access mode");
                }
                p.reset_dtp();
            }
            if p.dtp.dynamic.is_some() && !p.dtp.silent && p.is_forwarding() && now >= p.dtp.next {
                c.transmit(i, p.offer().frame(p.mac, &self.vtp.domain));
                p.dtp.next = now + Duration::from_secs(30);
            }
        }
        for i in expired {
            self.snooping.forget(i);
            self.tree.invalidate(i);
            self.vtp.updates.remove(&i);
            self.mac_table
                .retain(|_, m| m.port != i || m.entry_type == "STATIC");
        }
        self.vtp.updates.retain(|_, u| u.expires > now);
        if self.vtp.domain.is_empty()
            || self.vtp.revision == 0
            || now < self.vtp.next
            || !matches!(self.vtp.role, Role::Server | Role::Client)
        {
            return;
        }
        let mut sent = false;
        for &i in self.tree.ports.keys() {
            if !self.trunk_ready(i) {
                continue;
            }
            let src = self.ports[i as usize].mac;
            for f in advertisements(src, &self.vtp.domain, self.vtp.revision, &self.vlans) {
                c.transmit(i, f);
                sent = true;
            }
        }
        if sent {
            self.vtp.next = now + Duration::from_secs(30);
        }
    }
    pub fn control_rx(&mut self, c: &mut NetCtx, i: u16, f: &Frame, msg: Message<'_>) {
        let now = c.now().as_duration();
        if let Message::Offer(domain, peer) = msg {
            let p = &mut self.ports[i as usize];
            if p.dtp.silent
                || p.tunnel
                || self.channels.config.contains_key(&i)
                || (!domain.is_empty() && !self.vtp.domain.is_empty() && domain != self.vtp.domain)
            {
                return;
            }
            let offer = p.offer();
            p.dtp.peer = Some((peer, now));
            if p.dtp.dynamic.is_none() {
                if !matches!(peer, Offer::Auto | Offer::Desirable) {
                    return;
                }
                c.transmit(i, offer.frame(p.mac, &self.vtp.domain));
                return;
            }
            let trunk = offer.accepts(peer);
            if trunk != matches!(p.mode, PortMode::Trunk { .. }) {
                p.mode = if trunk {
                    PortMode::Trunk {
                        native: 1,
                        allowed: (1..=4094).collect(),
                    }
                } else {
                    PortMode::Access(p.dtp.access)
                };
                self.snooping.forget(i);
                self.tree.invalidate(i);
                self.vtp.updates.remove(&i);
                self.topology_change();
                c.log(
                    LogKind::IfState,
                    Some(i),
                    if trunk {
                        "DTP negotiated trunk"
                    } else {
                        "DTP negotiated access"
                    },
                );
            }
            return;
        }
        if !self.trunk_ready(i) || self.vtp.role == Role::Off {
            return;
        }
        if self.vtp.role == Role::Transparent {
            for &out in self.tree.ports.keys() {
                if out != i && self.trunk_ready(out) {
                    c.transmit(out, f.clone());
                }
            }
            return;
        }
        let v = &mut self.vtp;
        match msg {
            Message::Summary(domain, rev, parts) => {
                v.updates.remove(&i);
                if domain != v.domain || rev <= v.revision {
                    v.rejected += 1;
                    return;
                }
                v.updates.insert(
                    i,
                    Update {
                        source: f.src,
                        revision: rev,
                        parts,
                        next: 1,
                        expires: now + Duration::from_secs(10),
                        vlans: BTreeMap::new(),
                    },
                );
            }
            Message::Subset(domain, rev, index, entries) => {
                let Some(mut u) = v.updates.remove(&i) else {
                    return;
                };
                if domain != v.domain
                    || rev <= v.revision
                    || rev != u.revision
                    || index != u.next
                    || f.src != u.source
                    || now >= u.expires
                {
                    v.rejected += 1;
                    return;
                }
                for (id, name) in entries {
                    if u.vlans.insert(id, name.into()).is_some() {
                        v.rejected += 1;
                        return;
                    }
                }
                if index != u.parts {
                    u.next += 1;
                    v.updates.insert(i, u);
                    return;
                }
                if !u.vlans.contains_key(&1) {
                    v.rejected += 1;
                    return;
                }
                self.vlans.retain(|&v, _| v > 1005);
                self.vlans.append(&mut u.vlans);
                self.snooping.revalidate(|v, i| {
                    self.vlans.contains_key(&v) && self.ports[i as usize].carries(v)
                });
                v.revision = rev;
                v.accepted += 1;
                v.next = Duration::ZERO;
                self.topology_change();
                c.log(
                    LogKind::Info,
                    Some(i),
                    format!("VTP installed revision {rev}"),
                );
            }
            _ => {}
        }
    }
}
