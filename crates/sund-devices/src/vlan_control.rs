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
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
type Auth = Hmac<Sha256>;
// Sund lab profile. Exclude LLC, the tag and any trailing Ethernet padding.
fn begin(key: &str, summary: &Frame) -> Auth {
    let mut mac = Auth::new_from_slice(key.as_bytes()).unwrap();
    mac.update(&summary.payload[8..64]);
    mac
}
fn append(mac: &mut Auth, subset: &Frame) {
    if let sund_packet::EtherType::Other(n) = subset.ethertype {
        mac.update(&subset.payload[8..n as usize]);
    }
}
#[derive(Clone, Debug)]
struct Update {
    auth: Option<Box<Auth>>,
    tag: [u8; 16],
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
    password: String,
    pub auth_failures: u64,
    updates: BTreeMap<u16, Update>,
    next: Duration,
}
impl Database {
    pub fn protected(&self) -> bool {
        !self.password.is_empty()
    }
    pub fn password(&mut self, key: &str) {
        if key != self.password {
            self.password = key.into();
            self.updates.clear();
            self.next = Duration::ZERO;
        }
    }
    pub fn frames(&self, src: MacAddr, vlans: &BTreeMap<u16, String>) -> Vec<Frame> {
        let mut frames = advertisements(src, &self.domain, self.revision, vlans);
        if self.protected()
            && let Some((summary, parts)) = frames.split_first_mut()
        {
            let mut mac = begin(&self.password, summary);
            for part in parts {
                append(&mut mac, part);
            }
            summary.payload[64..80].copy_from_slice(&mac.finalize().into_bytes()[..16]);
        }
        frames
    }

    pub fn reset(&mut self) {
        self.revision = 0;
        self.accepted = 0;
        self.rejected = 0;
        self.auth_failures = 0;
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
        if self.protected() {
            lines.push(format!("vtp password {}", self.password));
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
            for f in self.vtp.frames(src, &self.vlans) {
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
                        auth: v.protected().then(|| Box::new(begin(&v.password, f))),
                        tag: f.payload[64..80].try_into().unwrap(),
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
                if let Some(auth) = &mut u.auth {
                    append(auth, f);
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
                let verified = match u.auth {
                    Some(mac) => mac.verify_truncated_left(&u.tag).is_ok(),
                    None => u.tag == [0; 16],
                };
                if !verified {
                    v.rejected += 1;
                    v.auth_failures += 1;
                    c.log(
                        LogKind::Info,
                        Some(i),
                        format!("VTP authentication failed for revision {rev}"),
                    );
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
