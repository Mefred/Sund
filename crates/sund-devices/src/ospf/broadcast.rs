//! Broadcast election and transit membership (RFC 2328 sections 9.4 and 12.4).
use super::*;
use sund_packet::ospf::TransitNetwork;

#[derive(Clone, Copy, Debug)]
pub struct Election {
    pub dr: Ip,
    pub bdr: Ip,
    pub waiting: bool,
    deadline: u64,
    local: Ip,
}
impl Election {
    pub fn role(&self, addr: Ip) -> &'static str {
        if self.waiting {
            "Waiting"
        } else if self.dr == addr {
            "DR"
        } else if self.bdr == addr {
            "BDR"
        } else {
            "DROther"
        }
    }
    pub(super) fn leader(&self, addr: Ip) -> bool {
        self.dr == addr || self.bdr == addr
    }
}

#[derive(Clone, Copy)]
struct Candidate {
    addr: Ip,
    id: Ip,
    priority: u8,
    dr: Ip,
    bdr: Ip,
}

fn choose(peers: impl Iterator<Item = Candidate>) -> (Ip, Ip) {
    let mut designated = None;
    let mut backup = None;
    for p in peers.filter(|p| p.priority > 0) {
        if p.dr == p.addr {
            designated = designated.max(Some((p.priority, p.id, p.addr)));
        } else {
            backup = backup.max(Some((p.bdr == p.addr, p.priority, p.id, p.addr)));
        }
    }
    let bdr = backup.map_or(Ip::UNSPECIFIED, |b| b.3);
    let dr = designated.map_or(bdr, |d| d.2);
    (dr, if dr == bdr { Ip::UNSPECIFIED } else { bdr })
}

impl Process {
    pub(crate) fn listens_to_dr(&self, port: u16) -> bool {
        self.elections
            .get(&port)
            .is_some_and(|e| !e.waiting && e.leader(e.local))
    }
}
impl Election {
    // The DR repeats an ordinary router's flood on AllSPFRouters.
    // The backup tracks delivery but allows the DR to transmit first.
    pub(super) fn flood_deadline(&self, source: Ip, now: u64) -> Option<u64> {
        if self.leader(source) {
            return None;
        }
        if self.local == self.dr {
            Some(0)
        } else if self.local == self.bdr {
            Some(now + 5)
        } else {
            None
        }
    }
}

impl Process {
    pub fn priority(&self, i: u16) -> u8 {
        self.priorities.get(&i).copied().unwrap_or(1)
    }
    pub fn set_priority(&mut self, i: u16, value: u8) {
        if value == 1 {
            self.priorities.remove(&i);
        } else {
            self.priorities.insert(i, value);
        }
        self.hello.remove(&i);
    }
    pub fn network_database(&self) -> impl Iterator<Item = (Ip, Ip, &[Ip])> + '_ {
        self.db
            .values()
            .filter(|e| e.lsa.age != 3600)
            .filter_map(|e| {
                let n = e.lsa.network.as_ref()?;
                Some((n.dr, e.lsa.origin, n.attached.as_slice()))
            })
    }
    pub(super) fn elect(
        &mut self,
        c: &mut NetCtx,
        i: u16,
        local: Ip,
        id: Ip,
        now: u64,
    ) -> Election {
        let priority = self.priority(i);
        let deadline = now + u64::from(self.timers(i).1);
        let state = self.elections.entry(i).or_insert(Election {
            local,
            dr: Ip::UNSPECIFIED,
            bdr: Ip::UNSPECIFIED,
            deadline,
            waiting: priority != 0,
        });
        let range = (i, Ip::UNSPECIFIED)..=(i, Ip::BROADCAST);
        let peers = self
            .neighbors
            .range(range.clone())
            .filter(|(_, n)| n.two && n.priority > 0)
            .map(|(_, n)| Candidate {
                addr: n.address,
                id: n.id,
                priority: n.priority,
                dr: n.dr,
                bdr: n.bdr,
            });
        if state.waiting
            && priority != 0
            && now < state.deadline
            && !peers
                .clone()
                .any(|p| p.addr == p.bdr || (p.addr == p.dr && p.bdr.is_unspecified()))
        {
            return *state;
        }
        let before = *state;
        state.waiting = false;
        // Re-run once if the local router's role changes, now declaring that role.
        for _ in 0..2 {
            let me = Candidate {
                addr: local,
                id,
                priority,
                dr: state.dr,
                bdr: state.bdr,
            };
            let old = state.role(local);
            (state.dr, state.bdr) = choose(peers.clone().chain([me]));
            if old == state.role(local) {
                break;
            }
        }
        if before.waiting || before.dr != state.dr || before.bdr != state.bdr {
            self.hello.remove(&i);
            c.log(
                LogKind::Info,
                Some(i),
                format!(
                    "OSPF {} DR {} BDR {}",
                    state.role(local),
                    state.dr,
                    state.bdr
                ),
            );
            self.dirty = true;
        }
        for (_, n) in self.neighbors.range_mut(range) {
            let needed = n.two && (state.leader(local) || state.leader(n.address));
            if needed != (n.exchange.state != State::Init) {
                n.pending.clear();
                n.exchange = if needed {
                    Exchange::start(id > n.id, now, &self.db)
                } else {
                    Exchange::default()
                };
                self.dirty = true;
            }
        }
        *state
    }
    pub(super) fn transit(&self, i: u16, mask: Ip, id: Ip) -> Option<(Ip, Option<TransitNetwork>)> {
        let state = self.elections.get(&i)?;
        let dr = state.dr;
        if dr == state.local {
            let mut attached = vec![id];
            attached.extend(
                self.neighbors
                    .range((i, Ip::UNSPECIFIED)..=(i, Ip::BROADCAST))
                    .filter(|(_, n)| n.full())
                    .map(|(_, n)| n.id),
            );
            (attached.len() > 1).then_some((dr, Some(TransitNetwork { dr, mask, attached })))
        } else {
            self.neighbors
                .get(&(i, dr))
                .filter(|n| n.full())
                .map(|_| (dr, None))
        }
    }
    pub(super) fn originate_networks(&mut self, id: Ip, now: u64, networks: Vec<TransitNetwork>) {
        let obsolete: Vec<_> = self
            .db
            .iter()
            .filter(|(_, e)| {
                e.lsa.origin == id
                    && e.lsa.age < 3600
                    && e.lsa
                        .network
                        .as_ref()
                        .is_some_and(|net| !networks.iter().any(|n| n.dr == net.dr))
            })
            .map(|(_, e)| e.lsa.clone())
            .collect();
        for mut lsa in obsolete {
            lsa.age = 3600;
            lsa.sequence = lsa.sequence.saturating_add(1);
            self.install(lsa, now, None);
        }
        for network in networks {
            let old = self.db.get(&Key::Network(network.dr, id));
            if old.is_some_and(|e| e.lsa.network.as_ref() == Some(&network) && e.age(now) < 1800) {
                continue;
            }
            let sequence = old.map_or(i32::MIN + 1, |e| e.lsa.sequence.saturating_add(1));
            self.install(
                Lsa {
                    origin: id,
                    sequence,
                    age: 0,
                    links: vec![],
                    network: Some(network),
                },
                now,
                None,
            );
        }
    }
}
