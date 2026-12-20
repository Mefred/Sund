//! Per-neighbor database exchange. The higher router ID clocks the
//! exchange. The other side caches its last answer for duplicate polls.
use super::{BTreeMap, Entry, Key};
use sund_packet::ospf::{Description, INIT, MASTER, MORE, Message, PAGE};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Init,
    ExStart,
    Exchange,
    Loading,
    Full,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Exchange {
    pub state: State,
    master: bool,
    sequence: u32,
    summary: Vec<[u8; 20]>,
    offset: usize,
    last: Option<Description>,
    due: u64,
    progress: u64,
    wanted: BTreeMap<Key, i32>,
}
impl Exchange {
    pub fn stalled(&self, now: u64) -> bool {
        !matches!(self.state, State::Init | State::Full) && now.saturating_sub(self.progress) >= 40
    }
    pub fn requested(&self) -> usize {
        self.wanted.len()
    }
    pub fn start(master: bool, now: u64, db: &BTreeMap<Key, Entry>) -> Self {
        let sequence = now as u32;
        Self {
            progress: now,
            state: State::ExStart,
            master,
            sequence,
            summary: db.values().filter_map(|e| e.lsa.header()).collect(),
            last: master.then(|| Description {
                sequence,
                flags: INIT | MORE | MASTER,
                headers: vec![],
            }),
            ..Self::default()
        }
    }
    fn page(&mut self) -> Description {
        let end = (self.offset + PAGE).min(self.summary.len());
        let headers = self.summary[self.offset..end].to_vec();
        self.offset = end;
        Description {
            sequence: self.sequence,
            flags: if self.master { MASTER } else { 0 }
                | if end < self.summary.len() { MORE } else { 0 },
            headers,
        }
    }
    pub fn receive(
        &mut self,
        d: Description,
        db: &BTreeMap<Key, Entry>,
        now: u64,
    ) -> Option<Message> {
        if (d.flags & MASTER != 0) == self.master || self.state == State::Init {
            return None;
        }
        let initial = self.state == State::ExStart;
        if !self.master && !initial && d.sequence == self.sequence {
            return self.last.clone().map(Message::Description);
        }
        if !matches!(self.state, State::ExStart | State::Exchange) {
            return None;
        }
        if self.master {
            if d.sequence != self.sequence || d.flags & INIT != 0 {
                return None;
            }
        } else if initial {
            if d.flags & INIT == 0 {
                return None;
            }
            self.sequence = d.sequence;
        } else {
            if d.flags & INIT != 0 || d.sequence != self.sequence.wrapping_add(1) {
                return None;
            }
            self.sequence = d.sequence;
        }
        for h in &d.headers {
            let origin = Key::header(h)?;
            let seq = i32::from_be_bytes(h[12..16].try_into().unwrap());
            if db.get(&origin).is_none_or(|e| e.lsa.sequence < seq) {
                if self.wanted.len() >= 512 && !self.wanted.contains_key(&origin) {
                    return None;
                }
                self.wanted
                    .entry(origin)
                    .and_modify(|v| *v = (*v).max(seq))
                    .or_insert(seq);
            }
        }
        self.progress = now;
        self.state = State::Exchange;
        let peer_done = d.flags & MORE == 0;
        let done = if self.master {
            if !initial && peer_done && self.offset == self.summary.len() {
                self.last = None;
                true
            } else {
                self.sequence = self.sequence.wrapping_add(1);
                self.last = Some(self.page());
                false
            }
        } else {
            self.last = Some(self.page());
            peer_done && self.offset == self.summary.len()
        };
        self.due = now + 5;
        if done {
            self.summary = Vec::new();
            self.state = if self.wanted.is_empty() {
                State::Full
            } else {
                State::Loading
            };
            self.due = 0;
        }
        self.last.clone().map(Message::Description)
    }
    pub fn poll(&mut self, now: u64, db: &BTreeMap<Key, Entry>) -> Option<Message> {
        // Normally the higher ID starts the exchange immediately. If
        // only the lower ID lost its adjacency, solicit negotiation after
        // one retry interval instead of waiting for the stall timeout.
        if self.state == State::ExStart
            && !self.master
            && now >= self.progress + 5
            && now >= self.due
        {
            self.due = now + 5;
            return Some(Message::Description(Description {
                sequence: self.sequence,
                flags: INIT | MORE | MASTER,
                headers: vec![],
            }));
        }
        if self.state == State::Loading {
            let count = self.wanted.len();
            self.wanted
                .retain(|id, seq| db.get(id).is_none_or(|e| e.lsa.sequence < *seq));
            if self.wanted.is_empty() {
                self.state = State::Full;
                return None;
            }
            if count != self.wanted.len() {
                self.progress = now;
                self.due = 0;
            }
            if now >= self.due {
                self.due = now + 5;
                return Some(Message::Request(
                    self.wanted.keys().copied().take(121).collect(),
                ));
            }
        } else if self.master
            && now >= self.due
            && matches!(self.state, State::ExStart | State::Exchange)
        {
            self.due = now + 5;
            return self.last.clone().map(Message::Description);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::Ip;
    use super::*;
    use sund_packet::ospf::Lsa;
    fn db(count: u32, seq: i32) -> BTreeMap<Key, Entry> {
        (1..=count)
            .map(|i| {
                let origin = Ip::from(i);
                (
                    Key::Router(origin),
                    Entry {
                        lsa: Lsa {
                            network: None,
                            origin,
                            sequence: seq,
                            age: 0,
                            links: vec![],
                        },
                        received: 0,
                    },
                )
            })
            .collect()
    }
    fn dd(m: Option<Message>) -> Description {
        let Some(Message::Description(d)) = m else {
            panic!("expected a DD packet")
        };
        d
    }
    #[test]
    fn lost_description_reply_and_loading_retransmission() {
        let a = db(1, 2);
        let mut b = db(1, 1);
        let mut master = Exchange::start(true, 42, &a);
        let mut slave = Exchange::start(false, 0, &b);
        let init = dd(master.poll(0, &a));
        let first = dd(slave.receive(init.clone(), &b, 0));
        assert_eq!(master.poll(4, &a), None);
        assert_eq!(dd(master.poll(5, &a)), init);
        assert_eq!(dd(slave.receive(init, &b, 5)), first);
        let poll = dd(master.receive(first.clone(), &a, 5));
        assert_eq!(master.receive(first, &a, 5), None);
        let reply = dd(slave.receive(poll.clone(), &b, 5));
        assert_eq!(slave.state, State::Loading);
        assert_eq!(dd(master.poll(10, &a)), poll);
        assert_eq!(dd(slave.receive(poll, &b, 10)), reply);
        assert_eq!(master.receive(reply, &a, 10), None);
        assert_eq!(master.state, State::Full);
        let request = Some(Message::Request(vec![Key::Router(Ip::from(1))]));
        assert_eq!(slave.poll(10, &b), request);
        assert_eq!(slave.poll(14, &b), None);
        assert_eq!(slave.poll(15, &b), request);
        assert_eq!(slave.state, State::Loading);
        b.extend(a);
        assert_eq!(slave.poll(16, &b), None);
        assert_eq!(slave.state, State::Full);
    }
    #[test]
    fn asymmetric_pagination_and_sequence_wrap() {
        for (left, right) in [(512, 1), (1, 512), (145, 145)] {
            let a = db(left, 1);
            let b = db(right, 1);
            let mut master = Exchange::start(true, u64::from(u32::MAX), &a);
            let mut slave = Exchange::start(false, 0, &b);
            let mut next = master.poll(0, &a);
            let mut rounds = 0;
            while next.is_some() {
                rounds += 1;
                assert!(rounds <= 9);
                let reply = dd(slave.receive(dd(next), &b, 0));
                next = master.receive(reply, &a, 0);
            }
            for (mut exchange, mut local, remote) in
                [(master, a.clone(), &b), (slave, b.clone(), &a)]
            {
                let mut now = 1;
                while let Some(Message::Request(ids)) = exchange.poll(now, &local) {
                    assert!(ids.len() <= 121);
                    for id in ids {
                        assert!(local.insert(id, remote[&id].clone()).is_none());
                    }
                    now += 1;
                }
                assert_eq!(local.len(), left.max(right) as usize);
                assert_eq!(exchange.state, State::Full);
            }
        }
    }
}
