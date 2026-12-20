//! Negotiation, receive-side SACK generation and bounded sender scoreboard.
use super::*;

impl Connection {
    pub(super) fn options(&self, seg: &mut Segment) {
        let syn = seg.is_syn();
        let shift = if !syn && self.scale.is_some() {
            SHIFT
        } else {
            0
        };
        seg.window = ((RX - self.rx.len()) >> shift).min(u16::MAX as usize) as u16;
        if syn {
            seg.options = vec![2, 4, (self.mss >> 8) as u8, self.mss as u8];
            if self.state == SynSent || self.sack {
                seg.options.extend([4, 2]);
            }
            if self.state == SynSent || self.scale.is_some() {
                seg.options.extend([3, 3, SHIFT]);
            }
        } else if self.sack && seg.is_ack() && !self.reorder.is_empty() {
            let mut ranges: Vec<_> = self
                .reorder
                .iter()
                .map(|(&start, data)| {
                    let left = start.wrapping_sub(self.expected);
                    (left, left + data.len() as u32)
                })
                .collect();
            ranges.sort_unstable();
            merge(&mut ranges);
            let recent = self.recent.wrapping_sub(self.expected);
            if let Some(i) = ranges.iter().position(|&(l, r)| l <= recent && recent < r) {
                ranges.swap(0, i)
            }
            // Leave room for the TCP option even on a minimum-MTU IPv4 path.
            ranges.truncate(4.min(self.mss.saturating_sub(4) / 8));
            if ranges.is_empty() {
                return;
            }
            seg.options.extend([5, (2 + 8 * ranges.len()) as u8]);
            for (l, r) in ranges {
                seg.options
                    .extend(self.expected.wrapping_add(l).to_be_bytes());
                seg.options
                    .extend(self.expected.wrapping_add(r).to_be_bytes());
            }
        }
    }
    pub(super) fn update_sacks(&mut self, p: &Segment, acked: usize) {
        if !self.sack {
            return;
        }
        let base = acked as u32;
        let end = self.flight() as u32;
        if self.scoreboard.is_empty() && p.options.is_empty() {
            return;
        }
        self.scoreboard.retain_mut(|(l, r)| {
            if *r <= base {
                return false;
            }
            *l = l.saturating_sub(base);
            *r -= base;
            true
        });
        let mut opts = p.options.as_slice();
        while let Some(&kind) = opts.first() {
            if kind == 0 {
                break;
            }
            if kind == 1 {
                opts = &opts[1..];
                continue;
            }
            let Some(&n) = opts.get(1) else { break };
            let n = n as usize;
            if n < 2 || n > opts.len() {
                break;
            }
            if kind == 5 && (n - 2).is_multiple_of(8) {
                for pair in opts[2..n].as_chunks::<8>().0 {
                    let l =
                        u32::from_be_bytes(pair[..4].try_into().unwrap()).wrapping_sub(self.una);
                    let r =
                        u32::from_be_bytes(pair[4..].try_into().unwrap()).wrapping_sub(self.una);
                    if base < l && l < r && r <= end {
                        self.scoreboard.push((l - base, r - base));
                    }
                }
            }
            opts = &opts[n..];
        }
        self.scoreboard.sort_unstable();
        merge(&mut self.scoreboard);
        self.scoreboard.truncate(128);
    }
    pub(super) fn resend_hole(&mut self, now: Duration, out: &mut Vec<Segment>) {
        let limit = self
            .scoreboard
            .first()
            .map_or(self.flight(), |r| r.0 as usize);
        if limit == 0 {
            return;
        }
        self.sample = None;
        self.retransmissions += 1;
        out.push(self.data(0, limit.min(self.mss)));
        self.deadline = Some(now + self.rto);
    }
}

fn merge(ranges: &mut Vec<(u32, u32)>) {
    let mut count = 0;
    for i in 0..ranges.len() {
        let (l, r) = ranges[i];
        if count > 0 && ranges[count - 1].1 >= l {
            ranges[count - 1].1 = r.max(ranges[count - 1].1);
        } else {
            ranges[count] = (l, r);
            count += 1;
        }
    }
    ranges.truncate(count);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn endpoint() -> Connection {
        let key = Stream {
            local: "10.0.0.1:80".parse().unwrap(),
            peer: "10.0.0.2:80".parse().unwrap(),
        };
        Connection::new(key, u32::MAX - 150, 100)
    }
    #[test]
    fn two_holes_across_wrap_are_repaired_before_timeout() {
        let (mut sender, mut receiver) = (endpoint(), endpoint());
        for x in [&mut sender, &mut receiver] {
            x.state = Established;
            x.expected = x.una;
            x.sack = true;
            x.scale = Some(SHIFT);
            x.cwnd = 600;
        }
        let payload: Vec<_> = (0..600).map(|n| n as u8).collect();
        sender.tx.extend(&payload);
        let mut sent = vec![];
        sender.flush(Duration::ZERO, &mut sent);
        let mut repair = vec![];
        for index in [1, 3, 4, 5] {
            let mut replies = vec![];
            receiver.input(sent[index].clone(), Duration::ZERO, &mut replies);
            let ack = replies.pop().unwrap();
            assert_eq!(ack.options[0], 5);
            sender.input(ack, Duration::ZERO, &mut repair);
        }
        assert_eq!(sender.scoreboard, [(100, 200), (300, 600)]);
        for index in [0, 2] {
            let packet = repair.pop().unwrap();
            assert_eq!(packet.seq, sent[index].seq);
            let mut replies = vec![];
            receiver.input(packet, Duration::ZERO, &mut replies);
            sender.input(replies.pop().unwrap(), Duration::ZERO, &mut repair);
        }
        assert_eq!(sender.retransmissions, 2);
        assert!(sender.tx.is_empty() && sender.scoreboard.is_empty() && repair.is_empty());
        assert_eq!(receiver.rx.make_contiguous(), payload);
    }
    #[test]
    fn syn_is_unscaled_and_legacy_peer_gets_neither_option() {
        let mut a = endpoint();
        let syn = a.syn(Duration::ZERO);
        assert_eq!(syn.window, 65535);
        let mut b = endpoint();
        b.state = SynReceived;
        b.peer_syn(&syn);
        assert_eq!(b.window, 65535);
        assert_eq!(b.segment(ACK, 1).window, 32768);
        let mut legacy = endpoint();
        legacy.state = SynReceived;
        legacy.peer_syn(&Segment::new(1, 2, SYN, 3, 0));
        assert_eq!(legacy.syn(Duration::ZERO).options.len(), 4);
        assert_eq!(legacy.segment(ACK, 1).window, 65535);
    }
}
