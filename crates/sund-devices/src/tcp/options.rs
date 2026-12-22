//! Negotiation, receive-side SACK generation and bounded sender scoreboard.
use super::*;

pub(super) fn timestamp(p: &Segment) -> Option<(u32, u32)> {
    let mut b = p.options.as_slice();
    while let Some(&kind) = b.first() {
        match kind {
            0 => break,
            1 => {
                b = &b[1..];
                continue;
            }
            _ => {}
        }
        let n = *b.get(1)? as usize;
        if n < 2 || n > b.len() {
            break;
        }
        if kind == 8 && n == 10 {
            return Some((
                u32::from_be_bytes(b[2..6].try_into().ok()?),
                u32::from_be_bytes(b[6..10].try_into().ok()?),
            ));
        }
        b = &b[n..];
    }
    None
}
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
            let advertised = (self.mss + if self.ts.is_some() { 12 } else { 0 }).min(65535);
            seg.options = vec![2, 4, (advertised >> 8) as u8, advertised as u8];
            if self.state == SynSent || self.sack {
                seg.options.extend([4, 2]);
            }
            if self.state == SynSent || self.scale.is_some() {
                seg.options.extend([3, 3, SHIFT]);
            }
        }
        if self.state == SynSent || self.ts.is_some() {
            seg.options.extend([8, 10]);
            seg.options
                .extend((self.clock.as_millis() as u32).to_be_bytes());
            seg.options.extend(self.ts.map_or(0, |x| x.0).to_be_bytes());
        }
        if !syn
            && self.sack
            && seg.flags & !URG == ACK
            && (self.duplicate.is_some() || !self.reorder.is_empty())
        {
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
            if let Some((l, r)) = self.duplicate {
                ranges.insert(
                    0,
                    (l.wrapping_sub(self.expected), r.wrapping_sub(self.expected)),
                );
            }
            ranges.truncate(
                (if self.ts.is_some() { 3 } else { 4 }).min(self.mss.saturating_sub(4) / 8),
            );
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
    pub(super) fn update_sacks(&mut self, p: &Segment, acked: usize) -> bool {
        if !self.sack {
            return false;
        }
        let base = acked as u32;
        let end = self.flight() as u32;
        if self.scoreboard.is_empty() && p.options.is_empty() {
            return false;
        }
        self.scoreboard.retain_mut(|(l, r)| {
            if *r <= base {
                return false;
            }
            *l = l.saturating_sub(base);
            *r -= base;
            true
        });
        let before = self.sacked();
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
                let pairs = opts[2..n].as_chunks::<8>().0;
                for (index, pair) in pairs.iter().enumerate() {
                    let l =
                        u32::from_be_bytes(pair[..4].try_into().unwrap()).wrapping_sub(self.una);
                    let r =
                        u32::from_be_bytes(pair[4..].try_into().unwrap()).wrapping_sub(self.una);
                    if index == 0
                        && (1..=RX as u32).contains(&r.wrapping_sub(l))
                        && (base.wrapping_sub(r) < 1 << 31
                            || pairs.get(1).is_some_and(|b| {
                                let start = u32::from_be_bytes(b[..4].try_into().unwrap())
                                    .wrapping_sub(self.una);
                                let stop = u32::from_be_bytes(b[4..].try_into().unwrap())
                                    .wrapping_sub(self.una);
                                base < start && start <= l && l < r && r <= stop && stop <= end
                            }))
                    {
                        self.dsacks += 1;
                        continue;
                    }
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
        self.sacked() > before
    }
    fn sacked(&self) -> u32 {
        self.scoreboard.iter().map(|(l, r)| r - l).sum()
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
        self.send_range(0, limit.min(self.mss), out);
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
            let packet = repair.remove(0);
            assert_eq!(packet.seq, sent[index].seq);
            let mut replies = vec![];
            receiver.input(packet, Duration::ZERO, &mut replies);
            sender.input(replies.pop().unwrap(), Duration::ZERO, &mut repair);
        }
        // Partial ACK permits one rescue of the highest unsacked segment.
        assert_eq!(sender.retransmissions, 3);
        let rescue = repair.remove(0);
        assert_eq!(rescue.seq, sent[2].seq);
        let mut replies = vec![];
        receiver.input(rescue, Duration::ZERO, &mut replies);
        sender.input(replies.pop().unwrap(), Duration::ZERO, &mut repair);
        assert_eq!(sender.dsacks, 1);
        assert!(sender.recovery.is_none());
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

    #[test]
    fn timestamps_echo_wrap_paws_and_idle_expiration() {
        let mut a = endpoint();
        let mut b = endpoint();
        let start = Duration::from_millis(u32::MAX as u64 - 2);
        let syn = a.syn(start);
        b.state = SynReceived;
        b.clock = start;
        b.peer_syn(&syn);
        let reply = b.syn(start + Duration::from_millis(1));
        assert_eq!(timestamp(&reply), Some((u32::MAX - 1, u32::MAX - 2)));
        let mut out = vec![];
        a.input(reply, start + Duration::from_millis(2), &mut out);
        b.input(
            out.pop().unwrap(),
            start + Duration::from_millis(3),
            &mut out,
        );
        a.tx.extend([42; 88]);
        let now = start + Duration::from_millis(5);
        a.flush(now, &mut out);
        let data = out.pop().unwrap();
        assert_eq!(data.header_len() + data.payload.len(), 120);
        assert_eq!(timestamp(&data).unwrap().0, 2);
        let mut stale = data.clone();
        stale.options[2..6].copy_from_slice(&(u32::MAX - 5).to_be_bytes());
        b.input(stale.clone(), now, &mut out);
        assert!(b.rx.is_empty());
        let mut missing = data.clone();
        missing.options.clear();
        b.input(missing, now, &mut out);
        assert!(b.rx.is_empty());
        b.input(data, now, &mut out);
        assert_eq!(timestamp(&out.pop().unwrap()).unwrap().1, 2);
        stale.seq = b.expected;
        b.input(stale, now + Duration::from_secs(25 * 86400), &mut out);
        assert_eq!(b.rx.len(), 176);
    }
    #[test]
    fn duplicate_ranges_above_and_below_ack_are_reported_once() {
        let mut a = endpoint();
        let mut b = endpoint();
        for x in [&mut a, &mut b] {
            x.sack = true;
            x.state = Established;
            x.expected = x.una;
        }
        a.tx.extend([1; 200]);
        let mut sent = vec![];
        a.flush(Duration::ZERO, &mut sent);
        for (index, count) in [(1, 0), (1, 1), (0, 1), (1, 2)] {
            let mut out = vec![];
            b.input(sent[index].clone(), Duration::ZERO, &mut out);
            a.input(out.pop().unwrap(), Duration::ZERO, &mut out);
            assert_eq!(a.dsacks, count);
            assert!(b.duplicate.is_none());
        }
        assert_eq!(b.rx.len(), 200);
        assert!(a.scoreboard.is_empty());
    }
}
