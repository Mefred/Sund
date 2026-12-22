//! RFC 6675 byte offsets relative to SND.UNA. Sequence numbers may wrap.
use super::*;
#[derive(Clone, Debug)]
pub(super) struct Recovery {
    remaining: usize,
    high: usize,
    rescue_after: usize,
}

#[derive(Default)]
struct Plan {
    pipe: usize,
    lost: Option<(usize, usize)>,
    suspect: Option<(usize, usize)>,
    tail: Option<(usize, usize)>,
}
impl Connection {
    pub(super) fn advance_recovery(&mut self, n: usize) {
        let r = self.recovery.as_mut().unwrap();
        if n >= r.remaining {
            self.recovery = None;
            self.cwnd = self.threshold;
        } else {
            r.remaining -= n;
            r.rescue_after = r.rescue_after.saturating_sub(n);
            r.high = r.high.saturating_sub(n);
        }
    }
    // Count unacknowledged originals and retransmissions separately.
    fn plan(&self, high: usize) -> Plan {
        let mut plan = Plan::default();
        let mut end = self.flight();
        let mut above = 0;
        for (blocks, (l, r)) in self
            .scoreboard
            .iter()
            .rev()
            .copied()
            .chain([(0, 0)])
            .enumerate()
        {
            let start = r as usize;
            if start < end {
                let lost = blocks >= 3 || above > 2 * self.mss;
                if !lost {
                    plan.pipe += end - start
                }
                plan.pipe += high.min(end).saturating_sub(start);
                let pos = start.max(high);
                if pos < end {
                    let range = (pos, (end - pos).min(self.mss));
                    if blocks > 0 {
                        plan.suspect = Some(range);
                    }
                    if lost {
                        plan.lost = Some(range);
                    }
                }
                let len = (end - start).min(self.mss);
                plan.tail.get_or_insert((end - len, len));
            }
            above += (r - l) as usize;
            end = l as usize;
        }
        plan
    }
    pub(super) fn recover(&mut self, fresh: bool, now: Duration, out: &mut Vec<Segment>) {
        if self.timeout_point.is_some() || self.flight() == 0 {
            return;
        }
        if fresh && self.recovery.is_none() {
            self.duplicates = self.duplicates.saturating_add(1)
        }
        let mut r = if let Some(r) = self.recovery.take() {
            r
        } else {
            if self.scoreboard.is_empty() || (self.duplicates < 3 && self.plan(0).lost.is_none()) {
                // Limited transmit uses new SACK evidence to keep the ACK clock
                // running even when the initial window holds just two packets.
                if fresh {
                    let mut pipe = self.plan(0).pipe;
                    while pipe + self.mss <= self.cwnd {
                        let n = self
                            .tx
                            .len()
                            .min(self.window)
                            .saturating_sub(self.flight())
                            .min(self.mss);
                        if n == 0 {
                            break;
                        }
                        self.send_range(self.flight(), n, out);
                        self.next = self.next.wrapping_add(n as u32);
                        self.limited += n;
                        pipe += n;
                    }
                }
                return;
            }
            self.threshold = (self.flight().saturating_sub(self.limited) / 2).max(2 * self.mss);
            self.cwnd = self.threshold;
            let high = self.mss.min(self.scoreboard[0].0 as usize);
            self.resend_hole(now, out);
            Recovery {
                remaining: self.flight(),
                high,
                rescue_after: high + 1,
            }
        };
        let mut plan = self.plan(r.high);
        let mut pipe = plan.pipe;
        while pipe + self.mss <= self.cwnd {
            let room = self.tx.len().min(self.window).saturating_sub(self.flight());
            let (pos, n) = if let Some(range) = plan.lost {
                range
            } else if room > 0 {
                let n = room.min(self.mss);
                self.send_range(self.flight(), n, out);
                self.next = self.next.wrapping_add(n as u32);
                pipe += n;
                continue;
            } else if let Some(range) = plan.suspect {
                range
            } else if r.rescue_after == 0
                && let Some((pos, n)) = plan.tail
            {
                r.rescue_after = r.remaining;
                self.send_range(pos, n, out);
                self.retransmissions += 1;
                break;
            } else {
                break;
            };
            self.send_range(pos, n, out);
            self.retransmissions += 1;
            r.high = pos + n;
            pipe += n;
            plan = self.plan(r.high);
        }
        self.recovery = Some(r);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limited_transmit_requires_fresh_sacks() {
        let mut x = Connection::new(
            Stream {
                local: "10.0.0.1:9".parse().unwrap(),
                peer: "10.0.0.2:9".parse().unwrap(),
            },
            0,
            100,
        );
        x.state = Established;
        x.sack = true;
        x.tx.extend([0; 900]);
        x.next = 200;
        x.scoreboard = vec![(100, 200)];
        let mut out = vec![];
        x.recover(true, Duration::ZERO, &mut out);
        x.recover(false, Duration::ZERO, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, 200);
        x.scoreboard = vec![(100, 300)];
        x.recover(true, Duration::ZERO, &mut out);
        assert_eq!(out[1].seq, 300);
        x.scoreboard = vec![(100, 400)];
        x.recover(true, Duration::ZERO, &mut out);
        assert_eq!(out[2].seq, 0);
        assert_eq!(out[3].seq, 400);
        assert_eq!(x.threshold, 200);
    }
    #[test]
    fn pipe_counts_copies_and_timeout_guards_reentry() {
        let mut x = Connection::new(
            Stream {
                local: "10.0.0.1:9".parse().unwrap(),
                peer: "10.0.0.2:9".parse().unwrap(),
            },
            0,
            100,
        );
        x.state = Established;
        x.sack = true;
        x.tx.extend([0; 900]);
        x.next = 800;
        x.scoreboard = vec![(100, 200), (300, 400), (500, 600)];
        let p = x.plan(300);
        assert_eq!(p.pipe, 600);
        assert_eq!(p.lost, None);
        assert_eq!(p.suspect, Some((400, 100)));
        let mut out = vec![];
        x.recover(true, Duration::ZERO, &mut out);
        assert_eq!(out[0].seq, 0);
        assert!(x.recovery.is_some());
        x.retry(SECOND, &mut out);
        assert!(x.recovery.is_none());
        x.scoreboard = vec![(100, 700)];
        x.recover(true, SECOND, &mut out);
        assert!(x.recovery.is_none());
    }

    fn endpoint() -> Connection {
        let mut x = Connection::new(
            Stream {
                local: "10.0.0.1:9".parse().unwrap(),
                peer: "10.0.0.2:9".parse().unwrap(),
            },
            u32::MAX - 7,
            2,
        );
        x.state = Established;
        x.sack = true;
        x.expected = x.una;
        x.cwnd = 16;
        x
    }

    #[test]
    fn every_small_scoreboard_matches_bytewise_pipe_and_loss() {
        let mut x = endpoint();
        x.next = x.una.wrapping_add(12);
        // First byte necessarily outstanding. Enumerate every pattern above it.
        for mask in (0u32..4096).step_by(2) {
            let sacked = |i: usize| mask & (1 << i) != 0;
            x.scoreboard.clear();
            for i in 0..12 {
                if !sacked(i) {
                    continue;
                }
                if i > 0 && sacked(i - 1) {
                    x.scoreboard.last_mut().unwrap().1 += 1;
                } else {
                    x.scoreboard.push((i as u32, i as u32 + 1));
                }
            }
            for high in 0..=12 {
                let mut pipe = 0;
                let mut lost = None;
                for i in 0..12 {
                    if sacked(i) {
                        continue;
                    }
                    let bytes = (i + 1..12).filter(|&j| sacked(j)).count();
                    let runs = (i + 1..12).filter(|&j| sacked(j) && !sacked(j - 1)).count();
                    if bytes > 4 || runs >= 3 {
                        if i >= high {
                            lost.get_or_insert(i);
                        }
                    } else {
                        pipe += 1;
                    }
                    if i < high {
                        pipe += 1;
                    }
                }
                let p = x.plan(high);
                assert_eq!(
                    (p.pipe, p.lost.map(|r| r.0)),
                    (pipe, lost),
                    "mask {mask} high {high}"
                );
            }
        }
    }

    #[test]
    fn all_eight_segment_loss_patterns_recover_after_one_loss_burst() {
        for renege in [false, true] {
            for mask in 0u32..256 {
                let mut tx = endpoint();
                let mut rx = endpoint();
                // Full-size options need room beyond the minimal test MSS.
                tx.mss = 64;
                rx.mss = 64;
                tx.cwnd = 512;
                let payload: Vec<u8> = (0..512).map(|n| n as u8).collect();
                tx.tx.extend(&payload);
                let mut initial = vec![];
                tx.flush(Duration::ZERO, &mut initial);
                let mut wire: VecDeque<_> = initial
                    .into_iter()
                    .enumerate()
                    .filter_map(|(i, p)| (mask & (1 << i) == 0).then_some(p))
                    .collect();
                let mut now = Duration::ZERO;
                let initial_count = wire.len();
                for step in 0..80 {
                    // A receiver under pressure can discard previously SACKed
                    // data. Do so before the first repair reaches the receiver.
                    if renege && step == initial_count {
                        rx.reorder.clear();
                    }
                    if tx.tx.is_empty() {
                        break;
                    }
                    let mut repairs = vec![];
                    if let Some(p) = wire.pop_front() {
                        let mut acks = vec![];
                        rx.input(p, now, &mut acks);
                        for ack in acks {
                            tx.input(ack, now, &mut repairs);
                        }
                    } else {
                        now = tx.deadline.unwrap();
                        tx.retry(now, &mut repairs);
                    }
                    wire.extend(repairs);
                }
                assert!(tx.tx.is_empty(), "mask {mask} renege {renege}");
                assert_eq!(rx.rx.make_contiguous(), payload, "mask {mask}");
            }
        }
    }
}
