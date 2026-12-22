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
}
