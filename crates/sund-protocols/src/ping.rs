//! ICMP echo (ping) session state machine.
//!
//! A session sends `count` echo requests spaced `interval` apart, tracks
//! per-probe outcomes through replies, timeouts, and ICMP errors, and
//! produces aggregate statistics in the familiar five-line IOS summary.

use std::time::Duration;

/// Configuration of one ping session.
#[derive(Clone, Debug)]
pub struct PingConfig {
    /// Destination address (already resolved by the caller).
    pub dst: std::net::Ipv4Addr,
    /// Number of echo requests to send.
    pub count: u32,
    /// Delay between consecutive requests.
    pub interval: Duration,
    /// How long to wait for each reply.
    pub timeout: Duration,
    /// ICMP payload size per echo.
    pub size: u16,
    /// Source address to use (the egress interface address).
    pub source: std::net::Ipv4Addr,
    /// Verbose mode (report every probe, like IOS `ping` with extended
    /// options). Reserved; regular mode reports per-probe lines too.
    pub verbose: bool,
}

impl PingConfig {
    /// The IOS default: five 100-byte probes, 2 s apart, 2 s timeout.
    pub fn ios_default(dst: std::net::Ipv4Addr, source: std::net::Ipv4Addr) -> Self {
        PingConfig {
            dst,
            count: 5,
            interval: Duration::from_secs(2),
            timeout: Duration::from_secs(2),
            size: 100,
            source,
            verbose: false,
        }
    }

    /// A faster profile used by interactive tools and tests.
    pub fn quick(dst: std::net::Ipv4Addr, source: std::net::Ipv4Addr) -> Self {
        PingConfig {
            dst,
            count: 4,
            interval: Duration::from_millis(500),
            timeout: Duration::from_millis(500),
            size: 56,
            source,
            verbose: false,
        }
    }
}

/// Outcome of one probe.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProbeResult {
    /// Reply received: round-trip time and the IP TTL of the reply packet.
    Reply {
        /// Round-trip time.
        rtt: Duration,
        /// IP TTL as received (0 if unknown).
        ttl: u8,
    },
    /// No reply within the timeout.
    Timeout,
    /// An ICMP error was returned (destination unreachable, TTL exceeded).
    Error,
}

/// State of one outstanding probe.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Probe {
    seq: u16,
    sent_at: std::time::Duration,
    result: Option<ProbeResult>,
}

/// Lifecycle of a session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PingState {
    /// Running: probes still to send or replies outstanding.
    Running,
    /// Completed successfully (at least one reply).
    Succeeded,
    /// Completed with no replies.
    Failed,
}

/// An active ping session. The owning device schedules the send and
/// timeout timers and feeds outcomes back through the `on_*` methods.
#[derive(Clone, Debug)]
pub struct PingSession {
    pub config: PingConfig,
    /// Session id assigned by the owner.
    pub id: u32,
    state: PingState,
    probes: Vec<Probe>,
    next_seq: u16,
    sent: u32,
    outstanding: u32,
}

impl PingSession {
    /// Creates a session; no probes are sent until the owner drives it.
    pub fn new(id: u32, config: PingConfig) -> Self {
        PingSession {
            config,
            id,
            state: PingState::Running,
            probes: Vec::new(),
            next_seq: 1,
            sent: 0,
            outstanding: 0,
        }
    }

    /// `true` while probes remain to be sent or replies are outstanding.
    pub fn is_running(&self) -> bool {
        self.state == PingState::Running
    }

    /// Number of probes still to send.
    pub fn remaining_to_send(&self) -> u32 {
        self.config.count.saturating_sub(self.sent)
    }

    /// The sequence number the next probe will use.
    pub fn next_seq(&self) -> u16 {
        self.next_seq
    }

    /// Marks a probe as sent at virtual time `at`. Returns the seq used.
    pub fn on_sent(&mut self, at: std::time::Duration) -> u16 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.probes.push(Probe {
            seq,
            sent_at: at,
            result: None,
        });
        self.sent += 1;
        self.outstanding += 1;
        seq
    }

    /// Records a reply for `seq`; returns the round-trip time.
    pub fn on_reply(&mut self, seq: u16, now: std::time::Duration, ttl: u8) -> Option<Duration> {
        let probe = self.probes.iter_mut().find(|p| p.seq == seq && p.result.is_none())?;
        let rtt = now.saturating_sub(probe.sent_at);
        probe.result = Some(ProbeResult::Reply { rtt, ttl });
        self.outstanding = self.outstanding.saturating_sub(1);
        self.maybe_finish();
        Some(rtt)
    }

    /// Records a timeout for `seq`.
    pub fn on_timeout(&mut self, seq: u16) {
        if let Some(probe) = self.probes.iter_mut().find(|p| p.seq == seq && p.result.is_none()) {
            probe.result = Some(ProbeResult::Timeout);
            self.outstanding = self.outstanding.saturating_sub(1);
            self.maybe_finish();
        }
    }

    /// Records an ICMP error for `seq`.
    pub fn on_error(&mut self, seq: u16) {
        if let Some(probe) = self.probes.iter_mut().find(|p| p.seq == seq && p.result.is_none()) {
            probe.result = Some(ProbeResult::Error);
            self.outstanding = self.outstanding.saturating_sub(1);
            self.maybe_finish();
        }
    }

    /// The oldest outstanding probe's (seq, sent_at), if any.
    pub fn oldest_outstanding(&self) -> Option<(u16, std::time::Duration)> {
        self.probes
            .iter()
            .filter(|p| p.result.is_none())
            .map(|p| (p.seq, p.sent_at))
            .next()
    }

    fn maybe_finish(&mut self) {
        if self.sent >= self.config.count && self.outstanding == 0 {
            self.state = if self.replies() > 0 {
                PingState::Succeeded
            } else {
                PingState::Failed
            };
        }
    }

    /// Number of successful replies.
    pub fn replies(&self) -> u32 {
        self.probes
            .iter()
            .filter(|p| matches!(p.result, Some(ProbeResult::Reply { .. })))
            .count() as u32
    }

    /// Number of ICMP errors received.
    pub fn errors(&self) -> u32 {
        self.probes
            .iter()
            .filter(|p| matches!(p.result, Some(ProbeResult::Error)))
            .count() as u32
    }

    /// Number of probes that timed out.
    pub fn timeouts(&self) -> u32 {
        self.probes
            .iter()
            .filter(|p| matches!(p.result, Some(ProbeResult::Timeout)))
            .count() as u32
    }

    /// The per-probe results.
    pub fn probe_results(&self) -> Vec<ProbeResult> {
        self.probes.iter().filter_map(|p| p.result).collect()
    }

    /// Aggregate outcome once the session is finished.
    pub fn outcome(&self) -> Option<PingOutcome> {
        if self.state == PingState::Running {
            return None;
        }
        let rtts: Vec<Duration> = self
            .probes
            .iter()
            .filter_map(|p| match p.result {
                Some(ProbeResult::Reply { rtt, .. }) => Some(rtt),
                _ => None,
            })
            .collect();
        let min = rtts.iter().min().copied().unwrap_or(Duration::ZERO);
        let max = rtts.iter().max().copied().unwrap_or(Duration::ZERO);
        let avg = if rtts.is_empty() {
            Duration::ZERO
        } else {
            let total: u128 = rtts.iter().map(|d| d.as_nanos()).sum();
            Duration::from_nanos((total / rtts.len() as u128) as u64)
        };
        Some(PingOutcome {
            sent: self.sent,
            received: self.replies(),
            errors: self.errors(),
            state: self.state,
            rtt_min: min,
            rtt_avg: avg,
            rtt_max: max,
            probes: self.probe_results(),
        })
    }

    /// Renders the IOS-style summary, e.g.
    /// `Success rate is 100 percent (5/5), round-trip min/avg/max = 1/2/4 ms`.
    pub fn summary(&self) -> String {
        match self.outcome() {
            Some(o) => {
                let pct = if o.sent == 0 {
                    0
                } else {
                    o.received * 100 / o.sent
                };
                format!(
                    "Success rate is {} percent ({}/{}), round-trip min/avg/max = {}/{}/{} ms",
                    pct,
                    o.received,
                    o.sent,
                    o.rtt_min.as_millis(),
                    o.rtt_avg.as_millis(),
                    o.rtt_max.as_millis()
                )
            }
            None => "ping in progress".to_string(),
        }
    }
}

/// Aggregate result of a finished session.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PingOutcome {
    /// Probes sent.
    pub sent: u32,
    /// Replies received.
    pub received: u32,
    /// ICMP errors received.
    pub errors: u32,
    /// Final state.
    pub state: PingState,
    /// Minimum round-trip time.
    pub rtt_min: Duration,
    /// Mean round-trip time.
    pub rtt_avg: Duration,
    /// Maximum round-trip time.
    pub rtt_max: Duration,
    /// Per-probe outcomes in probe order (for `!!!!!` style rendering).
    pub probes: Vec<ProbeResult>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn session() -> PingSession {
        PingSession::new(
            1,
            PingConfig::quick(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1)),
        )
    }

    #[test]
    fn successful_session_flow() {
        let mut s = session();
        assert!(s.is_running());
        // Send all four probes 500 ms apart.
        for i in 0..4u32 {
            let seq = s.on_sent(Duration::from_millis(i as u64 * 500));
            assert_eq!(seq, i as u16 + 1);
        }
        assert_eq!(s.remaining_to_send(), 0);
        // Replies for 1..=3, timeout for 4.
        for i in 1..=3u16 {
            assert!(s
                .on_reply(i, Duration::from_millis(i as u64 * 500 + 5), 128)
                .is_some());
        }
        s.on_timeout(4);
        assert!(!s.is_running());
        let o = s.outcome().unwrap();
        assert_eq!(o.sent, 4);
        assert_eq!(o.received, 3);
        assert_eq!(o.timeouts_of(), 1);
        assert!(s.summary().contains("75 percent (3/4)"));
    }

    #[test]
    fn all_timeouts_fail() {
        let mut s = session();
        for _ in 0..4 {
            let seq = s.on_sent(Duration::ZERO);
            s.on_timeout(seq);
        }
        assert!(!s.is_running());
        let o = s.outcome().unwrap();
        assert_eq!(o.state, PingState::Failed);
        assert_eq!(o.received, 0);
        assert!(s.summary().contains("0 percent (0/4)"));
    }

    #[test]
    fn rtt_statistics() {
        let mut s = session();
        let seqs: Vec<u16> = (0..4).map(|_| s.on_sent(Duration::ZERO)).collect();
        s.on_reply(seqs[0], Duration::from_millis(10), 128);
        s.on_reply(seqs[1], Duration::from_millis(20), 128);
        s.on_reply(seqs[2], Duration::from_millis(30), 128);
        s.on_reply(seqs[3], Duration::from_millis(40), 128);
        let o = s.outcome().unwrap();
        assert_eq!(o.rtt_min, Duration::from_millis(10));
        assert_eq!(o.rtt_avg, Duration::from_millis(25));
        assert_eq!(o.rtt_max, Duration::from_millis(40));
    }

    #[test]
    fn icmp_error_counts_as_failure_but_finishes() {
        let mut s = session();
        let seqs: Vec<u16> = (0..4).map(|_| s.on_sent(Duration::ZERO)).collect();
        s.on_error(seqs[0]);
        for seq in &seqs[1..] {
            s.on_timeout(*seq);
        }
        let o = s.outcome().unwrap();
        assert_eq!(o.state, PingState::Failed);
        assert_eq!(o.errors, 1);
    }

    impl PingOutcome {
        fn timeouts_of(&self) -> u32 {
            self.sent - self.received - self.errors
        }
    }
}
