//! Bounded TCP byte streams. All deadlines use virtual time, including
//! retransmission, zero-window probes and TIME-WAIT.
use crate::IpStack;
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, Ipv6Addr, SocketAddr as Addr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};
use sund_packet::{
    ipv4::{Ipv4Packet, Ipv4Protocol},
    tcp::{TcpSegment as Segment, bitflags_lite::TcpFlags::*},
};
use sund_sim::{LogKind, NetCtx, device::DeviceTimerId};

pub(crate) const TIMER: u16 = 22;
mod options;
mod recovery;
mod v6;
const SHIFT: u8 = 2;
const RX: usize = 131072;
pub(crate) const TX: usize = 262144;
const LIMIT: usize = 256;
const WAIT: Duration = Duration::from_secs(120);
const SECOND: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stream<A = SocketAddrV4> {
    pub local: A,
    pub peer: A,
}
pub type Stream6 = Stream<SocketAddrV6>;
type Key = Stream<Addr>;
impl<A: Into<Addr>> Stream<A> {
    fn key(self) -> Key {
        Key {
            local: self.local.into(),
            peer: self.peer.into(),
        }
    }
}
fn wildcard(addr: Addr) -> Addr {
    match addr {
        Addr::V4(a) => Addr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), a.port()),
        Addr::V6(a) => Addr::new(Ipv6Addr::UNSPECIFIED.into(), a.port()),
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    CloseWait,
    LastAck,
    TimeWait,
    Closed,
}
use State::*;
#[derive(Debug, Clone, Copy)]
pub struct Status {
    pub state: State,
    pub peer_window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub timestamps: bool,
    pub duplicate_sacks: u64,
    pub sack_recovery: bool,
    pub selectively_acked: usize,
    pub congestion_window: usize,
    pub peer_window: usize,
    pub unacknowledged: usize,
    pub queued: usize,
    pub available: usize,
    /// Distance from the read cursor to the urgent boundary, including gaps.
    pub urgent_remaining: usize,
    /// Monotone count of urgent pointer advances for application polling.
    pub urgent_events: u64,
    pub retransmissions: u32,
    pub eof: bool,
    pub smoothed_rtt: Option<Duration>,
    pub retransmission_timeout: Duration,
}
#[derive(Debug, Clone, Default)]
pub(crate) struct Tcp {
    listeners: BTreeMap<Addr, usize>,
    streams: BTreeMap<Key, Connection>,
    serial: u32,
    scheduled: Option<Duration>,
}
#[derive(Debug, Clone)]
struct Connection {
    key: Key,
    listener: Option<Addr>,
    state: State,
    // tx starts at una. Bytes are removed only by cumulative ACK.
    // Offsets relative to SND.UNA and the application read cursor.
    send_urgent: usize,
    urgent_remaining: usize,
    urgent_events: u64,
    tx: VecDeque<u8>,
    rx: VecDeque<u8>,
    reorder: BTreeMap<u32, Vec<u8>>,
    scale: Option<u8>,
    sack: bool,
    clock: Duration,
    ts: Option<(u32, Duration)>,
    duplicate: Option<(u32, u32)>,
    dsacks: u64,
    recovery: Option<recovery::Recovery>,
    timeout_point: Option<u32>,
    recent: u32,
    scoreboard: Vec<(u32, u32)>,
    una: u32,
    next: u32,
    expected: u32,
    window: usize,
    mss: usize,
    cwnd: usize,
    threshold: usize,
    duplicates: u8,
    limited: usize,
    pending_fin: Option<u32>,
    deadline: Option<Duration>,
    sample: Option<Duration>,
    srtt: Option<Duration>,
    variation: Duration,
    rto: Duration,
    backoff: u8,
    retransmissions: u32,
    closing: bool,
    eof: bool,
}
impl Connection {
    fn new(key: Key, iss: u32, mss: usize) -> Self {
        Self {
            key,
            state: SynSent,
            listener: None,
            send_urgent: 0,
            urgent_remaining: 0,
            urgent_events: 0,
            tx: VecDeque::new(),
            rx: VecDeque::new(),
            reorder: BTreeMap::new(),
            scale: None,
            sack: false,
            clock: Duration::ZERO,
            ts: None,
            duplicate: None,
            dsacks: 0,
            recovery: None,
            timeout_point: None,
            recent: 0,
            scoreboard: vec![],
            una: iss,
            next: iss,
            expected: 0,
            window: RX,
            mss,
            cwnd: 2 * mss,
            threshold: 65535,
            duplicates: 0,
            limited: 0,
            pending_fin: None,
            deadline: None,
            sample: None,
            srtt: None,
            variation: Duration::ZERO,
            rto: SECOND,
            backoff: 0,
            retransmissions: 0,
            closing: false,
            eof: false,
        }
    }
    // RFC 6298. Time only the first segment of a fresh flight. Retransmission
    // invalidates the sample because its cumulative ACK would be ambiguous.
    fn measure(&mut self, now: Duration) {
        if let Some(start) = self.sample.take() {
            let rtt = now.saturating_sub(start);
            self.srtt = Some(if let Some(mean) = self.srtt {
                self.variation = (self.variation * 3 + mean.abs_diff(rtt)) / 4;
                (mean * 7 + rtt) / 8
            } else {
                self.variation = rtt / 2;
                rtt
            });
            self.rto = (self.srtt.unwrap() + (self.variation * 4).max(Duration::from_millis(1)))
                .clamp(SECOND, Duration::from_secs(64));
        }
    }
    fn flight(&self) -> usize {
        self.next.wrapping_sub(self.una) as usize
    }
    fn segment(&self, flags: u8, seq: u32) -> Segment {
        let mut s = Segment::new(
            self.key.local.port(),
            self.key.peer.port(),
            flags,
            seq,
            self.expected,
        );
        let offset = seq.wrapping_sub(self.una) as usize;
        let distance = self.send_urgent.saturating_sub(offset);
        if distance > 0 && flags & ACK != 0 && flags & SYN == 0 {
            s.flags |= URG;
            s.urgent = distance.min(65535) as u16;
        }
        self.options(&mut s);
        s
    }
    fn syn(&mut self, now: Duration) -> Segment {
        self.clock = now;
        if self.flight() == 0 {
            self.sample = Some(now)
        }
        self.next = self.una.wrapping_add(1);
        self.deadline = Some(now + self.rto);
        self.segment(
            if self.state == SynSent {
                SYN
            } else {
                SYN | ACK
            },
            self.una,
        )
    }
    fn peer_syn(&mut self, p: &Segment) {
        self.expected = p.seq.wrapping_add(1);
        self.window = p.window as usize;
        self.ts = options::timestamp(p).map(|(v, _)| (v, self.clock));
        let mut options = &p.options[..];
        while let Some(&kind) = options.first() {
            if kind == 0 {
                break;
            }
            if kind == 1 {
                options = &options[1..];
                continue;
            }
            let Some(&len) = options.get(1) else {
                break;
            };
            if len < 2 || len as usize > options.len() {
                break;
            }
            if kind == 3 && len == 3 {
                self.scale = Some(options[2].min(14));
            }
            if kind == 4 && len == 2 {
                self.sack = true;
            }
            if kind == 2 && len == 4 {
                let mss = u16::from_be_bytes([options[2], options[3]]) as usize;
                if mss > 0 && !(self.key.local.is_ipv6() && mss == 65535) {
                    self.mss = self.mss.min(mss);
                    self.cwnd = 2 * self.mss;
                }
            }
            options = &options[len as usize..];
        }
        self.mss = self.payload_limit(self.mss);
        self.cwnd = 2 * self.mss;
    }
    fn payload_limit(&self, mtu_mss: usize) -> usize {
        mtu_mss
            .saturating_sub(if self.ts.is_some() { 12 } else { 0 })
            .max(1)
    }
    fn ack(&mut self) -> Segment {
        let a = self.segment(ACK, self.next);
        self.duplicate = None;
        a
    }
    // RFC 2675 section 5.2 reserves 65535 for an urgent boundary
    // at or beyond the end of the current IPv6 segment.
    fn data(&self, offset: usize, len: usize) -> Segment {
        let distance = self.send_urgent.saturating_sub(offset);
        let len = if self.key.local.is_ipv6() && distance >= 65535 {
            len.min(distance)
        } else {
            len
        };
        let mut s = self.segment(ACK | PSH, self.una.wrapping_add(offset as u32));
        s.payload
            .extend(self.tx.range(offset..offset + len).copied());
        s
    }
    fn send_range(&self, offset: usize, len: usize, out: &mut Vec<Segment>) {
        let first = self.data(offset, len);
        let n = first.payload.len();
        out.push(first);
        if n < len {
            out.push(self.data(offset + n, len - n));
        }
    }
    fn flush(&mut self, now: Duration, out: &mut Vec<Segment>) {
        self.clock = now;
        if !matches!(self.state, Established | CloseWait) {
            return;
        }
        if self.recovery.is_some() {
            return;
        }
        let limit = self.tx.len().min(self.window).min(self.cwnd);
        while self.flight() < limit {
            let pos = self.flight();
            if pos == 0 {
                self.sample = Some(now)
            }
            let n = (limit - pos).min(self.mss);
            self.send_range(pos, n, out);
            self.next = self.next.wrapping_add(n as u32);
        }
        if self.closing && self.tx.is_empty() {
            out.push(self.segment(FIN | ACK, self.next));
            self.next = self.next.wrapping_add(1);
            self.state = if self.eof { LastAck } else { FinWait1 };
        }
        if !self.tx.is_empty() || self.flight() > 0 {
            self.deadline.get_or_insert(now + self.rto);
        }
    }
    fn close(&mut self) {
        self.state = Closed;
        self.deadline = None;
    }
    fn time_wait(&mut self, now: Duration) {
        self.state = TimeWait;
        self.deadline = Some(now + WAIT);
    }
    fn retry(&mut self, now: Duration, out: &mut Vec<Segment>) {
        self.clock = now;
        if matches!(self.state, TimeWait | FinWait2) || self.backoff >= 7 {
            self.close();
            return;
        }
        let mut s = match self.state {
            SynSent | SynReceived => self.syn(now),
            FinWait1 | Closing | LastAck => self.segment(FIN | ACK, self.una),
            _ if self.window == 0 && self.flight() == 0 => {
                // Probe the byte immediately before SND.UNA for a fresh window.
                self.deadline = Some(now + Duration::from_secs(5));
                out.push(self.segment(ACK, self.una.wrapping_sub(1)));
                return;
            }
            _ => {
                if self.flight() == 0 {
                    self.deadline = None;
                    return;
                }
                self.threshold = (self.flight() / 2).max(self.mss * 2);
                self.scoreboard.clear();
                self.recovery = None;
                self.timeout_point = Some(self.next);
                self.cwnd = self.mss;
                self.duplicates = 0;
                self.limited = 0;
                self.data(0, self.flight().min(self.mss))
            }
        };
        s.seq = self.una;
        self.retransmissions += 1;
        self.sample = None;
        self.rto = (self.rto * 2).min(Duration::from_secs(64));
        self.backoff += 1;
        self.deadline = Some(now + self.rto);
        out.push(s);
    }
    fn receive_contiguous(&mut self, mut bytes: Vec<u8>, now: Duration) {
        loop {
            if let Some(fin) = self.pending_fin {
                bytes.truncate(fin.wrapping_sub(self.expected) as usize);
            }
            let start = self.expected;
            self.expected = self.expected.wrapping_add(bytes.len() as u32);
            self.rx.extend(bytes);
            if self.pending_fin == Some(self.expected) {
                self.pending_fin = None;
                self.expected = self.expected.wrapping_add(1);
                self.eof = true;
                self.urgent_remaining = self.urgent_remaining.min(self.rx.len());
                self.reorder.clear();
                match self.state {
                    Established => self.state = CloseWait,
                    FinWait1 => self.state = Closing,
                    FinWait2 => self.time_wait(now),
                    _ => {}
                }
                break;
            }
            // Discard covered ranges, preserving a buffered suffix even when
            // an overlapping retransmission crosses the sequence wrap point.
            let mut suffix = None;
            self.reorder.retain(|seq, data| {
                let offset = seq.wrapping_sub(start);
                let consumed = self.expected.wrapping_sub(start);
                if offset > consumed {
                    return true;
                }
                let overlap = (consumed - offset) as usize;
                if overlap < data.len() {
                    data.drain(..overlap);
                    suffix = Some(std::mem::take(data));
                }
                false
            });
            let Some(next) = suffix else { break };
            bytes = next;
        }
    }
    fn input(&mut self, mut p: Segment, now: Duration, out: &mut Vec<Segment>) {
        self.clock = now;
        if p.is_rst() {
            if (self.state == SynSent && p.is_ack() && p.ack == self.next)
                || (self.state != SynSent && p.seq == self.expected)
            {
                self.close();
            }
            return;
        }
        if self.state == SynSent {
            if !p.is_syn() || (p.is_ack() && p.ack != self.next) {
                return;
            }
            self.peer_syn(&p);
            if !p.is_ack() {
                self.state = SynReceived;
                out.push(self.syn(now));
                return;
            }
            self.una = self.next;
            self.state = Established;
            self.measure(now);
            self.backoff = 0;
            self.deadline = None;
            out.push(self.ack());
            return;
        }
        if let Some((recent, then)) = self.ts {
            let Some((v, _)) = options::timestamp(&p) else {
                return;
            };
            if (v.wrapping_sub(recent) as i32) < 0
                && now.saturating_sub(then) < Duration::from_secs(24 * 86400)
            {
                out.push(self.ack());
                return;
            }
        }
        if self.state == SynReceived {
            if p.is_syn() && !p.is_ack() && p.seq.wrapping_add(1) == self.expected {
                out.push(self.syn(now));
                return;
            }
            if !p.is_ack()
                || p.ack != self.next
                || p.seq.wrapping_add(u32::from(p.is_syn())) != self.expected
            {
                return;
            }
            self.state = Established;
            self.una = self.next;
            self.measure(now);
            self.backoff = 0;
            self.deadline = None;
            if p.is_syn() {
                out.push(self.ack());
                return;
            }
        }
        if self.state == TimeWait {
            if p.is_fin() {
                self.time_wait(now);
                out.push(self.ack());
            }
            return;
        }
        // A retransmission may straddle RCV.NXT after resegmentation.
        let urgent_end = if p.flags & URG != 0 {
            let distance = if self.key.local.is_ipv6() && p.urgent == 65535 {
                p.payload.len() as u32
            } else {
                u32::from(p.urgent)
            };
            Some(p.seq.wrapping_add(distance))
        } else {
            None
        };
        let old = self.expected.wrapping_sub(p.seq) as usize;
        if self.sack
            && !p.payload.is_empty()
            && !p.is_syn()
            && p.is_ack()
            && old > 0
            && old < 1 << 31
        {
            self.duplicate = Some((p.seq, p.seq.wrapping_add(old.min(p.payload.len()) as u32)));
        }
        if old > 0
            && (old < p.payload.len() || (old == p.payload.len() && p.is_fin()))
            && !p.is_syn()
        {
            p.payload.drain(..old);
            p.seq = self.expected;
        }
        let ahead = p.seq.wrapping_sub(self.expected) as usize;
        if p.is_syn() || ahead > 0 && ahead >= RX - self.rx.len() {
            out.push(self.ack());
            return;
        }
        if !p.is_ack() {
            return;
        }
        let acknowledged = p.ack.wrapping_sub(self.una) as usize;
        if acknowledged > self.flight() {
            return;
        }
        if ahead == 0 && self.ts.is_some() {
            let (value, echo) = options::timestamp(&p).unwrap();
            self.ts = Some((value, now));
            if acknowledged > 0 {
                let elapsed = (now.as_millis() as u32).wrapping_sub(echo);
                if elapsed < 1 << 31 {
                    self.sample = now.checked_sub(Duration::from_millis(elapsed.into()));
                }
            }
        }
        if !self.eof
            && matches!(self.state, Established | FinWait1 | FinWait2)
            && let Some(end) = urgent_end
        {
            let read = self.expected.wrapping_sub(self.rx.len() as u32);
            let remaining = end.wrapping_sub(read) as usize;
            if remaining < 1 << 31 && remaining > self.urgent_remaining {
                self.urgent_remaining = remaining;
                self.urgent_events += 1;
            }
        }
        let old_window = self.window;
        self.window = (p.window as usize) << self.scale.unwrap_or(0);
        let fresh = self.update_sacks(&p, acknowledged);
        if acknowledged != 0 {
            let recovering = !self.sack && self.duplicates >= 3;
            self.una = p.ack;
            if self
                .timeout_point
                .is_some_and(|v| self.una.wrapping_sub(v) < 1 << 31)
            {
                self.timeout_point = None;
            }
            self.measure(now);
            self.backoff = 0;
            self.duplicates = 0;
            self.limited = 0;
            self.deadline = (self.flight() != 0).then_some(now + self.rto);
            match self.state {
                LastAck => {
                    self.close();
                    return;
                }
                Closing => {
                    self.time_wait(now);
                    return;
                }
                FinWait1 => {
                    self.state = FinWait2;
                    self.deadline = Some(now + WAIT);
                }
                _ => {
                    self.tx.drain(..acknowledged);
                    self.send_urgent = self.send_urgent.saturating_sub(acknowledged);
                    if self.recovery.is_some() {
                        self.advance_recovery(acknowledged);
                    } else if recovering {
                        // Deflate on the first advancing ACK (classic Reno).
                        self.cwnd = self.threshold;
                    } else {
                        self.cwnd = (self.cwnd
                            + if self.cwnd < self.threshold {
                                acknowledged.min(self.mss)
                            } else {
                                ((self.mss as u64).pow(2) / self.cwnd as u64).max(1) as usize
                            })
                        .min(TX);
                    }
                }
            }
        } else if !self.sack
            && p.payload.is_empty()
            && !p.is_fin()
            && self.flight() != 0
            && !self.tx.is_empty()
            && old_window == self.window
        {
            self.duplicates = self.duplicates.saturating_add(1);
            if self.duplicates == 3 {
                self.threshold = (self.flight() / 2).max(2 * self.mss);
                self.cwnd = (self.threshold + 3 * self.mss).min(TX);
                self.resend_hole(now, out);
            } else if self.duplicates > 3 {
                self.cwnd = (self.cwnd + self.mss).min(TX);
            }
        }
        if self.sack && !self.tx.is_empty() {
            self.recover(fresh, now, out);
        }
        let fin = p.is_fin();
        if !p.payload.is_empty() || fin {
            let room = RX - self.rx.len();
            if !self.eof && ahead + p.payload.len() <= room {
                if fin && ahead + p.payload.len() < room {
                    self.pending_fin
                        .get_or_insert(p.seq.wrapping_add(p.payload.len() as u32));
                }
                if self.sack && self.duplicate.is_none() {
                    for (&seq, bytes) in &self.reorder {
                        let start = seq.wrapping_sub(self.expected) as usize;
                        let l = start.max(ahead);
                        let r = (start + bytes.len()).min(ahead + p.payload.len());
                        if l < r {
                            self.recent = seq;
                            self.duplicate = Some((
                                self.expected.wrapping_add(l as u32),
                                self.expected.wrapping_add(r as u32),
                            ));
                            break;
                        }
                    }
                }
                if ahead == 0 {
                    self.receive_contiguous(p.payload, now);
                } else if !p.payload.is_empty()
                    && self.reorder.len() < 128
                    && self.reorder.iter().all(|(seq, bytes)| {
                        let start = seq.wrapping_sub(self.expected) as usize;
                        start + bytes.len() <= ahead || start >= ahead + p.payload.len()
                    })
                {
                    self.recent = p.seq;
                    self.reorder.insert(p.seq, p.payload);
                }
            }
            out.push(self.ack());
        }
        self.flush(now, out);
    }
}
impl Tcp {
    fn iss(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(64001);
        self.serial
    }
    fn schedule(&mut self, c: &mut NetCtx) {
        let Some(due) = self.streams.values().filter_map(|x| x.deadline).min() else {
            return;
        };
        if self.scheduled.is_some_and(|t| t <= due) {
            return;
        }
        self.scheduled = Some(due);
        c.schedule_timer(
            due.saturating_sub(c.now().as_duration()),
            DeviceTimerId::new(TIMER, 0),
        );
    }
}
impl IpStack {
    pub fn tcp_listen(&mut self, addr: SocketAddrV4, backlog: usize) -> Result<(), &'static str> {
        self.listen(addr.into(), backlog)
    }
    pub fn tcp6_listen(&mut self, addr: SocketAddrV6, backlog: usize) -> Result<(), &'static str> {
        if addr.flowinfo() != 0 || (addr.scope_id() != 0) != addr.ip().is_unicast_link_local() {
            return Err("unsupported IPv6 endpoint");
        }
        self.listen(addr.into(), backlog)
    }
    fn listen(&mut self, addr: Addr, backlog: usize) -> Result<(), &'static str> {
        if addr.port() == 0
            || backlog == 0
            || !addr.ip().is_unspecified()
                && !match addr.ip() {
                    IpAddr::V4(ip) => self.owns_ip(ip),
                    IpAddr::V6(_) => self
                        .v6
                        .as_ref()
                        .is_some_and(|v| matches!(addr,Addr::V6(a) if v.local_endpoint(self,a))),
                }
        {
            return Err("invalid listener");
        }
        let t = self.tcp.get_or_insert_with(Default::default);
        if t.listeners.len() >= LIMIT
            || t.listeners.keys().any(|a| {
                a.port() == addr.port()
                    && a.is_ipv4() == addr.is_ipv4()
                    && (addr.ip().is_unspecified() || a.ip().is_unspecified() || a == &addr)
            })
        {
            return Err("listener unavailable");
        }
        t.listeners.insert(addr, backlog.min(LIMIT));
        Ok(())
    }
    pub fn tcp_unlisten(&mut self, addr: impl Into<Addr>) {
        let addr = addr.into();
        if let Some(t) = &mut self.tcp {
            t.listeners.remove(&addr);
            t.streams.retain(|_, x| x.listener != Some(addr));
        }
    }
    pub fn tcp_accept(&mut self, addr: SocketAddrV4) -> Option<Stream> {
        let k = self.accept(addr.into())?;
        let (Addr::V4(local), Addr::V4(peer)) = (k.local, k.peer) else {
            return None;
        };
        Some(Stream { local, peer })
    }
    pub fn tcp6_accept(&mut self, addr: SocketAddrV6) -> Option<Stream6> {
        let k = self.accept(addr.into())?;
        let (Addr::V6(local), Addr::V6(peer)) = (k.local, k.peer) else {
            return None;
        };
        Some(Stream { local, peer })
    }
    fn accept(&mut self, addr: Addr) -> Option<Key> {
        let x = self
            .tcp
            .as_mut()?
            .streams
            .values_mut()
            .find(|x| x.listener == Some(addr) && matches!(x.state, Established | CloseWait))?;
        x.listener = None;
        Some(x.key)
    }
    pub fn tcp_connect(
        &mut self,
        c: &mut NetCtx,
        port: u16,
        peer: SocketAddrV4,
    ) -> Result<Stream, &'static str> {
        let src = self
            .lookup_route(*peer.ip())
            .and_then(|r| self.interface(r.out_iface)?.ip)
            .ok_or("no route")?;
        if peer.port() == 0
            || peer.ip().is_multicast()
            || peer.ip().is_broadcast()
            || peer.ip().is_unspecified()
        {
            return Err("invalid endpoint");
        }
        let now = c.now().as_duration();
        let mss = self.path_mtu(*peer.ip(), now).unwrap_or(1500) - 40;
        let key = self.connect(c, port, src.into(), peer.into(), mss)?;
        Ok(Stream {
            local: SocketAddrV4::new(src, key.local.port()),
            peer,
        })
    }
    pub fn tcp6_connect(
        &mut self,
        c: &mut NetCtx,
        port: u16,
        peer: SocketAddrV6,
    ) -> Result<Stream6, &'static str> {
        let dst = *peer.ip();
        if peer.port() == 0
            || peer.flowinfo() != 0
            || dst.is_multicast()
            || dst.is_unspecified()
            || dst.is_loopback()
        {
            return Err("invalid IPv6 endpoint");
        }
        let (src, mss) = self
            .v6
            .as_ref()
            .and_then(|v| v.tcp_path(self, peer))
            .ok_or("no IPv6 route")?;
        let key = self.connect(c, port, src.into(), peer.into(), mss)?;
        Ok(Stream {
            local: SocketAddrV6::new(src, key.local.port(), 0, peer.scope_id()),
            peer,
        })
    }
    fn connect(
        &mut self,
        c: &mut NetCtx,
        port: u16,
        src: IpAddr,
        peer: Addr,
        mss: usize,
    ) -> Result<Key, &'static str> {
        let now = c.now().as_duration();
        let t = self.tcp.get_or_insert_with(Default::default);
        let local = |port| match peer {
            Addr::V6(a) => Addr::V6(SocketAddrV6::new(
                if let IpAddr::V6(ip) = src {
                    ip
                } else {
                    unreachable!()
                },
                port,
                0,
                a.scope_id(),
            )),
            _ => Addr::new(src, port),
        };
        let available = |port| {
            !t.listeners
                .keys()
                .any(|a| a.port() == port && a.is_ipv4() == peer.is_ipv4())
                && !t.streams.contains_key(&Stream {
                    local: local(port),
                    peer,
                })
        };
        let port = if port == 0 {
            (49152..=65535)
                .find(|p| available(*p))
                .ok_or("no free port")?
        } else if available(port) {
            port
        } else {
            return Err("port in use");
        };
        if t.streams.len() >= LIMIT {
            return Err("connection limit");
        }
        let key = Stream {
            local: local(port),
            peer,
        };
        let mut x = Connection::new(key, t.iss(), mss);
        let syn = x.syn(now);
        t.streams.insert(key, x);
        t.schedule(c);
        self.emit_tcp(c, key, vec![syn]);
        Ok(key)
    }
    pub fn tcp_status<A: Into<Addr>>(&self, key: Stream<A>) -> Option<Status> {
        let key = key.key();
        let x = self.tcp.as_ref()?.streams.get(&key)?;
        Some(Status {
            state: x.state,
            peer_window_scale: x.scale,
            sack_permitted: x.sack,
            timestamps: x.ts.is_some(),
            duplicate_sacks: x.dsacks,
            sack_recovery: x.recovery.is_some(),
            selectively_acked: x.scoreboard.iter().map(|&(l, r)| (r - l) as usize).sum(),
            congestion_window: x.cwnd,
            peer_window: x.window,
            unacknowledged: x.flight(),
            queued: x.tx.len(),
            available: x.rx.len(),
            urgent_remaining: x.urgent_remaining,
            urgent_events: x.urgent_events,
            retransmissions: x.retransmissions,
            eof: x.eof,
            smoothed_rtt: x.srtt,
            retransmission_timeout: x.rto,
        })
    }
    pub fn tcp_write<A: Into<Addr>>(
        &mut self,
        c: &mut NetCtx,
        key: Stream<A>,
        bytes: &[u8],
    ) -> Result<usize, &'static str> {
        self.write_stream(c, key.key(), bytes, false)
    }
    /// Mark all bytes up to the end of this accepted write as urgent.
    /// Data stays inline. A short write marks only bytes actually queued.
    pub fn tcp_write_urgent<A: Into<Addr>>(
        &mut self,
        c: &mut NetCtx,
        key: Stream<A>,
        bytes: &[u8],
    ) -> Result<usize, &'static str> {
        self.write_stream(c, key.key(), bytes, true)
    }
    fn write_stream(
        &mut self,
        c: &mut NetCtx,
        key: Key,
        bytes: &[u8],
        urgent: bool,
    ) -> Result<usize, &'static str> {
        let t = self.tcp.as_mut().ok_or("no connection")?;
        let x = t.streams.get_mut(&key).ok_or("no connection")?;
        if !matches!(x.state, Established | CloseWait) || x.closing {
            return Err("not writable");
        }
        let n = bytes.len().min(TX - x.tx.len());
        x.tx.extend(&bytes[..n]);
        if urgent && n > 0 {
            x.send_urgent = x.tx.len();
        }
        let mut out = vec![];
        x.flush(c.now().as_duration(), &mut out);
        t.schedule(c);
        self.emit_tcp(c, key, out);
        Ok(n)
    }
    pub fn tcp_read<A: Into<Addr>>(
        &mut self,
        c: &mut NetCtx,
        key: Stream<A>,
        count: usize,
    ) -> Option<Vec<u8>> {
        let key = key.key();
        let x = self.tcp.as_mut()?.streams.get_mut(&key)?;
        let count = if x.urgent_remaining > 0 {
            count.min(x.urgent_remaining)
        } else {
            count
        };
        let bytes: Vec<_> = x.rx.drain(..count.min(x.rx.len())).collect();
        x.urgent_remaining = x.urgent_remaining.saturating_sub(bytes.len());
        if !bytes.is_empty() {
            x.clock = c.now().as_duration();
            let ack = x.segment(ACK, x.next);
            self.emit_tcp(c, key, vec![ack]);
        }
        Some(bytes)
    }
    pub fn tcp_shutdown<A: Into<Addr>>(
        &mut self,
        c: &mut NetCtx,
        key: Stream<A>,
    ) -> Result<(), &'static str> {
        let key = key.key();
        let t = self.tcp.as_mut().ok_or("no connection")?;
        let x = t.streams.get_mut(&key).ok_or("no connection")?;
        if !matches!(x.state, Established | CloseWait) || x.closing {
            return Err("not writable");
        }
        x.closing = true;
        let mut out = vec![];
        x.flush(c.now().as_duration(), &mut out);
        t.schedule(c);
        self.emit_tcp(c, key, out);
        Ok(())
    }
    fn emit_tcp(&mut self, c: &mut NetCtx, key: Key, out: Vec<Segment>) {
        for mut packet in out {
            let (src, dst) = (key.local.ip(), key.peer.ip());
            packet.checksum = packet.compute_checksum(src, dst);
            match (src, dst) {
                (IpAddr::V4(src), IpAddr::V4(dst)) => {
                    if let Err(e) =
                        self.send_ipv4_from(c, src, dst, Ipv4Protocol::Tcp, packet.encode())
                    {
                        c.log(LogKind::FrameDrop, None, format!("TCP send failed {e:?}"));
                    }
                }
                (IpAddr::V6(src), IpAddr::V6(_)) => {
                    let Addr::V6(dst) = key.peer else {
                        unreachable!()
                    };
                    self.with_v6(|v, s| v.tcp_emit(s, c, src, dst, packet.encode()))
                }
                _ => unreachable!("mixed IP families"),
            }
        }
    }
    pub(crate) fn tcp_mtu(&mut self, c: &mut NetCtx, dst: std::net::Ipv4Addr, mtu: usize) {
        for (key, out) in self.resegment(c, dst.into(), mtu - 40) {
            self.emit_tcp(c, key, out);
        }
    }
    fn resegment(&mut self, c: &mut NetCtx, dst: IpAddr, mss: usize) -> Vec<(Key, Vec<Segment>)> {
        let mut sends = vec![];
        let Some(t) = &mut self.tcp else { return sends };
        for (&key, x) in &mut t.streams {
            if key.peer.ip() != dst || x.mss <= x.payload_limit(mss) {
                continue;
            }
            x.mss = x.payload_limit(mss);
            if x.flight() > 0 && !x.tx.is_empty() {
                // Re-segment unacknowledged bytes starting at SND.UNA.
                x.scoreboard.clear();
                x.recovery = None;
                x.timeout_point = None;
                x.duplicates = 0;
                x.limited = 0;
                x.next = x.una;
                x.cwnd = 2 * x.mss;
                x.retransmissions += 1;
                let mut out = vec![];
                x.flush(c.now().as_duration(), &mut out);
                x.sample = None;
                sends.push((key, out));
            }
        }
        sends
    }
    pub(crate) fn tcp_tick(&mut self, c: &mut NetCtx) {
        let now = c.now().as_duration();
        let Some(t) = &mut self.tcp else {
            return;
        };
        if t.scheduled != Some(now) {
            return;
        }
        t.scheduled = None;
        let mut sends = vec![];
        for (&key, x) in &mut t.streams {
            if x.deadline.is_some_and(|d| d <= now) {
                let mut out = vec![];
                x.retry(now, &mut out);
                sends.push((key, out));
            }
        }
        t.streams.retain(|_, x| x.state != Closed);
        t.schedule(c);
        for (key, out) in sends {
            self.emit_tcp(c, key, out);
        }
    }
    pub(crate) fn receive_tcp(&mut self, c: &mut NetCtx, p: Ipv4Packet) {
        if p.dst.is_broadcast()
            || p.src.is_multicast()
            || p.src.is_unspecified()
            || p.src.is_broadcast()
        {
            return;
        }
        let Ok(seg) = Segment::decode(&p.payload) else {
            return;
        };
        if sund_packet::checksum::pseudo_header_checksum(
            &p.src.octets(),
            &p.dst.octets(),
            6,
            &p.payload,
        ) != 0
        {
            c.log(LogKind::FrameDrop, None, "invalid TCP checksum");
            return;
        }
        let key = Stream {
            local: Addr::new(p.dst.into(), seg.dst_port),
            peer: Addr::new(p.src.into(), seg.src_port),
        };
        let now = c.now().as_duration();
        let mss = self.path_mtu(p.src, now).unwrap_or(1500) - 40;
        let out = self.tcp_input(c, key, seg, mss);
        self.emit_tcp(c, key, out);
    }
    fn tcp_input(&mut self, c: &mut NetCtx, key: Key, seg: Segment, mss: usize) -> Vec<Segment> {
        let now = c.now().as_duration();
        let t = self.tcp.get_or_insert_with(Default::default);
        let mut out = vec![];
        if let Some(x) = t.streams.get_mut(&key) {
            x.mss = x.mss.min(x.payload_limit(mss));
            let prior = x.urgent_events;
            x.input(seg, now, &mut out);
            if x.urgent_events != prior {
                c.log(
                    LogKind::App,
                    None,
                    format!(
                        "TCP urgent pointer advanced on {} from {} ({} bytes remaining)",
                        key.local, key.peer, x.urgent_remaining
                    ),
                );
            }
            if x.state == Closed {
                t.streams.remove(&key);
            }
        } else if !seg.is_rst() {
            let mut addr = key.local;
            if !t.listeners.contains_key(&addr) {
                addr = wildcard(addr);
            }
            if seg.is_syn()
                && !seg.is_ack()
                && let Some(&limit) = t.listeners.get(&addr)
            {
                if t.streams.len() >= LIMIT
                    || t.streams
                        .values()
                        .filter(|x| x.listener == Some(addr))
                        .count()
                        >= limit
                {
                    return out;
                }
                let mut x = Connection::new(key, t.iss(), mss);
                x.clock = now;
                x.peer_syn(&seg);
                x.listener = Some(addr);
                x.state = SynReceived;
                out.push(x.syn(now));
                t.streams.insert(key, x);
            } else if seg.is_ack() {
                out.push(Segment::new(seg.dst_port, seg.src_port, RST, seg.ack, 0));
            } else {
                let ack = seg.seq.wrapping_add(
                    seg.payload.len() as u32 + u32::from(seg.is_syn()) + u32::from(seg.is_fin()),
                );
                out.push(Segment::new(seg.dst_port, seg.src_port, RST | ACK, 0, ack));
            }
        }
        t.schedule(c);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn established() -> Connection {
        let key = Stream {
            local: "10.0.0.1:80".parse().unwrap(),
            peer: "10.0.0.2:1234".parse().unwrap(),
        };
        let mut x = Connection::new(key, 100, 100);
        x.state = Established;
        x
    }
    #[test]
    fn reno_inflates_then_deflates_on_advancing_ack() {
        let mut x = established();
        x.cwnd = 800;
        x.tx.extend([7; 1200]);
        let mut sent = vec![];
        x.flush(Duration::ZERO, &mut sent);
        let mut ack = Segment::new(1234, 80, ACK, 0, 100);
        x.window = 65535;
        ack.window = u16::MAX;
        for _ in 0..3 {
            x.input(ack.clone(), SECOND, &mut sent);
        }
        assert_eq!(x.threshold, 400);
        assert_eq!(x.cwnd, 700);
        assert_eq!(sent.last().unwrap().seq, 100);
        assert_eq!(x.retransmissions, 1);
        x.input(ack.clone(), SECOND, &mut sent);
        assert_eq!(x.cwnd, 800);
        ack.ack = 900;
        x.input(ack, SECOND, &mut sent);
        assert_eq!(x.cwnd, 400);
        assert_eq!(x.flight(), 400);
    }
    #[test]
    fn overlapping_retransmission_and_early_fin_cross_sequence_wrap() {
        let mut x = established();
        x.expected = u32::MAX - 3;
        let mut sent = vec![];
        for (seq, payload, flags) in [
            (2, &b""[..], ACK | FIN),
            (0, b"ef", ACK),
            (u32::MAX - 3, b"ab", ACK),
            (u32::MAX - 2, b"bcde", ACK),
        ] {
            let mut seg = Segment::new(1234, 80, flags, seq, 100);
            seg.payload = payload.to_vec();
            x.input(seg, SECOND, &mut sent);
        }
        assert_eq!(x.expected, 3);
        assert_eq!(x.state, CloseWait);
        assert_eq!(x.rx.make_contiguous(), b"abcdef");
        assert!(x.reorder.is_empty());
    }

    #[test]
    fn jumbo_urg_sentinel_splits_exactly_at_mark() {
        for distance in [65534, 65535, 65536, 100000] {
            let mut x = established();
            x.key.local = "[2001:db8::1]:80".parse().unwrap();
            x.key.peer = "[2001:db8::2]:90".parse().unwrap();
            x.una = u32::MAX - 100;
            x.next = x.una;
            x.tx.extend([1; 110000]);
            x.send_urgent = distance;
            let mut y = x.clone();
            y.expected = x.una;
            x.expected = y.una;
            let mut out = vec![];
            x.send_range(0, 110000, &mut out);
            assert_eq!(out.len(), if distance >= 65535 { 2 } else { 1 });
            assert_eq!(out[0].urgent, distance.min(65535) as u16);
            if distance >= 65535 {
                assert_eq!(out[0].payload.len(), distance);
                assert_eq!(out[1].flags & URG, 0);
            }
            for seg in out.into_iter().rev() {
                y.input(seg.clone(), SECOND, &mut vec![]);
                y.input(seg, SECOND, &mut vec![]);
            }
            assert_eq!(y.urgent_remaining, distance);
            assert_eq!(y.urgent_events, 1);
            assert_eq!(y.rx.len(), 110000);
        }
    }
}
