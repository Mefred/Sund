//! Point-to-point links: bandwidth, latency, egress queues, media loss.

use std::collections::VecDeque;
use std::time::Duration;

use sund_packet::Frame;

/// Identifies a link inside a [`Network`](crate::Network).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct LinkId(pub u32);

/// Links are appended in ID order and removal preserves order. Use the
/// direct slot until a disconnect creates holes, then binary search.
pub(crate) fn locate(links: &[Link], id: LinkId) -> Option<usize> {
    let i = id.0 as usize;
    if links.get(i).is_some_and(|l| l.id == id) {
        Some(i)
    } else {
        links.binary_search_by_key(&id.0, |l| l.id.0).ok()
    }
}

/// Configuration of a point-to-point link.
#[derive(Clone, Debug)]
pub struct LinkConfig {
    /// Line rate in bits per second.
    pub bandwidth_bps: u64,
    /// One-way propagation latency.
    pub latency: Duration,
    /// Interframe gap in bit times (Ethernet default: 96).
    pub interframe_gap_bits: u64,
    /// Egress queue capacity per direction, in bytes. Tail drop beyond.
    pub queue_capacity_bytes: u64,
    /// Probability (0.0–1.0) that a frame traverses the medium. 1.0 means
    /// a perfect cable.
    pub reliability: f64,
}

impl LinkConfig {
    /// Standard copper link defaults for the given line rate.
    pub fn ethernet(bandwidth_bps: u64) -> Self {
        LinkConfig {
            bandwidth_bps,
            latency: Duration::from_micros(2),
            interframe_gap_bits: 96,
            queue_capacity_bytes: 256 * 1024,
            reliability: 1.0,
        }
    }

    /// Serialization time of a frame of `bytes` on this link.
    pub fn serialization_time(&self, bytes: usize) -> Duration {
        let bits = (bytes as u64).saturating_mul(8).max(1);
        self.bit_time(bits)
    }

    /// Interframe gap time on this link.
    pub fn ifg_time(&self) -> Duration {
        self.bit_time(self.interframe_gap_bits)
    }
    fn bit_time(&self, bits: u64) -> Duration {
        let ns = (u128::from(bits) * 1_000_000_000).div_ceil(u128::from(self.bandwidth_bps.max(1)));
        Duration::from_nanos(ns.min(u64::MAX.into()) as u64)
    }
}

/// Why a frame could not be transmitted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DropReason {
    Incompatible,
    Oversize,
    /// The egress queue was full (congestion).
    QueueFull,
    /// The medium lost the frame (reliability < 1).
    MediaLoss,
    /// No link is attached to the port.
    NoLink,
}

/// Outcome of handing a frame to a link for transmission.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransmitOutcome {
    /// The frame was queued (and transmission may have started).
    Queued,
    /// The frame was dropped before reaching the medium.
    Dropped(DropReason),
}

/// One direction of a link: an egress queue plus carrier state.
#[derive(Clone, Debug)]
pub struct LinkDirection {
    pub(crate) queue: VecDeque<Frame>,
    pub(crate) attempts: u8,
    pub(crate) ready: std::time::Duration,
    pub(crate) queued_bytes: u64,
    /// Absolute virtual time until which the medium is occupied.
    pub(crate) busy_until: Option<std::time::Duration>,
}

impl LinkDirection {
    fn new() -> Self {
        LinkDirection {
            queue: VecDeque::new(),
            queued_bytes: 0,
            attempts: 0,
            ready: std::time::Duration::ZERO,
            busy_until: None,
        }
    }

    /// Frames waiting in the egress queue.
    pub fn queue_len(&self) -> usize {
        self.queue.len()
    }

    /// Bytes currently queued.
    pub fn queued_bytes(&self) -> u64 {
        self.queued_bytes
    }

    /// `true` while a frame occupies the medium.
    pub fn is_busy(&self) -> bool {
        self.busy_until.is_some()
    }
}

/// Forced Ethernet settings, with None meaning auto negotiation.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Ethernet {
    pub speed: Option<u64>,
    pub half: Option<bool>,
    pub mtu: Option<u16>,
}
impl Ethernet {
    pub fn config(self, lines: &mut Vec<String>, name: &str) {
        if self == Self::default() {
            return;
        }
        lines.push(format!("interface {name}"));
        if let Some(b) = self.speed {
            lines.push(format!(" speed {}", b / 1_000_000));
        }
        if let Some(h) = self.half {
            lines.push(format!(" duplex {}", if h { "half" } else { "full" }));
        }
        if let Some(m) = self.mtu {
            lines.push(format!(" mtu {m}"));
        }
        lines.push("exit".into());
    }
}
/// A point-to-point link between two ports.
#[derive(Clone, Debug)]
pub struct Link {
    /// Link id.
    pub id: LinkId,
    /// End A: (node, port).
    pub a: (u32, u16),
    /// End B: (node, port).
    pub b: (u32, u16),
    /// Configuration.
    pub config: LinkConfig,
    /// Effective bit rate, or zero when forced endpoint settings conflict.
    pub rate: u64,
    pub half: bool,
    pub(crate) repeater: Option<u8>,
    pub collisions: u64,
    pub excessive_drops: u64,
    pub late_drops: [u64; 2],
    pub(crate) arbitration: Option<std::time::Duration>,
    pub mtu: usize,
    /// Per-direction runtime state. Index 0 = A→B, 1 = B→A.
    pub directions: [LinkDirection; 2],
}

impl Link {
    /// Creates a link between two (node, port) pairs.
    pub fn new(id: LinkId, a: (u32, u16), b: (u32, u16), config: LinkConfig) -> Self {
        Link {
            id,
            a,
            b,
            rate: config.bandwidth_bps,
            half: false,
            repeater: None,
            collisions: 0,
            excessive_drops: 0,
            late_drops: [0; 2],
            arbitration: None,
            mtu: usize::MAX,
            config,
            directions: [LinkDirection::new(), LinkDirection::new()],
        }
    }

    /// The far end of `end` (0 = A, 1 = B).
    pub fn far_end(&self, end: u8) -> (u32, u16) {
        if end == 0 { self.b } else { self.a }
    }

    /// Index (0 or 1) of the end identified by (node, port), if attached.
    pub fn end_index(&self, node: u32, port: u16) -> Option<u8> {
        if self.a == (node, port) {
            Some(0)
        } else if self.b == (node, port) {
            Some(1)
        } else {
            None
        }
    }

    /// Port that transmits into direction `end`.
    pub fn tx_port(&self, end: u8) -> (u32, u16) {
        if end == 0 { self.a } else { self.b }
    }

    /// Port that receives from direction `end`.
    pub fn rx_port(&self, end: u8) -> (u32, u16) {
        self.far_end(end)
    }

    /// Human-readable description for logs, e.g. `link#3 (node0:1- node1:2)`.
    pub fn summary(&self) -> String {
        format!(
            "link#{} (node{}:{} - node{}:{})",
            self.id.0, self.a.0, self.a.1, self.b.0, self.b.1
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialization_time_scales_with_bandwidth() {
        assert_eq!(
            LinkConfig::ethernet(10_000_000_000).serialization_time(1500),
            Duration::from_nanos(1200)
        );
        assert_eq!(
            LinkConfig::ethernet(10_000_000_000).ifg_time(),
            Duration::from_nanos(10)
        );
        let fast = LinkConfig::ethernet(100_000_000); // 100 Mb/s
        let slow = LinkConfig::ethernet(10_000_000); // 10 Mb/s
        // 1500-byte frame: 120us at 100Mb/s, 1.2ms at 10Mb/s.
        assert_eq!(fast.serialization_time(1500), Duration::from_micros(120));
        assert_eq!(
            slow.serialization_time(1500),
            Duration::from_micros(1_200_000 / 1000)
        );
        // IFG: 96 bit times = 0.96us at 100Mb/s, 9.6us at 10Mb/s.
        assert_eq!(fast.ifg_time(), Duration::from_nanos(960));
        assert_eq!(slow.ifg_time(), Duration::from_nanos(9600));
    }

    #[test]
    fn far_end_and_end_index_agree() {
        let l = Link::new(LinkId(7), (1, 0), (2, 3), LinkConfig::ethernet(100_000_000));
        assert_eq!(l.end_index(1, 0), Some(0));
        assert_eq!(l.end_index(2, 3), Some(1));
        assert_eq!(l.end_index(3, 3), None);
        assert_eq!(l.far_end(0), (2, 3));
        assert_eq!(l.far_end(1), (1, 0));
    }
}
