//! Inspectable simulation event log.

use sund_core::{NodeId, SimTime};
use std::fmt;

/// What kind of thing happened.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogKind {
    /// A frame started transmission on a link.
    FrameTx,
    /// A frame was delivered (fully received) to a port.
    FrameRx,
    /// A frame was dropped or lost.
    FrameDrop,
    /// A switch learned or refreshed a MAC address.
    MacLearn,
    /// An ARP mapping was added or refreshed.
    ArpAdd,
    /// An ARP entry expired or was removed.
    ArpRemove,
    /// A routing change (connected, static, learned).
    RouteChange,
    /// An interface changed state.
    IfState,
    /// A device timer fired.
    Timer,
    /// Application-level information (e.g. ping progress).
    App,
    /// Generic informational message.
    Info,
}

impl LogKind {
    /// Short tag used in log rendering.
    pub const fn tag(self) -> &'static str {
        match self {
            LogKind::FrameTx => "TX",
            LogKind::FrameRx => "RX",
            LogKind::FrameDrop => "DROP",
            LogKind::MacLearn => "MAC",
            LogKind::ArpAdd => "ARP+",
            LogKind::ArpRemove => "ARP-",
            LogKind::RouteChange => "ROUTE",
            LogKind::IfState => "IF",
            LogKind::Timer => "TIMER",
            LogKind::App => "APP",
            LogKind::Info => "INFO",
        }
    }
}

/// One logged event.
#[derive(Clone, Debug)]
pub struct LogEntry {
    /// Destination, scheduled arrival and wire length for transmitted frames.
    pub flight: Option<((u32, u16), SimTime, usize)>,
    /// Virtual time of the event.
    pub time: SimTime,
    /// Event kind.
    pub kind: LogKind,
    /// Node involved, if any.
    pub node: Option<NodeId>,
    /// Port involved, if any.
    pub port: Option<u16>,
    /// Human-readable description.
    pub text: String,
}

impl fmt::Display for LogEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let node = self
            .node
            .map(|n| format!("node{}", n.0))
            .unwrap_or_default();
        let port = self.port.map(|p| format!(":{p}")).unwrap_or_default();
        write!(
            f,
            "[{:>12}] {:<5} {}{} {}",
            self.time.to_string(),
            self.kind.tag(),
            node,
            port,
            self.text
        )
    }
}

/// Ring-buffered event log.
#[derive(Clone, Debug)]
pub struct SimLog {
    entries: Vec<LogEntry>,
    head: usize,
    total: usize,
    capacity: usize,
}

impl SimLog {
    /// Creates a log holding up to `capacity` recent entries.
    pub fn new(capacity: usize) -> Self {
        SimLog {
            entries: Vec::new(),
            head: 0,
            total: 0,
            capacity: capacity.max(1),
        }
    }

    /// Appends an entry, dropping the oldest when full.
    pub fn push(&mut self, entry: LogEntry) {
        if self.entries.len() < self.capacity {
            self.entries.push(entry);
        } else {
            self.entries[self.head] = entry;
        }
        self.head = (self.head + 1) % self.capacity;
        self.total += 1;
    }

    /// Entries in chronological order (oldest first).
    pub fn entries(&self) -> impl Iterator<Item = &LogEntry> {
        let n = self.entries.len();
        let start = if n == self.capacity { self.head } else { 0 };
        (0..n).map(move |i| &self.entries[(start + i) % self.capacity])
    }

    /// Retained entries since an absolute sequence cursor, even after ring rollover.
    pub fn since(&self, cursor: usize) -> impl Iterator<Item = &LogEntry> {
        let count = self.total.saturating_sub(cursor).min(self.len());
        let start = self.head + self.capacity - count;
        (0..count).map(move |i| &self.entries[(start + i) % self.capacity])
    }

    /// The `n` most recent entries, chronological order.
    pub fn recent(&self, n: usize) -> Vec<&LogEntry> {
        self.since(self.total.saturating_sub(n)).collect()
    }

    /// Total number of entries ever logged (including evicted ones).
    pub fn total(&self) -> usize {
        self.total
    }

    /// Number of retained entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Clears the log.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.head = 0;
        self.total = 0;
    }
}

impl Default for SimLog {
    fn default() -> Self {
        Self::new(100_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(i: u32) -> LogEntry {
        LogEntry {
            flight: None,
            time: SimTime::from_micros(i as u64),
            kind: LogKind::Info,
            node: None,
            port: None,
            text: format!("e{i}"),
        }
    }

    #[test]
    fn ring_buffer_keeps_recent_in_order() {
        let mut log = SimLog::new(3);
        for i in 0..5 {
            log.push(entry(i));
        }
        assert_eq!(log.len(), 3);
        assert_eq!(log.total(), 5);
        let texts: Vec<&str> = log.entries().map(|e| e.text.as_str()).collect();
        assert_eq!(texts, ["e2", "e3", "e4"]);
    }

    #[test]
    fn absolute_cursor_survives_eviction() {
        let mut log = SimLog::new(3);
        for i in 0..9 { log.push(entry(i)); }
        assert_eq!(log.since(2).count(), 3);
        assert_eq!(log.since(8).next().unwrap().text, "e8");
        assert_eq!(log.since(9).count(), 0);
    }

    #[test]
    fn recent_returns_tail() {
        let mut log = SimLog::new(10);
        for i in 0..7 {
            log.push(entry(i));
        }
        let rec: Vec<&str> = log.recent(3).into_iter().map(|e| e.text.as_str()).collect();
        assert_eq!(rec, ["e4", "e5", "e6"]);
    }
}
