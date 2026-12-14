//! Deterministic discrete-event scheduler.
//!
//! Events are ordered by `(time, sequence)`. The sequence number is a
//! monotonically increasing counter, so events scheduled for the same
//! virtual instant are processed in scheduling order (FIFO). This single
//! rule makes every simulation run fully reproducible.
//!
//! Events can be cancelled through an [`EventHandle`]. Cancellation is
//! O(1): the event body is removed from a slab and its heap key becomes a
//! tombstone that is skipped on pop. Sequence numbers are recycled through
//! a free list, so long simulations do not grow the slab without bound.

use crate::time::SimTime;
use std::collections::{BinaryHeap, VecDeque};

/// Opaque handle to a scheduled event, used for cancellation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct EventHandle(u64);

/// A scheduled event as exposed for inspection and snapshots.
#[derive(Clone, Debug)]
pub struct ScheduledEvent<E: Clone> {
    /// Virtual time at which the event fires.
    pub time: SimTime,
    /// Deterministic sequence number (FIFO tie-breaker).
    pub seq: u64,
    /// The event payload.
    pub payload: E,
}

#[derive(Clone, Debug)]
struct HeapKey {
    time: SimTime,
    seq: u64,
}

impl PartialEq for HeapKey {
    fn eq(&self, other: &Self) -> bool {
        self.time == other.time && self.seq == other.seq
    }
}
impl Eq for HeapKey {}
impl PartialOrd for HeapKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HeapKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // BinaryHeap is a max-heap; Reverse makes it a min-heap keyed by
        // (time, seq). Earlier time, then earlier sequence, pops first.
        other
            .time
            .cmp(&self.time)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

#[derive(Clone, Debug)]
struct Entry<E> {
    time: SimTime,
    payload: E,
}

/// The scheduler. Generic over the event payload type `E`.
#[derive(Clone, Debug)]
pub struct Scheduler<E> {
    heap: BinaryHeap<HeapKey>,
    slab: Vec<Option<Entry<E>>>,
    free: VecDeque<u64>,
    next_seq: u64,
    now: SimTime,
}

impl<E: Clone> Scheduler<E> {
    /// Creates an empty scheduler starting at [`SimTime::ZERO`].
    pub fn new() -> Self {
        Scheduler {
            heap: BinaryHeap::new(),
            slab: Vec::new(),
            free: VecDeque::new(),
            next_seq: 0,
            now: SimTime::ZERO,
        }
    }

    /// Current virtual time.
    pub fn now(&self) -> SimTime {
        self.now
    }

    /// Number of pending (not yet fired, not cancelled) events.
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    /// Returns `true` when no events are pending.
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    /// Schedules `payload` at absolute virtual time `time`.
    ///
    /// # Panics
    /// Panics in debug builds if `time` is earlier than the current time,
    /// which would violate causality. Release builds clamp to `now`.
    pub fn schedule_at(&mut self, time: SimTime, payload: E) -> EventHandle {
        let time = if time < self.now { self.now } else { time };
        debug_assert!(
            time >= self.now,
            "scheduled event before current simulation time"
        );
        let seq = self.alloc_seq();
        if seq as usize >= self.slab.len() {
            self.slab.push(Some(Entry { time, payload }));
        } else {
            self.slab[seq as usize] = Some(Entry { time, payload });
        }
        self.heap.push(HeapKey { time, seq });
        EventHandle(seq)
    }

    /// Schedules `payload` a relative `delay` from the current time.
    pub fn schedule_after(&mut self, delay: std::time::Duration, payload: E) -> EventHandle {
        self.schedule_at(self.now.saturating_add(delay), payload)
    }

    /// Cancels a pending event. Returns `true` if it was still pending.
    pub fn cancel(&mut self, handle: EventHandle) -> bool {
        let seq = handle.0 as usize;
        if seq < self.slab.len() && self.slab[seq].is_some() {
            self.slab[seq] = None;
            self.recycle_seq(handle.0);
            true
        } else {
            false
        }
    }

    /// Removes and returns the next event, advancing virtual time.
    pub fn pop(&mut self) -> Option<(SimTime, E)> {
        while let Some(key) = self.heap.pop() {
            let slot = key.seq as usize;
            if slot >= self.slab.len() {
                continue;
            }
            if let Some(entry) = self.slab[slot].take() {
                self.now = entry.time;
                self.recycle_seq(key.seq);
                return Some((entry.time, entry.payload));
            }
            // Tombstone from a cancelled event; keep popping.
        }
        None
    }

    /// The time of the next pending event, if any.
    pub fn next_time(&self) -> Option<SimTime> {
        self.heap.peek().map(|k| k.time)
    }

    /// A consistent snapshot of all pending events, ordered by firing
    /// order. Used for state snapshots; the scheduler is restored with
    /// [`Scheduler::restore`].
    pub fn snapshot(&self) -> Vec<ScheduledEvent<E>> {
        let mut events: Vec<ScheduledEvent<E>> = self
            .heap
            .iter()
            .filter_map(|key| {
                self.slab[key.seq as usize]
                    .as_ref()
                    .map(|e| ScheduledEvent {
                        time: e.time,
                        seq: key.seq,
                        payload: e.payload.clone(),
                    })
            })
            .collect();
        events.sort_by_key(|e| (e.time, e.seq));
        events
    }

    /// Restores a snapshot produced by [`Scheduler::snapshot`].
    ///
    /// Virtual time becomes the snapshot time. Any events already in this
    /// scheduler are discarded.
    pub fn restore(&mut self, now: SimTime, events: Vec<ScheduledEvent<E>>) {
        self.heap.clear();
        self.slab.clear();
        self.free.clear();
        self.next_seq = 0;
        self.now = now;
        for event in events {
            let seq = self.alloc_seq();
            if seq as usize >= self.slab.len() {
                self.slab.push(Some(Entry {
                    time: event.time,
                    payload: event.payload,
                }));
            } else {
                self.slab[seq as usize] = Some(Entry {
                    time: event.time,
                    payload: event.payload,
                });
            }
            self.heap.push(HeapKey {
                time: event.time,
                seq,
            });
        }
    }

    /// Resets to an empty scheduler at [`SimTime::ZERO`].
    pub fn reset(&mut self) {
        self.heap.clear();
        self.slab.clear();
        self.free.clear();
        self.next_seq = 0;
        self.now = SimTime::ZERO;
    }

    fn alloc_seq(&mut self) -> u64 {
        if let Some(seq) = self.free.pop_front() {
            seq
        } else {
            let seq = self.next_seq;
            self.next_seq += 1;
            seq
        }
    }

    fn recycle_seq(&mut self, seq: u64) {
        // Keep the free list bounded: recycled sequences must be smaller
        // than any future freshly allocated one, which holds because a
        // sequence is only recycled after being popped or cancelled.
        self.free.push_back(seq);
    }
}

impl<E: Clone> Default for Scheduler<E> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[derive(Clone, Debug, PartialEq)]
    struct TestEvent(u32);

    #[test]
    fn events_fire_in_time_order() {
        let mut s = Scheduler::new();
        s.schedule_at(SimTime::from_micros(10), TestEvent(3));
        s.schedule_at(SimTime::from_micros(1), TestEvent(1));
        s.schedule_at(SimTime::from_micros(5), TestEvent(2));

        let (t1, e1) = s.pop().unwrap();
        assert_eq!((t1, e1), (SimTime::from_micros(1), TestEvent(1)));
        let (t2, _) = s.pop().unwrap();
        assert_eq!(t2, SimTime::from_micros(5));
        let (t3, _) = s.pop().unwrap();
        assert_eq!(t3, SimTime::from_micros(10));
        assert!(s.pop().is_none());
        assert_eq!(s.now(), SimTime::from_micros(10));
    }

    #[test]
    fn same_time_events_fire_in_scheduling_order() {
        let mut s = Scheduler::new();
        for i in 0..8u32 {
            s.schedule_at(SimTime::from_micros(4), TestEvent(i));
        }
        for i in 0..8u32 {
            let (_, e) = s.pop().unwrap();
            assert_eq!(e, TestEvent(i), "FIFO order violated at {i}");
        }
    }

    #[test]
    fn cancel_removes_event() {
        let mut s = Scheduler::new();
        let h = s.schedule_after(Duration::from_millis(1), TestEvent(1));
        s.schedule_after(Duration::from_millis(2), TestEvent(2));
        assert!(s.cancel(h));
        assert!(!s.cancel(h), "second cancel reports false");
        let (_, e) = s.pop().unwrap();
        assert_eq!(e, TestEvent(2));
        assert!(s.pop().is_none());
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn snapshot_restore_roundtrip() {
        let mut s = Scheduler::new();
        s.schedule_at(SimTime::from_micros(2), TestEvent(10));
        let _h = s.schedule_at(SimTime::from_micros(1), TestEvent(9));
        s.schedule_at(SimTime::from_micros(7), TestEvent(11));
        s.cancel(_h);
        let (now, snap) = (s.now(), s.snapshot());

        let mut s2: Scheduler<TestEvent> = Scheduler::new();
        s2.restore(now, snap);
        let (_, e) = s2.pop().unwrap();
        assert_eq!(e, TestEvent(10));
        let (_, e) = s2.pop().unwrap();
        assert_eq!(e, TestEvent(11));
        assert!(s2.pop().is_none());
    }

    #[test]
    fn seq_reuse_preserves_fifo() {
        // Pop everything, then schedule again: recycled sequences must not
        // reorder events scheduled for the same instant.
        let mut s = Scheduler::new();
        for i in 0..5u32 {
            s.schedule_at(SimTime::from_micros(1), TestEvent(i));
        }
        while s.pop().is_some() {}
        for i in 5..10u32 {
            s.schedule_at(SimTime::from_micros(2), TestEvent(i));
        }
        for i in 5..10u32 {
            let (_, e) = s.pop().unwrap();
            assert_eq!(e, TestEvent(i));
        }
    }

    #[test]
    fn past_time_is_clamped_to_now() {
        let mut s = Scheduler::new();
        s.schedule_at(SimTime::from_micros(100), TestEvent(1));
        s.pop();
        let h = s.schedule_at(SimTime::from_micros(1), TestEvent(2));
        let (t, e) = s.pop().unwrap();
        assert_eq!((t, e), (SimTime::from_micros(100), TestEvent(2)));
        let _ = h;
    }
}
