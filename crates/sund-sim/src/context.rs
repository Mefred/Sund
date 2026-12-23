//! The capability handle passed to devices while processing events.

use std::time::Duration;

use sund_core::{DeterministicRandom, EventHandle, NodeId, Scheduler, SimTime};

use crate::device::{DeviceTimerId, SimEvent};
use crate::link::{LinkId, TransmitOutcome};
use crate::log::{LogEntry, LogKind, SimLog};
use crate::network::PortLinkTable;
use crate::network::{RunStats, enqueue_and_start};
use sund_packet::Frame;

/// Mutable access to the simulation, scoped to one device during one
/// event. A `NetCtx` can schedule its own timers, transmit frames out of
/// its ports, and write to the log — nothing else.
pub struct NetCtx<'a> {
    mirror: Option<(u16, u16)>,
    node: NodeId,
    now: SimTime,
    links: &'a mut Vec<crate::link::Link>,
    port_links: &'a mut PortLinkTable,
    scheduler: &'a mut Scheduler<SimEvent>,
    log: &'a mut SimLog,
    rng: &'a mut DeterministicRandom,
    stats: &'a mut RunStats,
}

impl<'a> NetCtx<'a> {
    /// Creates a context (internal to the event loop).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        node: NodeId,
        now: SimTime,
        links: &'a mut Vec<crate::link::Link>,
        port_links: &'a mut PortLinkTable,
        scheduler: &'a mut Scheduler<SimEvent>,
        log: &'a mut SimLog,
        rng: &'a mut DeterministicRandom,
        stats: &'a mut RunStats,
    ) -> Self {
        NetCtx {
            mirror: None,
            node,
            now,
            links,
            port_links,
            scheduler,
            log,
            rng,
            stats,
        }
    }

    /// The node whose device is processing the event.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// Current virtual time.
    pub fn now(&self) -> SimTime {
        self.now
    }

    /// Schedules one of this device's timers.
    pub fn schedule_timer(&mut self, delay: Duration, timer: DeviceTimerId) -> EventHandle {
        self.scheduler.schedule_after(
            delay,
            SimEvent::Timer {
                node: self.node,
                timer,
            },
        )
    }

    /// Schedules one of this device's timers at an absolute time.
    pub fn schedule_timer_at(&mut self, at: SimTime, timer: DeviceTimerId) -> EventHandle {
        self.scheduler.schedule_at(
            at,
            SimEvent::Timer {
                node: self.node,
                timer,
            },
        )
    }

    /// Cancels a previously scheduled event (timer or other).
    pub fn cancel(&mut self, handle: EventHandle) -> bool {
        self.scheduler.cancel(handle)
    }

    /// Copy successfully queued frames to a second physical egress for this event.
    pub fn mirror_egress(&mut self, source: u16, destination: u16) {
        self.mirror = Some((source, destination));
    }
    /// Transmits `frame` out of this node's `port`.
    ///
    /// The frame is queued on the attached link; if the link direction is
    /// idle, transmission starts immediately. Returns the outcome so the
    /// device can react to drops.
    pub fn transmit(&mut self, port: u16, frame: Frame) -> TransmitOutcome {
        let copy = self
            .mirror
            .filter(|(src, _)| *src == port)
            .map(|(_, dst)| (dst, frame.clone()));
        let result = self.enqueue(port, frame);
        if matches!(result, TransmitOutcome::Queued)
            && let Some((dst, copy)) = copy
        {
            self.enqueue(dst, copy);
        }
        result
    }
    fn enqueue(&mut self, port: u16, frame: Frame) -> TransmitOutcome {
        enqueue_and_start(
            self.links,
            self.port_links,
            self.node,
            port,
            frame,
            self.now,
            self.scheduler,
            self.rng,
            self.log,
            self.stats,
        )
    }

    /// Writes a log entry attributed to this node.
    pub fn log(&mut self, kind: LogKind, port: impl Into<Option<u16>>, text: impl Into<String>) {
        self.log.push(LogEntry {
            flight: None,
            time: self.now,
            kind,
            node: Some(self.node),
            port: port.into(),
            text: text.into(),
        });
    }

    /// Writes a log entry attributed to another node (used sparingly by
    /// application-level reporting, e.g. ping results).
    pub fn log_at(&mut self, node: NodeId, kind: LogKind, text: impl Into<String>) {
        self.log.push(LogEntry {
            flight: None,
            time: self.now,
            kind,
            node: Some(node),
            port: None,
            text: text.into(),
        });
    }

    /// The simulation's deterministic random source.
    pub fn rng(&mut self) -> &mut DeterministicRandom {
        self.rng
    }

    /// The id of the link attached to one of this node's ports, if any.
    pub fn link_on_port(&self, port: u16) -> Option<LinkId> {
        let id = self.port_links.get(self.node, port)?;
        let idx = crate::link::locate(self.links, id)?;
        (self.links[idx].rate != 0).then_some(id)
    }

    /// Bandwidth of the link attached to `port` in bits per second.
    pub fn link_bandwidth(&self, port: u16) -> Option<u64> {
        self.link_on_port(port).map(|id| {
            crate::link::locate(self.links, id)
                .map(|i| &self.links[i])
                .map(|l| l.rate)
                .unwrap_or(0)
        })
    }
}
