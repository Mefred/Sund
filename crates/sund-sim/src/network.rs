//! The network: devices, links, and the deterministic event loop.

use std::any::Any;
use std::collections::HashMap;
use std::time::Duration;

use sund_core::{DeterministicRandom, EventHandle, NodeId, PortId, Scheduler, SimTime};
use sund_packet::Frame;

use crate::context::NetCtx;
use crate::device::{Device, PortState, SimEvent};
use crate::link::{DropReason, Link, LinkConfig, LinkId, TransmitOutcome};
use crate::log::{LogEntry, LogKind, SimLog};
use sund_core::scheduler::ScheduledEvent;

/// Maps a port to the link attached to it.
#[derive(Default, Debug, Clone)]
pub struct PortLinkTable(HashMap<u64, LinkId>);

impl PortLinkTable {
    /// Packs (node, port) into a map key.
    pub fn key(node: NodeId, port: u16) -> u64 {
        ((node.0 as u64) << 16) | port as u64
    }

    /// Packs a [`PortId`] into a map key.
    pub fn key_port(port: PortId) -> u64 {
        ((port.node() as u64) << 16) | port.port() as u64
    }

    fn attach(&mut self, node: u32, port: u16, link: LinkId) {
        self.0.insert(PortLinkTable::key(NodeId(node), port), link);
    }

    fn detach(&mut self, node: u32, port: u16) {
        self.0.remove(&PortLinkTable::key(NodeId(node), port));
    }

    /// Link attached to a port, if any.
    pub fn get(&self, node: NodeId, port: u16) -> Option<LinkId> {
        self.0.get(&PortLinkTable::key(node, port)).copied()
    }
}

/// Cumulative run statistics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunStats {
    /// Scheduler events processed.
    pub events_processed: u64,
    /// Frames queued for transmission.
    pub frames_tx: u64,
    /// Frames fully received by a device.
    pub frames_rx: u64,
    /// Frames dropped or lost.
    pub frames_dropped: u64,
    /// Bytes queued for transmission.
    pub bytes_tx: u64,
    /// Bytes received by devices.
    pub bytes_rx: u64,
}

impl RunStats {
    /// Delivery ratio in percent (transmitted vs. received), or `None`
    /// when nothing was transmitted.
    pub fn delivery_ratio_pct(&self) -> Option<f64> {
        if self.frames_tx == 0 {
            None
        } else {
            Some(self.frames_rx as f64 / self.frames_tx as f64 * 100.0)
        }
    }
}

/// A no-op device occupying a node slot while the real device handles an
/// event. Events are never scheduled against it.
#[derive(Debug)]
struct PlaceholderDevice(NodeId);

impl Device for PlaceholderDevice {
    fn node(&self) -> NodeId {
        self.0
    }
    fn name(&self) -> &str {
        "<placeholder>"
    }
    fn kind_name(&self) -> &'static str {
        "Placeholder"
    }
    fn ports(&self) -> &[crate::device::PortDesc] {
        &[]
    }
    fn port_state(&self, _port: u16) -> PortState {
        PortState::Down
    }
    fn handle_frame(&mut self, _ctx: &mut NetCtx, _port: u16, _frame: Frame) {}
    fn handle_timer(&mut self, _ctx: &mut NetCtx, _timer: crate::device::DeviceTimerId) {}
    fn clone_box(&self) -> Box<dyn Device> {
        Box::new(PlaceholderDevice(self.0))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn is_placeholder(&self) -> bool {
        true
    }
}

/// A complete, restorable state of the simulation (excluding the log).
pub struct Snapshot {
    names: HashMap<String, NodeId>,
    port_links: PortLinkTable,
    next_link_id: u32,
    now: SimTime,
    scheduler_events: Vec<ScheduledEvent<SimEvent>>,
    links: Vec<Link>,
    devices: Vec<Box<dyn Device>>,
    rng: DeterministicRandom,
    stats: RunStats,
}

impl Snapshot {
    /// Virtual time captured.
    pub fn time(&self) -> SimTime {
        self.now
    }
}

/// A simulated network: devices connected by point-to-point links,
/// driven by a deterministic discrete-event scheduler.
pub struct Network {
    nodes: Vec<Box<dyn Device>>,
    names: HashMap<String, NodeId>,
    links: Vec<Link>,
    port_links: PortLinkTable,
    scheduler: Scheduler<SimEvent>,
    log: SimLog,
    rng: DeterministicRandom,
    stats: RunStats,
    next_link_id: u32,
}

#[path = "repeater.rs"]
mod repeater;
impl Network {
    /// Creates an empty network.
    pub fn new() -> Self {
        Network {
            nodes: Vec::new(),
            names: HashMap::new(),
            links: Vec::new(),
            port_links: PortLinkTable::default(),
            scheduler: Scheduler::new(),
            log: SimLog::default(),
            rng: DeterministicRandom::new(0x53_55_4E_44),
            stats: RunStats::default(),
            next_link_id: 0,
        }
    }

    // ------------------------------------------------------------------
    // Construction
    // ------------------------------------------------------------------

    /// Adds a device. `make` receives the assigned [`NodeId`] and the
    /// canonical name so the device can bind its identity.
    ///
    /// # Errors
    /// Fails if `name` is already taken.
    pub fn add_node(
        &mut self,
        name: impl Into<String>,
        make: impl FnOnce(NodeId, String) -> Box<dyn Device>,
    ) -> sund_core::Result<NodeId> {
        let name = name.into();
        if self.names.contains_key(&name) {
            return Err(sund_core::CoreError::DuplicateName(name));
        }
        let id = NodeId(self.nodes.len() as u32);
        let device = make(id, name.clone());
        self.nodes.push(device);
        self.names.insert(name, id);
        Ok(id)
    }

    /// Connects two ports with a link.
    ///
    /// # Errors
    /// Fails if either node or port does not exist, or either port is
    /// already linked.
    pub fn connect(
        &mut self,
        a: (NodeId, u16),
        b: (NodeId, u16),
        config: LinkConfig,
    ) -> sund_core::Result<LinkId> {
        for (node, port) in [a, b] {
            let dev = self
                .nodes
                .get(node.0 as usize)
                .ok_or(sund_core::CoreError::UnknownNode(node.0))?;
            if port as usize >= dev.ports().len() {
                return Err(sund_core::CoreError::UnknownPort(node.0, port));
            }
            if self.port_links.get(node, port).is_some() {
                return Err(sund_core::CoreError::OutOfRange {
                    what: format!("port {} on node {}", port, node.0),
                    got: "already linked".to_string(),
                });
            }
        }
        use crate::device::PortType;
        let ta = self.nodes[a.0.0 as usize].ports()[a.1 as usize].port_type;
        let tb = self.nodes[b.0.0 as usize].ports()[b.1 as usize].port_type;
        let ha = self.nodes[a.0.0 as usize].is_repeater();
        let hb = self.nodes[b.0.0 as usize].is_repeater();
        if ha && hb
            || (ha || hb) && config.bandwidth_bps < 100_000_000
            || ta == PortType::Console
            || tb == PortType::Console
            || (ta == PortType::Serial) != (tb == PortType::Serial)
            || a == b
        {
            return Err(sund_core::CoreError::OutOfRange {
                what: "compatible distinct data ports".into(),
                got: format!("{ta:?} and {tb:?}"),
            });
        }
        let id = LinkId(self.next_link_id);
        self.next_link_id += 1;
        let mut link = Link::new(id, (a.0.0, a.1), (b.0.0, b.1), config);
        if ha || hb {
            link.repeater = Some(u8::from(hb));
        }
        self.links.push(link);
        let link_id = id;
        self.port_links.attach(a.0.0, a.1, link_id);
        self.port_links.attach(b.0.0, b.1, link_id);
        self.log.push(LogEntry {
            flight: None,
            time: self.scheduler.now(),
            kind: LogKind::Info,
            node: None,
            port: None,
            text: format!(
                "connected {}:{} <-> {}:{} (link #{}, {} bps)",
                a.0.0,
                a.1,
                b.0.0,
                b.1,
                id.0,
                self.links.last().unwrap().config.bandwidth_bps
            ),
        });
        self.nodes[a.0.0 as usize].cable_changed(a.1, true);
        self.nodes[b.0.0 as usize].cable_changed(b.1, true);
        self.renegotiate(a.0, a.1);
        self.bridge_change(a, b, true);
        Ok(id)
    }

    pub fn physical_link(&self, node: NodeId, port: u16) -> Option<&Link> {
        let id = self.link_on_port(node, port)?;
        self.links.get(crate::link::locate(&self.links, id)?)
    }
    pub fn renegotiate(&mut self, node: NodeId, port: u16) {
        let Some(id) = self.link_on_port(node, port) else {
            return;
        };
        let Some(idx) = crate::link::locate(&self.links, id) else {
            return;
        };
        let link = &mut self.links[idx];
        let settings = |(n, i): (u32, u16)| {
            let d = &self.nodes[n as usize];
            (d.ethernet(i), d.ports()[i as usize].default_bandwidth_bps)
        };
        let ((a, x), (b, y)) = (settings(link.a), settings(link.b));
        let max = x.min(y);
        let half = a.half.or(b.half).unwrap_or(false);
        let rate = a
            .speed
            .or(b.speed)
            .unwrap_or(if half { max.min(100_000_000) } else { max });
        let mismatch = matches!((a.speed,b.speed),(Some(a),Some(b)) if a!=b)
            || matches!((a.half,b.half),(Some(a),Some(b)) if a!=b);
        link.rate = if mismatch || rate > max || half && rate > 100_000_000 {
            0
        } else {
            rate.min(link.config.bandwidth_bps)
        };
        if link.rate == 0 {
            link.arbitration = None;
            for dir in &mut link.directions {
                self.stats.frames_dropped += dir.queue.len() as u64;
                dir.queue.clear();
                dir.attempts = 0;
                dir.queued_bytes = 0;
            }
        }
        // Release a deferred reverse queue immediately on a duplex upgrade.
        // Its peer's completion only drains that peer in full-duplex mode.
        if link.half
            && !half
            && link.rate > 0
            && link
                .directions
                .iter()
                .any(|d| !d.is_busy() && !d.queue.is_empty())
        {
            let now = self.scheduler.now();
            link.arbitration = Some(now.as_duration());
            self.scheduler
                .schedule_at(now, SimEvent::Carrier { link: id.0 });
        }
        link.half = half;
        link.mtu = a
            .mtu
            .into_iter()
            .chain(b.mtu)
            .min()
            .map_or(usize::MAX, usize::from);
    }

    /// Reinitialize both bridge endpoints after a carrier transition. Keep
    /// the cable present so the disabled peer cannot become an edge port.
    pub fn reset_bridge_link(&mut self, node: NodeId, port: u16) {
        let Some(id) = self.link_on_port(node, port) else {
            return;
        };
        let Some(index) = crate::link::locate(&self.links, id) else {
            return;
        };
        let link = &self.links[index];
        self.bridge_change(
            (NodeId(link.a.0), link.a.1),
            (NodeId(link.b.0), link.b.1),
            true,
        );
    }

    fn bridge_change(&mut self, a: (NodeId, u16), b: (NodeId, u16), connected: bool) {
        let participates = |n: NodeId| {
            self.nodes[n.0 as usize].is_bridge() || self.nodes[n.0 as usize].is_repeater()
        };
        if participates(a.0) && participates(b.0) {
            for (id, p) in [a, b] {
                self.with_device_ctx(id, |d, c| d.bridge_link(c, p, connected));
            }
        }
    }

    /// Removes the link attached to `port` on both ends, if any.
    ///
    /// Returns the removed link id.
    pub fn disconnect(&mut self, node: NodeId, port: u16) -> Option<LinkId> {
        let link_id = self.port_links.get(node, port)?;
        let idx = crate::link::locate(&self.links, link_id)?;
        let link = self.links.remove(idx);
        self.port_links.detach(link.a.0, link.a.1);
        self.port_links.detach(link.b.0, link.b.1);
        self.nodes[link.a.0 as usize].cable_changed(link.a.1, false);
        self.nodes[link.b.0 as usize].cable_changed(link.b.1, false);
        self.log.push(LogEntry {
            flight: None,
            time: self.scheduler.now(),
            kind: LogKind::Info,
            node: Some(node),
            port: Some(port),
            text: format!("disconnected {}", link.summary()),
        });
        self.bridge_change(
            (NodeId(link.a.0), link.a.1),
            (NodeId(link.b.0), link.b.1),
            false,
        );
        Some(link_id)
    }

    // ------------------------------------------------------------------
    // Inspection
    // ------------------------------------------------------------------

    /// Node id by unique name.
    pub fn node_by_name(&self, name: &str) -> Option<NodeId> {
        self.names.get(name).copied()
    }

    /// Renames a node, keeping the name map consistent. Fails if the new
    /// name is taken.
    pub fn rename_node(&mut self, node: NodeId, name: &str) -> sund_core::Result<()> {
        if let Some(existing) = self.names.get(name) {
            if *existing != node {
                return Err(sund_core::CoreError::DuplicateName(name.to_string()));
            }
            return Ok(());
        }
        if let Some(d) = self.nodes.get_mut(node.0 as usize) {
            // The device stores its own display name; the CLI sets it via
            // the device first, then calls this to sync the map.
            let old = self
                .names
                .iter()
                .find(|(_, v)| **v == node)
                .map(|(k, _)| k.clone());
            if let Some(old) = old {
                self.names.remove(&old);
            }
            self.names.insert(name.to_string(), node);
            let _ = d;
            Ok(())
        } else {
            Err(sund_core::CoreError::UnknownNode(node.0))
        }
    }

    /// The display name of a node.
    pub fn node_name(&self, node: NodeId) -> &str {
        self.nodes
            .get(node.0 as usize)
            .map(|d| d.name())
            .unwrap_or("<unknown>")
    }

    /// Device access.
    pub fn device(&self, node: NodeId) -> Option<&dyn Device> {
        self.nodes.get(node.0 as usize).map(|b| b.as_ref())
    }

    /// Mutable device access.
    pub fn device_mut(&mut self, node: NodeId) -> Option<&mut (dyn Device + '_)> {
        match self.nodes.get_mut(node.0 as usize) {
            Some(b) => Some(&mut **b as &mut (dyn Device + '_)),
            None => None,
        }
    }

    /// Typed device access.
    pub fn device_as<T: 'static>(&self, node: NodeId) -> Option<&T> {
        self.device(node)?.as_any().downcast_ref::<T>()
    }

    /// Typed mutable device access.
    pub fn device_as_mut<T: 'static>(&mut self, node: NodeId) -> Option<&mut T> {
        self.device_mut(node)?.as_any_mut().downcast_mut::<T>()
    }

    /// Iterates over (node id, device).
    pub fn devices(&self) -> impl Iterator<Item = (NodeId, &dyn Device)> {
        self.nodes
            .iter()
            .enumerate()
            .map(|(i, d)| (NodeId(i as u32), d.as_ref() as &dyn Device))
    }

    /// Number of nodes.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// All links.
    pub fn links(&self) -> &[Link] {
        &self.links
    }

    /// The link attached to a port.
    pub fn link_on_port(&self, node: NodeId, port: u16) -> Option<LinkId> {
        self.port_links.get(node, port)
    }

    /// The event log.
    pub fn log(&self) -> &SimLog {
        &self.log
    }

    /// Mutable event log access (for frontends that render it).
    pub fn log_mut(&mut self) -> &mut SimLog {
        &mut self.log
    }

    /// Cumulative statistics.
    pub fn stats(&self) -> &RunStats {
        &self.stats
    }

    /// Current virtual time.
    pub fn now(&self) -> SimTime {
        self.scheduler.now()
    }

    /// The time of the next pending event, if any.
    pub fn next_event_time(&self) -> Option<SimTime> {
        self.scheduler.next_time()
    }

    /// Number of pending events.
    pub fn pending_events(&self) -> usize {
        self.scheduler.len()
    }

    /// The deterministic random source (for scenario setup, not device use).
    pub fn rng_mut(&mut self) -> &mut DeterministicRandom {
        &mut self.rng
    }

    // ------------------------------------------------------------------
    // Driving the simulation
    // ------------------------------------------------------------------

    /// Processes exactly one event. Returns its virtual time, or `None`
    /// when no events are pending.
    pub fn step(&mut self) -> Option<SimTime> {
        let (time, event) = self.scheduler.pop()?;
        self.stats.events_processed += 1;
        match event {
            SimEvent::FrameArrived { link, port, frame } => {
                self.deliver_frame(LinkId(link), port, frame)
            }
            SimEvent::Carrier { link } => self.resolve_carrier(link, time),
            SimEvent::LinkTxDone { link, end } => self.on_link_tx_done(link, end, time),
            SimEvent::Timer { node, timer } => self.on_device_timer(node, timer),
        }
        Some(time)
    }

    /// Processes all events with time `<= deadline`.
    ///
    /// Returns the number of events processed. Use [`Network::run_for`]
    /// for relative deadlines.
    pub fn run_until(&mut self, deadline: SimTime) -> u64 {
        let before = self.stats.events_processed;
        while let Some(t) = self.scheduler.next_time() {
            if t > deadline {
                break;
            }
            self.step();
        }
        self.stats.events_processed - before
    }

    /// Advances the simulation by `duration` of virtual time.
    pub fn run_for(&mut self, duration: Duration) -> u64 {
        let deadline = self.scheduler.now().saturating_add(duration);
        self.run_until(deadline)
    }

    /// Wait for a specific operation even when periodic protocol tasks stay scheduled.
    pub fn run_until_done(&mut self, budget: usize, done: impl Fn(&Self) -> bool) -> bool {
        for _ in 0..budget {
            if done(self) {
                return true;
            }
            if self.step().is_none() {
                return false;
            }
        }
        done(self)
    }

    /// Process a virtual interval with a hard dispatch budget. False means
    /// that more work remains through the requested deadline.
    pub fn run_bounded(&mut self, duration: Duration, budget: usize) -> bool {
        let deadline = self.now().saturating_add(duration);
        for _ in 0..budget {
            if self.next_event_time().is_none_or(|t| t > deadline) {
                return true;
            }
            self.step();
        }
        self.next_event_time().is_none_or(|t| t > deadline)
    }

    /// Runs until the event queue is empty or `max_events` have been
    /// processed. Returns `true` when the simulation went quiescent.
    pub fn run_quiescent(&mut self, max_events: u64) -> bool {
        let mut processed = 0u64;
        while self.scheduler.next_time().is_some() {
            if processed >= max_events {
                return false;
            }
            self.step();
            processed += 1;
        }
        true
    }

    /// Schedules an arbitrary device timer from the outside (scenario
    /// scripts, CLI commands such as `ping`).
    pub fn schedule_device_timer(
        &mut self,
        node: NodeId,
        delay: Duration,
        timer: crate::device::DeviceTimerId,
    ) -> EventHandle {
        self.scheduler
            .schedule_after(delay, SimEvent::Timer { node, timer })
    }

    // ------------------------------------------------------------------
    // Snapshots
    // ------------------------------------------------------------------

    /// Independent execution branch with fresh log and identical wiring.
    pub fn fork(&self) -> Self {
        let mut fork = Self::new();
        fork.restore(self.snapshot());
        fork
    }

    /// Captures a full, restorable snapshot of the simulation.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            names: self.names.clone(),
            port_links: self.port_links.clone(),
            next_link_id: self.next_link_id,
            now: self.scheduler.now(),
            scheduler_events: self.scheduler.snapshot(),
            links: self.links.clone(),
            devices: self.nodes.iter().map(|d| d.clone_box()).collect(),
            rng: self.rng.clone(),
            stats: self.stats.clone(),
        }
    }

    /// Restores a snapshot captured by [`Network::snapshot`]. The log is
    /// preserved.
    pub fn restore(&mut self, snapshot: Snapshot) {
        self.scheduler
            .restore(snapshot.now, snapshot.scheduler_events);
        self.names = snapshot.names;
        self.port_links = snapshot.port_links;
        self.next_link_id = snapshot.next_link_id;
        self.links = snapshot.links;
        self.nodes = snapshot.devices;
        self.rng = snapshot.rng;
        self.stats = snapshot.stats;
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    fn deliver_frame(&mut self, link: LinkId, port: PortId, frame: Frame) {
        let node_idx = port.node() as usize;
        if node_idx >= self.nodes.len() {
            return;
        }
        // A frame must still have a link to arrive on (disconnect() may
        // have removed it after the arrival was scheduled).
        if self.port_links.get(NodeId(port.node()), port.port()) != Some(link) {
            self.stats.frames_dropped += 1;
            self.log.push(LogEntry {
                flight: None,
                time: self.scheduler.now(),
                kind: LogKind::FrameDrop,
                node: Some(NodeId(port.node())),
                port: Some(port.port()),
                text: format!("frame arrived after disconnect: {}", frame.summary()),
            });
            return;
        }

        // A BPDU queued just before shutdown must not restore a lost adjacency.
        if let Some(index) = crate::link::locate(&self.links, link) {
            let cable = &self.links[index];
            if let Some(end) = cable.end_index(port.node(), port.port()) {
                let (source, tx) = cable.far_end(end);
                if self.nodes[source as usize].port_state(tx) == PortState::AdminDown
                    || self.nodes[node_idx].port_state(port.port()) == PortState::AdminDown
                {
                    self.stats.frames_dropped += 1;
                    self.log.push(LogEntry {
                        flight: None,
                        time: self.scheduler.now(),
                        kind: LogKind::FrameDrop,
                        node: Some(NodeId(port.node())),
                        port: Some(port.port()),
                        text: "carrier down during delivery".into(),
                    });
                    return;
                }
            }
        }
        self.stats.frames_rx += 1;
        self.stats.bytes_rx += frame.wire_len() as u64;
        self.log.push(LogEntry {
            flight: None,
            time: self.scheduler.now(),
            kind: LogKind::FrameRx,
            node: Some(NodeId(port.node())),
            port: Some(port.port()),
            text: frame.summary(),
        });

        if self.nodes[node_idx].is_repeater() {
            self.repeat(port, &frame);
            return;
        }
        let port_num = port.port();
        self.with_device_ctx(NodeId(port.node()), |device, ctx| {
            device.handle_frame(ctx, port_num, frame);
        });
    }

    /// Runs `f` with exclusive access to the device at `node` and a
    /// context for the rest of the simulation. The device is temporarily
    /// swapped out of the node table so the two mutable borrows do not
    /// overlap.
    fn with_device_ctx(
        &mut self,
        node: NodeId,
        f: impl FnOnce(&mut (dyn Device + '_), &mut NetCtx),
    ) {
        let node_idx = node.0 as usize;
        if node_idx >= self.nodes.len() {
            return;
        }
        let mut device =
            std::mem::replace(&mut self.nodes[node_idx], Box::new(PlaceholderDevice(node)));
        let now = self.scheduler.now();
        {
            let mut ctx = NetCtx::new(
                node,
                now,
                &mut self.links,
                &mut self.port_links,
                &mut self.scheduler,
                &mut self.log,
                &mut self.rng,
                &mut self.stats,
            );
            f(device.as_mut(), &mut ctx);
        }
        self.nodes[node_idx] = device;
    }

    /// Lets a device act outside the event loop (scenario scripting,
    /// CLI commands such as `ping`, and tests): `f` gets the device and a
    /// context through which it can transmit, log, and schedule timers.
    /// Returns `f`'s value, or `None` if the node does not exist.
    pub fn act_on_device<R>(
        &mut self,
        node: NodeId,
        f: impl FnOnce(&mut (dyn Device + '_), &mut NetCtx) -> R,
    ) -> Option<R> {
        let mut result: Option<R> = None;
        self.with_device_ctx(node, |device, ctx| {
            result = Some(f(device, ctx));
        });
        result
    }

    /// Lets a device act outside the event loop (scenario scripting and
    /// tests): the device processes `frame` as if it had just arrived on
    /// `port`, and can transmit in response.
    pub fn handle_frame_at(&mut self, node: NodeId, port: u16, frame: Frame) {
        self.with_device_ctx(node, |device, ctx| {
            device.handle_frame(ctx, port, frame);
        });
    }

    /// Injects a frame into the fabric as if `node` transmitted it on
    /// `port`, bypassing the device (scenario scripting and tests).
    pub fn transmit_as(&mut self, node: NodeId, port: u16, frame: Frame) -> TransmitOutcome {
        let now = self.scheduler.now();
        enqueue_and_start(
            &mut self.links,
            &mut self.port_links,
            node,
            port,
            frame,
            now,
            &mut self.scheduler,
            &mut self.rng,
            &mut self.log,
            &mut self.stats,
        )
    }

    fn on_link_tx_done(&mut self, link: u32, end: u8, time: SimTime) {
        let Some(idx) = crate::link::locate(&self.links, LinkId(link)) else {
            return;
        };
        // This event is the completion of the current occupancy window;
        // each window schedules exactly one completion event.
        self.links[idx].directions[end as usize].busy_until = None;
        if self.links[idx].repeater.is_some() {
            self.links[idx].directions[end as usize].ready = time.as_duration();
        }
        if self.links[idx].half {
            sense(&mut self.links[idx], time, &mut self.scheduler);
            return;
        }
        if !self.links[idx].directions[end as usize].queue.is_empty() {
            start_tx(
                &mut self.links,
                idx,
                end,
                time,
                &mut self.scheduler,
                &mut self.rng,
                &mut self.log,
                &mut self.stats,
            );
        }
    }

    fn resolve_carrier(&mut self, id: u32, time: SimTime) {
        let Some(idx) = crate::link::locate(&self.links, LinkId(id)) else {
            return;
        };
        let link = &mut self.links[idx];
        let now = time.as_duration();
        // A new arrival can advance the deadline during another station's backoff.
        if link.arbitration != Some(now) {
            return;
        }
        link.arbitration = None;
        if link.rate == 0 {
            return;
        }
        if let Some(end) = link.repeater {
            let hub = link.tx_port(end).0;
            self.resolve_segment(hub, time);
            return;
        }
        let contenders = link
            .directions
            .each_ref()
            .map(|d| !d.is_busy() && !d.queue.is_empty() && (!link.half || d.ready < now));
        if link.half && contenders == [true, true] {
            link.collisions += 1;
            let mut excessive = 0;
            let mut late = 0;
            let delay = link.config.latency;
            let start = now.saturating_sub(delay);
            let starts = link.directions.each_ref().map(|d| d.ready.max(start));
            let slot = Duration::from_nanos(512_000_000_000u64.div_ceil(link.rate));
            for i in 0..2 {
                let detection = starts[1 - i].saturating_add(delay);
                let too_late = detection.saturating_sub(starts[i]) > slot;
                if repeater::backoff(link, i, too_late, detection.max(now), &mut self.rng) {
                    if too_late {
                        late += 1;
                    } else {
                        excessive += 1;
                    }
                }
            }
            let drops = late + excessive;
            self.stats.frames_dropped += drops;
            self.log.push(LogEntry {
                flight: None,
                time,
                kind: if drops > 0 {
                    LogKind::FrameDrop
                } else {
                    LogKind::Info
                },
                node: None,
                port: None,
                text: format!(
                    "Half-duplex collision on {}, backoff, {late} late and {excessive} excessive collision drops",
                    link.summary()
                ),
            });
            sense(link, time, &mut self.scheduler);
            return;
        }
        for (end, send) in contenders.into_iter().enumerate() {
            if send {
                start_tx(
                    &mut self.links,
                    idx,
                    end as u8,
                    time,
                    &mut self.scheduler,
                    &mut self.rng,
                    &mut self.log,
                    &mut self.stats,
                );
            }
        }
    }

    fn on_device_timer(&mut self, node: NodeId, timer: crate::device::DeviceTimerId) {
        self.with_device_ctx(node, |device, ctx| {
            device.handle_timer(ctx, timer);
        });
    }
}

impl Default for Network {
    fn default() -> Self {
        Self::new()
    }
}

/// Queues a frame on the link attached to (node, port) and starts
/// transmission if the direction is idle. Shared by `NetCtx::transmit`
/// and `Network::transmit_as`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn enqueue_and_start(
    links: &mut Vec<Link>,
    port_links: &mut PortLinkTable,
    node: NodeId,
    port: u16,
    frame: Frame,
    now: SimTime,
    scheduler: &mut Scheduler<SimEvent>,
    rng: &mut DeterministicRandom,
    log: &mut SimLog,
    stats: &mut RunStats,
) -> TransmitOutcome {
    let Some(link_id) = port_links.get(node, port) else {
        // Nothing is attached to this port: the frame never enters a
        // medium. This is normal for switch floods to empty ports, so it
        // is logged but not counted as a drop.
        log.push(LogEntry {
            flight: None,
            time: now,
            kind: LogKind::Info,
            node: Some(node),
            port: Some(port),
            text: format!("suppressed (no link on port): {}", frame.summary()),
        });
        return TransmitOutcome::Dropped(DropReason::NoLink);
    };
    let Some(link_idx) = crate::link::locate(links, link_id) else {
        return TransmitOutcome::Dropped(DropReason::NoLink);
    };
    let Some(end) = links[link_idx].end_index(node.0, port) else {
        return TransmitOutcome::Dropped(DropReason::NoLink);
    };

    let link = &links[link_idx];
    if link.repeater == Some(end) {
        return TransmitOutcome::Dropped(DropReason::Incompatible);
    }
    if link.rate == 0 || frame.payload.len() > link.mtu {
        let reason = if link.rate == 0 {
            DropReason::Incompatible
        } else {
            DropReason::Oversize
        };
        stats.frames_dropped += 1;
        log.push(LogEntry {
            flight: None,
            time: now,
            kind: LogKind::FrameDrop,
            node: Some(node),
            port: Some(port),
            text: format!(
                "Ethernet {reason:?} on link {} ({} payload bytes)",
                link_id.0,
                frame.payload.len()
            ),
        });
        return TransmitOutcome::Dropped(reason);
    }
    // Enforce the egress queue capacity (tail drop).
    let frame_bytes = frame.wire_len() as u64;
    let (capacity, queued, busy) = {
        let link = &links[link_idx];
        let dir = &link.directions[end as usize];
        (
            link.config.queue_capacity_bytes,
            dir.queued_bytes,
            dir.is_busy() || link.half && link.directions[1 - end as usize].is_busy(),
        )
    };
    if queued + frame_bytes > capacity {
        stats.frames_dropped += 1;
        let summary = links[link_idx].summary();
        log.push(LogEntry {
            flight: None,
            time: now,
            kind: LogKind::FrameDrop,
            node: Some(node),
            port: Some(port),
            text: format!(
                "queue full on {} ({} B queued + {} B > {} B capacity)",
                summary, queued, frame_bytes, capacity
            ),
        });
        return TransmitOutcome::Dropped(DropReason::QueueFull);
    }
    {
        let dir = &mut links[link_idx].directions[end as usize];
        if dir.queue.is_empty() {
            dir.ready = now.as_duration();
        }
        dir.queue.push_back(frame);
        dir.queued_bytes += frame_bytes;
    }

    // If the direction is idle, start transmission now.
    if links[link_idx].half {
        sense(&mut links[link_idx], now, scheduler);
    } else if !busy {
        start_tx(links, link_idx, end, now, scheduler, rng, log, stats);
    }
    TransmitOutcome::Queued
}

// Reserve a short carrier-sensing interval before committing a delivery.
// Use actual propagation so an overlength segment can exceed the slot time.
fn sense(link: &mut Link, time: SimTime, scheduler: &mut Scheduler<SimEvent>) {
    if link.rate == 0 || link.directions.iter().any(|d| d.is_busy()) {
        return;
    }
    let Some(first) = link
        .directions
        .iter()
        .filter(|d| !d.queue.is_empty())
        .map(|d| d.ready)
        .min()
    else {
        return;
    };
    let window = link
        .config
        .latency
        .saturating_mul(if link.repeater.is_some() { 2 } else { 1 })
        .max(Duration::from_nanos(1));
    let deadline = first.max(time.as_duration()).saturating_add(window);
    if link.arbitration.is_none_or(|old| deadline < old) {
        link.arbitration = Some(deadline);
        scheduler.schedule_at(
            SimTime::from_duration(deadline),
            SimEvent::Carrier { link: link.id.0 },
        );
    }
}

/// Begins transmission on a link direction if a frame is queued.
///
/// Pops the next frame, applies the media-loss model, computes
/// serialization and propagation times, schedules the arrival event at the
/// receiving port, and marks the direction busy until serialization plus
/// the interframe gap completes. All counters are incremented here exactly
/// once per frame leaving the queue.
pub(crate) fn start_tx(
    links: &mut Vec<Link>,
    link_idx: usize,
    end: u8,
    now: SimTime,
    scheduler: &mut Scheduler<SimEvent>,
    rng: &mut DeterministicRandom,
    log: &mut SimLog,
    stats: &mut RunStats,
) {
    let (frame, tx_port, rx_port, bandwidth, latency, ifg_bits, reliability, link_id) = {
        let link = &mut links[link_idx];
        let dir = &mut link.directions[end as usize];
        let Some(frame) = dir.queue.pop_front() else {
            dir.busy_until = None;
            return;
        };
        dir.attempts = 0;
        dir.queued_bytes = dir.queued_bytes.saturating_sub(frame.wire_len() as u64);
        (
            frame,
            link.tx_port(end),
            link.rx_port(end),
            link.rate,
            link.config.latency,
            link.config.interframe_gap_bits,
            link.config.reliability,
            link.id,
        )
    };

    let bytes = frame.wire_len();
    let occupied = if links[link_idx].half {
        bytes.max(64)
    } else {
        bytes
    };
    let ser = Duration::from_nanos(
        ((occupied as u128 * 8) * 1_000_000_000u128 / bandwidth.max(1) as u128) as u64,
    );
    let ifg_time = Duration::from_nanos(
        ((ifg_bits as u128 * 1_000_000_000u128) / bandwidth.max(1) as u128) as u64,
    );
    let busy = ser + ifg_time;
    // busy_until is an absolute virtual time.
    links[link_idx].directions[end as usize].busy_until =
        Some(now.saturating_add(busy).as_duration());

    let lost = reliability < 1.0 && !rng.chance(reliability);
    let mut summary = frame.summary();
    if frame.ethertype == sund_packet::ethernet::EtherType::Ipv4 {
        if let Ok(ip) = sund_packet::ipv4::Ipv4Packet::decode(&frame.payload) {
            use sund_packet::ipv4::Ipv4Protocol;
            summary.push_str(&format!(" {}", ip.summary()));
            match ip.protocol {
                Ipv4Protocol::Other(89) => {
                    if let Some(packet) = sund_packet::ospf::Packet::decode(&ip.payload) {
                        let action = match packet.message {
                            sund_packet::ospf::Message::Hello {
                                priority, dr, bdr, ..
                            } => {
                                format!("Hello priority {priority} DR {dr} BDR {bdr}")
                            }
                            sund_packet::ospf::Message::Description(d) => format!(
                                "Database Description seq {} flags {:03b} headers {}",
                                d.sequence,
                                d.flags,
                                d.headers.len()
                            ),
                            sund_packet::ospf::Message::Request(ids) => {
                                format!("LS Request {ids:?}")
                            }
                            sund_packet::ospf::Message::Ack(_) => "LS Ack".to_string(),
                            sund_packet::ospf::Message::Update(l) => {
                                if let Some(n) = l.network {
                                    format!(
                                        "LS Update Network-LSA {} attached {:?}",
                                        n.dr, n.attached
                                    )
                                } else {
                                    format!("LS Update {} seq {:08x}", l.origin, l.sequence)
                                }
                            }
                        };
                        summary.push_str(&format!(
                            " OSPF {action} router {} area {}",
                            packet.router, packet.area
                        ));
                    }
                }
                Ipv4Protocol::Icmp => {
                    if let Ok(icmp) = sund_packet::icmp::Icmpv4::decode(&ip.payload) {
                        summary.push_str(&format!(" {}", icmp.summary()));
                    }
                }
                Ipv4Protocol::Tcp if ip.fragment_offset == 0 => {
                    if let Ok(t) = sund_packet::tcp::TcpSegment::decode(&ip.payload) {
                        let flags = [(2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST"), (8, "PSH")]
                            .into_iter()
                            .filter(|(bit, _)| t.flags & bit != 0)
                            .map(|(_, name)| name)
                            .collect::<Vec<_>>()
                            .join(",");
                        summary.push_str(&format!(
                            " {} → {} [{flags}] seq {} ack {} win {} len {}",
                            t.src_port,
                            t.dst_port,
                            t.seq,
                            t.ack,
                            t.window,
                            t.payload.len()
                        ));
                    }
                }
                Ipv4Protocol::Udp => {
                    if let Ok(udp) = sund_packet::udp::UdpDatagram::decode(&ip.payload) {
                        let service = match (udp.src_port, udp.dst_port) {
                            (53, _) | (_, 53) => "DNS",
                            (67, 68) | (68, 67) | (67, 67) => "DHCP",
                            (520, 520) => "RIP",
                            _ => "",
                        };
                        summary
                            .push_str(&format!(" {service} {} → {}", udp.src_port, udp.dst_port));
                    }
                }
                _ => {}
            }
        }
    }
    if lost {
        stats.frames_dropped += 1;
        log.push(LogEntry {
            flight: None,
            time: now,
            kind: LogKind::FrameDrop,
            node: Some(NodeId(tx_port.0)),
            port: Some(tx_port.1),
            text: format!("media loss on link#{}: {}", link_id.0, summary),
        });
    } else {
        let arrival = now.saturating_add(ser).saturating_add(latency);
        scheduler.schedule_at(
            arrival,
            SimEvent::FrameArrived {
                link: link_id.0,
                port: PortId::new(rx_port.0, rx_port.1),
                frame,
            },
        );
        stats.frames_tx += 1;
        stats.bytes_tx += bytes as u64;
        log.push(LogEntry {
            flight: Some((rx_port, arrival, bytes)),
            time: now,
            kind: LogKind::FrameTx,
            node: Some(NodeId(tx_port.0)),
            port: Some(tx_port.1),
            text: format!(
                "{} -> node{}:{} ({} B, {} b/s link)",
                summary, rx_port.0, rx_port.1, bytes, bandwidth
            ),
        });
    }

    // Schedule the completion of medium occupancy so the next queued
    // frame can start (or the direction goes idle).
    scheduler.schedule_at(
        now.saturating_add(busy),
        SimEvent::LinkTxDone {
            link: link_id.0,
            end,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{DeviceTimerId, PortDesc, PortType};

    /// Minimal test device: records frames, can reply.
    #[derive(Debug)]
    struct Echo {
        node: NodeId,
        name: String,
        received: Vec<Frame>,
    }

    impl Device for Echo {
        fn node(&self) -> NodeId {
            self.node
        }
        fn name(&self) -> &str {
            &self.name
        }
        fn kind_name(&self) -> &'static str {
            "Echo"
        }
        fn ports(&self) -> &[PortDesc] {
            static PORTS: std::sync::OnceLock<Vec<PortDesc>> = std::sync::OnceLock::new();
            PORTS.get_or_init(|| {
                (0..2)
                    .map(|i| PortDesc {
                        name: format!("Ethernet0/{i}"),
                        default_bandwidth_bps: 100_000_000,
                        port_type: PortType::Ethernet,
                    })
                    .collect()
            })
        }
        fn port_state(&self, _port: u16) -> PortState {
            PortState::Up
        }
        fn handle_frame(&mut self, ctx: &mut NetCtx, _port: u16, frame: Frame) {
            self.received.push(frame.clone());
            ctx.log(LogKind::Info, None, format!("got {}", frame.payload.len()));
        }
        fn handle_timer(&mut self, _ctx: &mut NetCtx, _t: DeviceTimerId) {}
        fn clone_box(&self) -> Box<dyn Device> {
            Box::new(Echo {
                node: self.node,
                name: self.name.clone(),
                received: self.received.clone(),
            })
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    #[test]
    fn frame_traverses_link_with_realistic_timing() {
        let mut net = Network::new();
        let a = net
            .add_node("a", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        let b = net
            .add_node("b", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        net.connect((a, 0), (b, 0), LinkConfig::ethernet(100_000_000))
            .unwrap();

        // Transmit from a:0.
        let frame = Frame::new(
            sund_packet::MacAddr([1; 6]),
            sund_packet::MacAddr([2; 6]),
            sund_packet::EtherType::Ipv4,
            vec![0u8; 1500],
        );
        net.transmit_as(a, 0, frame);

        // Run to quiescence.
        assert!(net.run_quiescent(1000));
        // 1514 B on wire (1500 payload + 14 header) at 100 Mb/s = 121.12 us
        // serialization + 2 us latency.
        assert_eq!(net.now(), SimTime::from_nanos(123_120));
        let b_dev = net.device_as::<Echo>(b).unwrap();
        assert_eq!(b_dev.received.len(), 1);
        assert_eq!(net.stats().frames_tx, 1);
        assert_eq!(net.stats().frames_rx, 1);
    }

    #[test]
    fn collision_slot_boundary_is_per_transmitter() {
        for (delay, offset, late) in [(5120, 0, [0, 0]), (5121, 0, [1, 1]), (4000, 2000, [1, 0])] {
            let mut net = Network::new();
            let [a, b] = ["a", "b"].map(|n| {
                net.add_node(n, |node, name| {
                    Box::new(Echo {
                        node,
                        name,
                        received: vec![],
                    })
                })
                .unwrap()
            });
            let mut cfg = LinkConfig::ethernet(100_000_000);
            cfg.latency = Duration::from_nanos(delay);
            net.connect((a, 0), (b, 0), cfg).unwrap();
            net.links[0].half = true;
            let f = Frame::new(
                sund_packet::MacAddr([2; 6]),
                sund_packet::MacAddr([4; 6]),
                sund_packet::EtherType::Other(0x9000),
                vec![0; 1400],
            );
            net.transmit_as(a, 0, f.clone());
            net.schedule_device_timer(a, Duration::from_nanos(offset), DeviceTimerId::new(0, 0));
            net.step();
            net.transmit_as(b, 0, f);
            assert!(net.run_quiescent(200));
            assert_eq!(net.links[0].late_drops, late);
            assert_eq!(net.stats().frames_dropped, late.iter().sum::<u64>());
            assert_eq!(net.stats().frames_rx, 2 - net.stats().frames_dropped);
        }
    }

    #[test]
    fn duplicate_names_are_rejected() {
        let mut net = Network::new();
        net.add_node("x", |id, name| {
            Box::new(Echo {
                node: id,
                name,
                received: vec![],
            })
        })
        .unwrap();
        assert!(
            net.add_node("x", |id, name| Box::new(Echo {
                node: id,
                name,
                received: vec![]
            }))
            .is_err()
        );
    }

    #[test]
    fn double_connect_is_rejected() {
        let mut net = Network::new();
        let a = net
            .add_node("a", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        let b = net
            .add_node("b", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        net.connect((a, 0), (b, 0), LinkConfig::ethernet(100_000_000))
            .unwrap();
        assert!(
            net.connect((a, 0), (b, 1), LinkConfig::ethernet(100_000_000))
                .is_err()
        );
    }

    #[test]
    fn snapshot_restore_preserves_pending_work() {
        let mut net = Network::new();
        let a = net
            .add_node("a", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        let b = net
            .add_node("b", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        net.connect((a, 0), (b, 0), LinkConfig::ethernet(100_000_000))
            .unwrap();
        let frame = Frame::new(
            sund_packet::MacAddr([1; 6]),
            sund_packet::MacAddr([2; 6]),
            sund_packet::EtherType::Ipv4,
            vec![7u8; 100],
        );
        // Inject the frame into flight.
        net.transmit_as(a, 0, frame);

        // Snapshot mid-flight (before arrival).
        let snap = net.snapshot();
        assert!(net.next_event_time().is_some());

        // Run the original to completion.
        net.run_quiescent(100);
        assert_eq!(net.stats().frames_rx, 1);

        // Restore: the frame should still be in flight, then arrive again.
        net.restore(snap);
        assert_eq!(net.stats().frames_rx, 0);
        net.run_quiescent(100);
        assert_eq!(net.stats().frames_rx, 1);
    }

    #[test]
    fn disconnected_link_drops_in_flight_frames() {
        let mut net = Network::new();
        let a = net
            .add_node("a", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        let b = net
            .add_node("b", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        let link = net
            .connect((a, 0), (b, 0), LinkConfig::ethernet(100_000_000))
            .unwrap();
        let frame = Frame::new(
            sund_packet::MacAddr([1; 6]),
            sund_packet::MacAddr([2; 6]),
            sund_packet::EtherType::Ipv4,
            vec![7u8; 100],
        );
        net.transmit_as(a, 0, frame);
        net.disconnect(a, 0);
        assert_ne!(
            link,
            net.connect((a, 0), (b, 0), LinkConfig::ethernet(100_000_000))
                .unwrap()
        );
        net.run_quiescent(100);
        // Frame was transmitted but never delivered.
        assert_eq!(net.stats().frames_tx, 1);
        assert_eq!(net.stats().frames_rx, 0);
        assert_eq!(net.stats().frames_dropped, 1);
    }

    #[test]
    fn queued_frames_serialize_back_to_back() {
        // Two 100-byte frames back to back: the second must start only
        // after the first finishes occupying the medium (serialization +
        // IFG).
        let mut net = Network::new();
        let a = net
            .add_node("a", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        let b = net
            .add_node("b", |id, name| {
                Box::new(Echo {
                    node: id,
                    name,
                    received: vec![],
                })
            })
            .unwrap();
        net.connect((a, 0), (b, 0), LinkConfig::ethernet(100_000_000))
            .unwrap();
        let mk = |n: u8| {
            Frame::new(
                sund_packet::MacAddr([1; 6]),
                sund_packet::MacAddr([2; 6]),
                sund_packet::EtherType::Ipv4,
                vec![n; 100],
            )
        };
        net.transmit_as(a, 0, mk(1));
        net.transmit_as(a, 0, mk(2));
        net.run_quiescent(1000);
        let b_dev = net.device_as::<Echo>(b).unwrap();
        assert_eq!(b_dev.received.len(), 2);
        // Each frame is 114 B on wire = 9.12 us serialization at 100 Mb/s.
        // First arrives at 9.12+2 = 11.12 us. The second may start after
        // first serialization + 0.96 us IFG = 10.08 us, arriving at
        // 10.08 + 9.12 + 2 = 21.2 us.
        assert_eq!(net.now(), SimTime::from_nanos(21_200));
    }
}
