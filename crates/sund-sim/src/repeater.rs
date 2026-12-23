//! A single collision domain per unmanaged hub. No forwarding table or store-and-forward delay.
use super::*;

pub(super) fn backoff(
    link: &mut Link,
    i: usize,
    late: bool,
    now: Duration,
    rng: &mut DeterministicRandom,
) -> bool {
    let d = &mut link.directions[i];
    d.attempts += 1;
    let drop = late || d.attempts == 16;
    if drop {
        if late {
            link.late_drops[i] += 1
        } else {
            link.excessive_drops += 1
        }
        let frame = d.queue.pop_front().unwrap();
        d.queued_bytes -= frame.wire_len() as u64;
        d.attempts = 0;
    }
    let slots = rng.next_u64() % (1u64 << d.attempts.min(10));
    let bits = 32u128 + link.config.interframe_gap_bits as u128 + slots as u128 * 512;
    let ns = (bits * 1_000_000_000).div_ceil(link.rate as u128);
    d.ready = now.saturating_add(Duration::from_nanos(ns.min(u64::MAX as u128) as u64));
    drop
}
impl Network {
    fn spokes(&self, hub: u32) -> Vec<(usize, u8)> {
        (0..self.nodes[hub as usize].ports().len() as u16)
            .filter_map(|p| {
                let id = self.port_links.get(NodeId(hub), p)?;
                let idx = crate::link::locate(&self.links, id)?;
                let link = &self.links[idx];
                (link.rate != 0).then_some((idx, 1 - link.repeater?))
            })
            .collect()
    }

    pub(super) fn resolve_segment(&mut self, hub: u32, time: SimTime) {
        let spokes = self.spokes(hub);
        let now = time.as_duration();
        let busy = spokes
            .iter()
            .filter_map(|&(idx, end)| self.links[idx].directions[end as usize].busy_until)
            .max();
        let mut contenders = Vec::new();
        for &(idx, end) in &spokes {
            let link = &mut self.links[idx];
            let d = &mut link.directions[end as usize];
            if d.queue.is_empty() || d.is_busy() {
                continue;
            }
            link.arbitration = None;
            if let Some(until) = busy {
                d.ready = d.ready.max(until);
                sense(link, time, &mut self.scheduler);
            } else if d.ready < now {
                contenders.push((idx, end));
            } else {
                sense(link, time, &mut self.scheduler);
            }
        }
        if contenders.len() == 1 {
            let (idx, end) = contenders[0];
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
            return;
        }
        if contenders.is_empty() {
            return;
        }
        let mut drops = 0;
        // Snapshot carrier arrivals before backoff changes any ready times.
        let arrivals = contenders
            .iter()
            .map(|&(idx, end)| {
                let link = &self.links[idx];
                (
                    idx,
                    link.directions[end as usize]
                        .ready
                        .saturating_add(link.config.latency),
                )
            })
            .collect::<Vec<_>>();
        for &(idx, end) in &contenders {
            let other = arrivals
                .iter()
                .filter_map(|&(j, t)| (j != idx).then_some(t))
                .min()
                .unwrap();
            let link = &mut self.links[idx];
            link.collisions += 1;
            let detection = other.saturating_add(link.config.latency);
            let late = detection.saturating_sub(link.directions[end as usize].ready)
                > Duration::from_nanos(512_000_000_000u64.div_ceil(link.rate));
            drops += u64::from(backoff(
                link,
                end as usize,
                late,
                detection.max(now),
                &mut self.rng,
            ));
            sense(link, time, &mut self.scheduler);
        }
        self.stats.frames_dropped += drops;
        self.log.push(LogEntry {
            flight: None,
            time,
            kind: if drops > 0 {
                LogKind::FrameDrop
            } else {
                LogKind::Info
            },
            node: Some(NodeId(hub)),
            port: None,
            text: format!(
                "Hub collision, {} transmitters, {drops} drops",
                contenders.len()
            ),
        });
    }

    pub(super) fn repeat(&mut self, port: PortId, frame: &Frame) {
        let time = self.scheduler.now();
        for (idx, end) in self.spokes(port.node()) {
            let link = &self.links[idx];
            let src = link.rx_port(end);
            if src.1 == port.port() {
                continue;
            }
            let dst = link.tx_port(end);
            if frame.payload.len() > link.mtu
                || link.config.reliability < 1.0 && !self.rng.chance(link.config.reliability)
            {
                self.stats.frames_dropped += 1;
                continue;
            }
            let arrival = time.saturating_add(link.config.latency);
            self.scheduler.schedule_at(
                arrival,
                SimEvent::FrameArrived {
                    link: link.id.0,
                    port: PortId::new(dst.0, dst.1),
                    frame: frame.clone(),
                },
            );
            self.stats.frames_tx += 1;
            self.stats.bytes_tx += frame.wire_len() as u64;
            self.log.push(LogEntry {
                flight: Some((dst, arrival, frame.wire_len())),
                time,
                kind: LogKind::FrameTx,
                node: Some(NodeId(port.node())),
                port: Some(src.1),
                text: format!("Hub repeat {}", frame.summary()),
            });
        }
    }
}
