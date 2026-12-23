use super::*;
use std::time::Duration;

/// Expand wire time to a visible interval without changing virtual time.
pub fn display_duration(wire: Duration) -> Duration {
    wire.saturating_mul(25_000)
        .clamp(Duration::from_millis(140), Duration::from_millis(1500))
}

impl Studio {
    pub fn blocked(&self, id: NodeId, port: u16) -> bool {
        self.net
            .device_as::<sund_devices::Switch>(id)
            .is_some_and(|s| {
                let k = &s.kernel;
                let Some(i) = k.channels.logical(port) else {
                    return true;
                };
                if k.ports[i as usize].routed {
                    return false;
                }
                let mode = &k.ports[i as usize].mode;
                !k.vlans
                    .keys()
                    .any(|&v| mode.carries(v) && k.tree.allows(i, v, false))
            })
    }
    pub fn tree_label(&self, id: NodeId, port: u16) -> Option<String> {
        let k = &self.net.device_as::<sund_devices::Switch>(id)?.kernel;
        let physical = k.ports.get(port as usize)?;
        if physical.monitor {
            return Some("SPAN destination".into());
        }
        if physical.routed {
            return Some(k.channels.config.get(&port).map_or_else(
                || "Routed".into(),
                |(g, _)| {
                    format!(
                        "Routed Po{g} · {}",
                        if k.channels.logical(port).is_some() {
                            "bundled"
                        } else {
                            "suspended"
                        }
                    )
                },
            ));
        }
        if physical.storm.as_ref().is_some_and(|s| s.disabled) {
            return Some("Storm control · err-disabled".into());
        }
        if physical.bpdu_disabled.is_some() {
            return Some("STP err-disabled · BPDU Guard".into());
        }
        if physical.policy.filter {
            return Some("STP BPDU Filter".into());
        }
        if !k.tree.ports.contains_key(&port) && physical.policy.portfast {
            return Some("STP PortFast · edge".into());
        }
        let group = k.channels.config.get(&port).map(|(g, _)| format!("Po{g} "));
        let Some(i) = k.channels.logical(port) else {
            let &(g, mode) = k.channels.config.get(&port)?;
            let state = if k.channels.disabled.contains(&g) {
                "shutdown"
            } else {
                "suspended"
            };
            return Some(format!("Po{g} {} {state}", mode.protocol()));
        };
        let mut parts = vec![];
        for tree in std::iter::once(&k.tree).chain(k.tree.instances.values()) {
            if !k.tree.mst && tree.vlan != 0 && !k.ports[i as usize].mode.carries(tree.vlan) {
                continue;
            }
            let p = tree.ports.get(&i)?;
            let label = if k.tree.mst {
                format!("MST{}", tree.vlan)
            } else if tree.vlan == 0 {
                tree.mode().to_uppercase()
            } else {
                format!("VLAN {}", tree.vlan)
            };
            if let Some(reason) = p.inconsistent {
                parts.push(format!("{label} {} · Blocking", reason.name()));
                continue;
            }
            let label = if p.edge {
                format!("{label} PortFast")
            } else if p.boundary {
                format!("{label} boundary")
            } else {
                label
            };
            parts.push(format!(
                "{label} {:?} · {:?} · cost {}",
                p.role, p.state, p.cost
            ));
            if parts.len() == 4 {
                break;
            }
        }
        Some(format!(
            "{}{}",
            group.unwrap_or_default(),
            parts.join(" / ")
        ))
    }
    pub fn acl_label(&self, id: NodeId, port: u16) -> Option<String> {
        let filters = self.net.device_as::<Router>(id)?.stack.filters.as_ref()?;
        let mut labels = vec![];
        for dir in [
            sund_devices::acl::Direction::In,
            sund_devices::acl::Direction::Out,
        ] {
            if let Some(n) = filters.bindings.get(&(port, dir)) {
                let status = filters.lists.get(n).map_or_else(
                    || "undefined".to_string(),
                    |l| format!("{} rules", l.entries.len()),
                );
                labels.push(format!("ACL {n} {} · {status}", dir.name()));
            }
        }
        (!labels.is_empty()).then(|| labels.join(" / "))
    }
    fn device_view(&self, id: NodeId) -> Value {
        let n = &self.doc.nodes[id.0 as usize];
        let d = self.net.device(id).unwrap();
        let pc = self.net.device_as::<Pc>(id);
        let router = self.net.device_as::<Router>(id);
        let ports: Vec<_> = d
            .ports()
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let port = i as u16;
                let ip = pc
                    .and_then(|p| p.stack.interface(port))
                    .or_else(|| router.and_then(|r| r.stack.interface(port)))
                    .or_else(|| {
                        let k = &self.net.device_as::<sund_devices::Switch>(id)?.kernel;
                        let s = k.svis.as_ref()?;
                        s.stack.interface(*s.routed.get(&k.routed_key(port)?)?)
                    });
                let sw = self
                    .net
                    .device_as::<sund_devices::Switch>(id)
                    .and_then(|s| s.kernel.ports.get(i));
                let vlan = sw.map(|p| match &p.mode {
                    _ if p.routed => "Routed".into(),
                    sund_devices::PortMode::Access(v) if p.tunnel => format!("Tunnel VLAN {v}"),
                    sund_devices::PortMode::Access(v) if p.voice.is_some() => {
                        format!("Data {v} · voice {}", p.voice.unwrap())
                    }
                    sund_devices::PortMode::Access(v) => format!("Access VLAN {v}"),
                    sund_devices::PortMode::Trunk { native, allowed } => {
                        format!("Trunk · native {native} · {} allowed", allowed.len())
                    }
                });
                let security = sw.and_then(|p| p.security.as_ref()).map(|s| {
                    format!(
                        "Secure {}/{} · {} violations {}",
                        s.learned.len(),
                        s.maximum,
                        s.violations,
                        if s.disabled { "err-disabled" } else { "" }
                    )
                });
                json!({
                    "acl":self.acl_label(id,port),"vlan":vlan,"security":security,
                    "tree":self.tree_label(id,port),
                    "name": p.name, "up": d.port_state(port)==PortState::Up,
                    "busy": self.net.link_on_port(id,port).is_some(),
                    "ip": ip.and_then(|i|i.ip), "mask": ip.and_then(|i|i.mask),
                    "speed": p.default_bandwidth_bps/1_000_000
                })
            })
            .collect();
        let model = match n.model {
            Some(ModelSpec::Profile { id }) => sund_topology::catalog::by_id(id).map(|p| p.name),
            _ => None,
        };
        json!({
            "model":model,"name":n.name, "kind":n.kind, "pos":self.doc.positions[&n.name],
            "ports":ports, "gateway":pc.and_then(Pc::gateway), "dns":pc.and_then(|p|p.dns_server)
        })
    }

    fn endpoint(&self, (id, port): (u32, u16)) -> Value {
        let d = self.net.device(NodeId(id)).unwrap();
        json!({
            "node": self.doc.nodes[id as usize].name,
            "blocked":self.blocked(NodeId(id),port),
            "port": d.ports()[port as usize].name, "up":d.port_state(port)==PortState::Up
        })
    }

    pub fn view(&self, cursor: usize) -> Value {
        let nodes: Vec<_> = self
            .net
            .devices()
            .map(|(id, _)| self.device_view(id))
            .collect();
        let links:Vec<_> = self.net.links().iter().map(|l| {
            json!({"a":self.endpoint(l.a),"b":self.endpoint(l.b),"speed":l.config.bandwidth_bps/1_000_000})
        }).collect();
        let log = self.net.log();
        let start = cursor.max(log.total().saturating_sub(600));
        let events: Vec<_> = log
            .since(start)
            .map(|e| {
                let port = e
                    .node
                    .zip(e.port)
                    .and_then(|(n, p)| self.net.device(n)?.ports().get(p as usize));
                let flight = e.flight.map(|(dest, end, len)| {
                    let elapsed = end.duration_since(e.time);
                    json!({"to":self.endpoint(dest),"bytes":len,"ns":elapsed.as_nanos() as u64,
                    "display":display_duration(elapsed).as_millis() as u64})
                });
                json!({
                    "time":e.time.as_duration().as_nanos() as u64,"kind":e.kind.tag(),
                    "node":e.node.map(|n|&self.doc.nodes[n.0 as usize].name),
                    "port":port.map(|p|&p.name),"text":e.text,"flight":flight
                })
            })
            .collect();
        json!({
            "activity":self.doc.activity,"nodes":nodes,"links":links,"title":self.doc.name,"events":events,
            "cursor":log.total(),"pending":self.net.pending_events(),
            "processed":self.net.stats().events_processed,"time":self.net.now().to_string(),
            "undo":!self.undo.is_empty(),"redo":!self.redo.is_empty()
        })
    }
}
