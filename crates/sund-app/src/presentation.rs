use super::*;
use std::time::Duration;

/// Expand wire time to a visible interval without changing virtual time.
pub fn display_duration(wire: Duration) -> Duration {
    wire.saturating_mul(25_000)
        .clamp(Duration::from_millis(140), Duration::from_millis(1500))
}

impl Studio {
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
                    .or_else(|| router.and_then(|r| r.stack.interface(port)));
                json!({
                    "name": p.name, "up": d.port_state(port)==PortState::Up,
                    "busy": self.net.link_on_port(id,port).is_some(),
                    "ip": ip.and_then(|i|i.ip), "mask": ip.and_then(|i|i.mask),
                    "speed": p.default_bandwidth_bps/1_000_000
                })
            })
            .collect();
        json!({
            "name":n.name, "kind":n.kind, "pos":self.doc.positions[&n.name],
            "ports":ports, "gateway":pc.and_then(Pc::gateway), "dns":pc.and_then(|p|p.dns_server)
        })
    }

    fn endpoint(&self, (id, port): (u32, u16)) -> Value {
        let d = self.net.device(NodeId(id)).unwrap();
        json!({
            "node": self.doc.nodes[id as usize].name,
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
            "nodes":nodes,"links":links,"title":self.doc.name,"events":events,
            "cursor":log.total(),"pending":self.net.pending_events(),
            "processed":self.net.stats().events_processed,"time":self.net.now().to_string(),
            "undo":!self.undo.is_empty(),"redo":!self.redo.is_empty()
        })
    }
}
