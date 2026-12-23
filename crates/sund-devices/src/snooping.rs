//! Ingress DHCPv4 trust policy and bounded transaction tracking.
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    time::Duration,
};
use sund_packet::{
    EtherType, Frame,
    dhcp::{DhcpMessage, MessageType, Op},
    ipv4::{Ipv4Packet, Ipv4Protocol},
    udp::UdpDatagram,
};

#[derive(Clone, Debug, Default)]
pub struct Snooping {
    pub guard: crate::inspection::Inspection,
    pub enabled: bool,
    pub vlans: BTreeSet<u16>,
    pub trusted: BTreeSet<u16>,
    pub drops: u64,
    pub(crate) pending: BTreeMap<(u16, [u8; 6]), (u32, u16, Duration)>,
    pub bindings: BTreeMap<(u16, [u8; 6]), (Ipv4Addr, u16, Duration)>,
}
impl Snooping {
    /// Both pending requests and leases are scoped to the attachment that
    /// authorized them. A late ACK must not revive a detached client.
    pub fn revalidate(&mut self, valid: impl Fn(u16, u16) -> bool) {
        self.pending.retain(|&(v, _), b| valid(v, b.1));
        self.bindings.retain(|&(v, _), b| valid(v, b.1));
    }
    pub fn remove_vlan(&mut self, v: u16) {
        self.bindings.retain(|(id, _), _| *id != v);
        self.pending.retain(|(id, _), _| *id != v);
    }
    pub fn clear(&mut self) {
        self.pending.clear();
        self.bindings.clear();
    }
    pub fn expire(&mut self, now: Duration) {
        self.pending.retain(|_, v| v.2 > now);
        self.bindings.retain(|_, v| v.2 > now);
    }
    pub fn inspect(
        &mut self,
        frame: &mut Frame,
        port: u16,
        vlan: u16,
        now: Duration,
    ) -> Result<(), &'static str> {
        if !self.enabled
            || !self.vlans.contains(&vlan)
            || frame.ethertype != EtherType::Ipv4
            || frame.payload.get(9) != Some(&17)
        {
            return Ok(());
        }
        let trusted = self.trusted.contains(&port);
        let mut ip = Ipv4Packet::decode(&frame.payload).map_err(|_| "invalid IP header")?;
        if ip.protocol != Ipv4Protocol::Udp || ip.fragment_offset != 0 {
            return Ok(());
        }
        let mut udp = UdpDatagram::decode(&ip.payload).map_err(|_| "invalid UDP")?;
        if !matches!(udp.dst_port, 67 | 68) {
            return Ok(());
        }
        if !udp.verify_checksum(ip.src.into(), ip.dst.into()) {
            return Err("invalid DHCP checksum");
        }
        if !trusted && (udp.src_port == 67 || udp.dst_port == 68) {
            return Err("server traffic on untrusted port");
        }
        self.guard.rate_limit(port, now)?;
        let mut msg = DhcpMessage::decode(&udp.payload).map_err(|_| "invalid DHCP")?;
        if msg.htype != 1 || msg.hlen != 6 {
            return Err("invalid Ethernet client address");
        }
        let key = (vlan, msg.client_mac());
        use sund_packet::dhcp::DhcpOption;
        let is_info = |o: &DhcpOption| matches!(o, DhcpOption::Unknown { code: 82, .. });
        let has_info = msg.options.iter().any(is_info);
        if has_info && !trusted {
            return Err("untrusted Option 82");
        }
        self.expire(now);
        if !trusted {
            if msg.op != Op::BootRequest
                || udp.src_port != 68
                || msg.client_mac() != frame.src.0
                || !msg.giaddr.is_unspecified()
            {
                return Err("invalid client identity");
            }
            if msg.message_type() == Some(MessageType::Request) {
                if self.pending.len() >= 4096 && !self.pending.contains_key(&key) {
                    return Err("transaction limit");
                }
                self.pending
                    .insert(key, (msg.xid, port, now + Duration::from_secs(30)));
            } else if msg.message_type() == Some(MessageType::Release)
                && self
                    .bindings
                    .get(&key)
                    .is_some_and(|b| b.1 == port && b.0 == msg.ciaddr)
            {
                self.pending.remove(&key);
                self.bindings.remove(&key);
            }
        } else if msg.op == Op::BootReply
            && udp.src_port == 67
            && let Some(&(xid, client, _)) = self.pending.get(&key)
            && xid == msg.xid
        {
            match msg.message_type() {
                Some(MessageType::Ack) => {
                    if let Some(seconds @ 1..) = msg.lease_time()
                        && !msg.yiaddr.is_unspecified()
                    {
                        if self.bindings.len() >= 4096 && !self.bindings.contains_key(&key) {
                            return Err("binding limit");
                        }
                        self.bindings.insert(
                            key,
                            (
                                msg.yiaddr,
                                client,
                                now + Duration::from_secs(seconds.into()),
                            ),
                        );
                    }
                    self.pending.remove(&key);
                }
                Some(MessageType::Nak) => {
                    self.pending.remove(&key);
                    self.bindings.remove(&key);
                }
                _ => {}
            }
        }
        if self.guard.option82 && (!trusted || has_info && udp.dst_port == 68) {
            msg.options
                .retain(|o| !matches!(o, DhcpOption::End | DhcpOption::Pad) && !is_info(o));
            if !trusted {
                let mut data = vec![1, 4];
                data.extend(vlan.to_be_bytes());
                data.extend(port.to_be_bytes());
                msg.options.push(DhcpOption::Unknown { code: 82, data });
            }
            udp.payload = msg.encode();
            ip.payload = udp.with_checksum(ip.src.into(), ip.dst.into()).encode();
            frame.payload = ip.encode();
            *self
                .guard
                .counters
                .entry(if trusted {
                    "Option 82 stripped"
                } else {
                    "Option 82 inserted"
                })
                .or_default() += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sund_packet::{MacAddr, dhcp::DhcpOption};
    #[test]
    fn bindings_require_matching_request_and_expire() {
        let mut policy = Snooping {
            enabled: true,
            ..Default::default()
        };
        policy.trusted.insert(2);
        policy.vlans.insert(10);
        let client = [2, 1, 2, 3, 4, 5];
        let server = Ipv4Addr::new(192, 0, 2, 1);
        let addr = Ipv4Addr::new(192, 0, 2, 2);
        let wire = |msg: DhcpMessage, src, port| {
            let udp = UdpDatagram::new(port, 135 - port, msg.encode());
            let ip = Ipv4Packet::new(server, Ipv4Addr::BROADCAST, Ipv4Protocol::Udp, udp.encode());
            Frame::new(
                MacAddr([255; 6]),
                MacAddr(src),
                EtherType::Ipv4,
                ip.encode(),
            )
        };
        let req = |mac| wire(DhcpMessage::request(99, client, addr, server), mac, 68);
        let ack = |xid| {
            wire(
                DhcpMessage::reply(Op::BootReply, MessageType::Ack, xid, client, addr, server)
                    .with_option(DhcpOption::LeaseTime(30)),
                [2; 6],
                67,
            )
        };
        let now = Duration::ZERO;
        assert!(policy.inspect(&mut req([3; 6]), 1, 10, now).is_err());
        policy.inspect(&mut req(client), 1, 10, now).unwrap();
        policy.inspect(&mut ack(98), 2, 10, now).unwrap();
        assert!(policy.bindings.is_empty());
        policy.inspect(&mut ack(99), 2, 10, now).unwrap();
        assert_eq!(policy.bindings[&(10, client)].0, addr);
        policy.expire(Duration::from_secs(30));
        assert!(policy.bindings.is_empty());
        policy.inspect(&mut req(client), 1, 10, now).unwrap();
        policy
            .inspect(&mut ack(99), 2, 10, Duration::from_secs(31))
            .unwrap();
        assert!(policy.bindings.is_empty());
    }
}
