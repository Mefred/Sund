//! IPv6 source fragmentation and destination reassembly. Routers never split packets.
use super::*;

pub const EXPIRE_PARTS: u16 = 29;
type Identity = (Ip, Ip, u32, u32);
#[derive(Clone, Debug, Default)]
pub(super) struct Queue(BTreeMap<Identity, Assembly>);

#[derive(Clone, Debug)]
struct Assembly {
    token: u32,
    next: u8,
    prefix_len: usize,
    first: Option<Packet>,
    parts: BTreeMap<usize, Vec<u8>>,
    end: Option<usize>,
    received: usize,
}
impl Assembly {
    fn insert(&mut self, p: Packet, start: usize, more: bool) -> Result<bool, ()> {
        let end = start + p.data.len() - 8;
        if self.next != p.data[0]
            || self.parts.len() >= 2048
            || self.end.is_some_and(|limit| !more || end >= limit)
            || (!more && self.parts.range(end..).next().is_some())
            || self
                .parts
                .range(..end)
                .next_back()
                .is_some_and(|(off, b)| off + b.len() > start)
        {
            return Err(());
        }
        self.received += end - start;
        self.parts.insert(start, p.data[8..].to_vec());
        if start == 0 {
            self.first = Some(p)
        }
        if !more {
            self.end = Some(end)
        }
        Ok(self.end == Some(self.received))
    }
}
impl V6 {
    pub(super) fn send_fragmentable(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        p: Packet,
        mtu: usize,
        zone: Option<u16>,
    ) {
        if p.wire_len() <= mtu {
            return self.send_on(s, c, p, zone);
        }
        if p.data.len() > 65535 {
            return;
        }
        let id = self.next_id();
        let size = (mtu - 48) & !7;
        for (index, part) in p.data.chunks(size).enumerate() {
            let offset = index * size;
            let more = offset + part.len() < p.data.len();
            let mut data = Vec::with_capacity(8 + part.len());
            data.extend([p.next, 0]);
            data.extend(((offset as u16) | u16::from(more)).to_be_bytes());
            data.extend(id.to_be_bytes());
            data.extend(part);
            self.send_on(
                s,
                c,
                Packet {
                    next: 44,
                    data,
                    ..p
                },
                zone,
            );
        }
    }
    pub(super) fn reassemble(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        i: u16,
        mut p: Packet,
        prefix_len: usize,
    ) -> Option<Packet> {
        if p.data.len() < 8 || p.src.is_unspecified() {
            return None;
        }
        let next = p.data[0];
        let field = u16::from_be_bytes([p.data[2], p.data[3]]);
        let start = usize::from(field & !7);
        let more = field & 1 != 0;
        let id = u32::from_be_bytes(p.data[4..8].try_into().unwrap());
        let key = (
            p.src,
            p.dst,
            id,
            endpoint_on(i, p.src, 0).scope_id() | endpoint_on(i, p.dst, 0).scope_id(),
        );
        let len = p.data.len() - 8;
        if next == 44
            || len == 0
            || (more && !len.is_multiple_of(8))
            || prefix_len + start + len > 65535
        {
            let ptr = if prefix_len + start + len > 65535 {
                42
            } else {
                4
            };
            self.error(s, c, &p, 4, 0, ptr);
            return None;
        }
        if start == 0 {
            let (protocol, offset) = match options(next, &p.data[8..], true) {
                Ok(header) => header,
                Err(None) => return None,
                Err(Some((code, ptr))) => {
                    if code == 2 {
                        self.error(s, c, &p, 4, 2, 48 + prefix_len as u32 + ptr as u32)
                    } else {
                        self.error(s, c, &p, 4, 3, 0)
                    }
                    return None;
                }
            };
            let min = match protocol {
                6 => {
                    if len >= offset + 20 {
                        (usize::from(p.data[20 + offset] >> 4) * 4).max(20)
                    } else {
                        20
                    }
                }
                17 | 58 => 8,
                _ => 0,
            };
            if len < offset + min {
                self.error(s, c, &p, 4, 3, 0);
                return None;
            }
            // Neighbor Discovery cannot legally use Fragment headers (RFC 6980).
            if protocol == 58 && (133..=137).contains(&p.data[8 + offset]) {
                return None;
            }
            if !more {
                // Atomic fragments do not interact with pending assemblies.
                p.next = next;
                p.data.drain(..8);
                return Some(p);
            }
        }
        if !self.parts.0.contains_key(&key) {
            if self.parts.0.len() >= 32 {
                c.log(LogKind::FrameDrop, None, "IPv6 reassembly limit");
                return None;
            }
            let token = self.next_id();
            c.schedule_timer(
                Duration::from_secs(60),
                DeviceTimerId::new(EXPIRE_PARTS, token),
            );
            self.parts.0.insert(
                key,
                Assembly {
                    token,
                    next,
                    prefix_len,
                    first: None,
                    parts: BTreeMap::new(),
                    end: None,
                    received: 0,
                },
            );
        }
        if self.parts.0.get(&key)?.prefix_len != prefix_len {
            self.parts.0.remove(&key);
            return None;
        }
        match self.parts.0.get_mut(&key)?.insert(p, start, more) {
            Err(()) => {
                self.parts.0.remove(&key);
                c.log(
                    LogKind::FrameDrop,
                    None,
                    "IPv6 overlapping or inconsistent fragments",
                );
                None
            }
            Ok(false) => None,
            Ok(true) => {
                let a = self.parts.0.remove(&key)?;
                let mut result = a.first?;
                result.next = next;
                result.data = Vec::with_capacity(a.received);
                for bytes in a.parts.into_values() {
                    result.data.extend(bytes)
                }
                Some(result)
            }
        }
    }
    pub(super) fn expire_parts(&mut self, s: &mut IpStack, c: &mut NetCtx, token: u32) {
        let Some((&key, _)) = self.parts.0.iter().find(|(_, a)| a.token == token) else {
            return;
        };
        if let Some(p) = self.parts.0.remove(&key).and_then(|a| a.first) {
            self.error(s, c, &p, 3, 1, 0);
        }
        c.log(LogKind::FrameDrop, None, "IPv6 reassembly timeout");
    }
}

// Walk Hop-by-Hop and Destination Options without interpreting opaque
// extension payloads as transport data. A fragmentable chain must fit in
// fragment zero, including the complete upper-layer header.
fn options(
    mut next: u8,
    data: &[u8],
    after_fragment: bool,
) -> Result<(u8, usize), Option<(u8, usize)>> {
    let mut pos = 0;
    for _ in 0..8 {
        if !matches!(next, 0 | 60) {
            if after_fragment && next == 44 {
                return Err(None);
            }
            return Ok((next, pos));
        }
        if next == 0 && (after_fragment || pos != 0) {
            return Err(None);
        }
        let Some(&units) = data.get(pos + 1) else {
            return Err(Some((0, pos)));
        };
        let end = pos + (usize::from(units) + 1) * 8;
        if end > data.len() {
            return Err(Some((0, pos + 1)));
        }
        let hop = next == 0;
        next = data[pos];
        pos += 2;
        while pos < end {
            let kind = data[pos];
            if kind == 0 {
                pos += 1;
                continue;
            }
            if pos + 1 >= end {
                return Err(Some((0, pos)));
            }
            let n = usize::from(data[pos + 1]) + 2;
            if pos + n > end {
                return Err(Some((0, pos + 1)));
            }
            // Packet::decode validated the length, uniqueness and alignment.
            if hop && kind == 194 && data.len() > 65535 {
                pos += n;
                continue;
            }
            match kind >> 6 {
                0 => pos += n,
                1 => return Err(None),
                _ => return Err(Some((2, pos))),
            }
        }
    }
    Err(None)
}

impl V6 {
    pub(super) fn local_payload(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        i: u16,
        mut p: Packet,
    ) -> Option<Packet> {
        let (next, skip) = match options(p.next, &p.data, false) {
            Ok(header) => header,
            Err(Some((code, ptr))) => {
                self.error(s, c, &p, 4, code, 40 + ptr as u32);
                return None;
            }
            Err(None) => return None,
        };
        p.next = next;
        p.data.drain(..skip);
        if next != 44 {
            return Some(p);
        }
        let mut packet = self.reassemble(s, c, i, p, skip)?;
        let (protocol, n) = options(packet.next, &packet.data, true).ok()?;
        packet.next = protocol;
        packet.data.drain(..n);
        Some(packet)
    }
}
