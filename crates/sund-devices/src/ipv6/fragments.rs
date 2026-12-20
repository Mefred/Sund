//! IPv6 source fragmentation and destination reassembly. Routers never split packets.
use super::*;

pub const EXPIRE_PARTS: u16 = 29;
type Identity = (Ip, Ip, u32);
#[derive(Clone, Debug, Default)]
pub(super) struct Queue(BTreeMap<Identity, Assembly>);

#[derive(Clone, Debug)]
struct Assembly {
    token: u32,
    next: u8,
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
        mtu: u16,
    ) {
        if p.data.len() + 40 <= mtu as usize {
            return self.send(s, c, p);
        }
        let id = self.next_id();
        let size = (mtu as usize - 48) & !7;
        for (index, part) in p.data.chunks(size).enumerate() {
            let offset = index * size;
            let more = offset + part.len() < p.data.len();
            let mut data = Vec::with_capacity(8 + part.len());
            data.extend([p.next, 0]);
            data.extend(((offset as u16) | u16::from(more)).to_be_bytes());
            data.extend(id.to_be_bytes());
            data.extend(part);
            self.send(
                s,
                c,
                Packet {
                    next: 44,
                    data,
                    ..p
                },
            );
        }
    }
    pub(super) fn reassemble(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        mut p: Packet,
    ) -> Option<Packet> {
        if p.data.len() < 8 || p.src.is_unspecified() {
            return None;
        }
        let next = p.data[0];
        let field = u16::from_be_bytes([p.data[2], p.data[3]]);
        let start = usize::from(field & !7);
        let more = field & 1 != 0;
        let id = u32::from_be_bytes(p.data[4..8].try_into().unwrap());
        let key = (p.src, p.dst, id);
        let len = p.data.len() - 8;
        if next == 44 || len == 0 || (more && !len.is_multiple_of(8)) || start + len > 65535 {
            let ptr = if start + len > 65535 { 42 } else { 4 };
            self.error(s, c, &p, 4, 0, ptr);
            return None;
        }
        if start == 0 {
            let min = match next {
                6 => {
                    if len >= 20 {
                        usize::from(p.data[20] >> 4) * 4
                    } else {
                        20
                    }
                }
                17 | 58 => 8,
                _ => 0,
            };
            if len < min {
                self.error(s, c, &p, 4, 3, 0);
                return None;
            }
            // Neighbor Discovery cannot legally use Fragment headers (RFC 6980).
            if next == 58 && (133..=137).contains(&p.data[8]) {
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
                    first: None,
                    parts: BTreeMap::new(),
                    end: None,
                    received: 0,
                },
            );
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
