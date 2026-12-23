//! Multiple spanning tree. The configuration digest covers every VLAN,
//! including the reserved entries at 0 and 4095. Only region edits recompute it.
use super::*;
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;

const KEY: [u8; 16] = [
    0x13, 0xac, 0x06, 0xa6, 0x2e, 0x47, 0xfd, 0x51, 0xf9, 0x5d, 0x2b, 0xa2, 0x43, 0xcd, 0x03, 0x46,
];
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub name: String,
    pub revision: u16,
    pub map: BTreeMap<u16, u16>,
    digest: [u8; 16],
}
impl Default for Region {
    fn default() -> Self {
        let mut r = Self {
            name: String::new(),
            revision: 0,
            map: BTreeMap::new(),
            digest: [0; 16],
        };
        r.compute();
        r
    }
}
impl Region {
    fn compute(&mut self) {
        let mut table = [0u8; 8192];
        for (&v, &i) in &self.map {
            let j = 2 * v as usize;
            table[j..j + 2].copy_from_slice(&i.to_be_bytes());
        }
        let mut h = Hmac::<Md5>::new_from_slice(&KEY).unwrap();
        h.update(&table);
        self.digest = h.finalize().into_bytes().into();
    }
    pub fn digest(&self) -> String {
        format!("{:032x}", u128::from_be_bytes(self.digest))
    }
    fn identifier(&self) -> [u8; 51] {
        let mut id = [0; 51];
        id[1..1 + self.name.len()].copy_from_slice(self.name.as_bytes());
        id[33..35].copy_from_slice(&self.revision.to_be_bytes());
        id[35..].copy_from_slice(&self.digest);
        id
    }
    pub fn groups(&self) -> BTreeMap<u16, Vec<u16>> {
        let mut result = BTreeMap::<u16, Vec<u16>>::new();
        for (&v, &i) in &self.map {
            result.entry(i).or_default().push(v);
        }
        result
    }
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![];
        if !self.name.is_empty() {
            lines.push(format!("name {}", self.name));
        }
        if self.revision != 0 {
            lines.push(format!("revision {}", self.revision));
        }
        for (i, vlans) in self.groups() {
            let mut ranges = vec![];
            let mut iter = vlans.into_iter().peekable();
            while let Some(start) = iter.next() {
                let mut end = start;
                while iter.next_if_eq(&(end + 1)).is_some() {
                    end += 1;
                }
                ranges.push(if end == start {
                    start.to_string()
                } else {
                    format!("{start}-{end}")
                });
            }
            lines.push(format!("instance {i} vlan {}", ranges.join(",")));
        }
        lines
    }
}
impl Tree {
    pub fn region(&self) -> Option<&Region> {
        self.region.as_deref()
    }
    pub fn configure_region(&mut self, mut r: Region) -> Result<(), &'static str> {
        if r.name.len() > 32 || r.name.chars().any(char::is_whitespace) {
            return Err("Expected a region name of at most 32 bytes");
        }
        if r.map
            .iter()
            .any(|(v, i)| !(1..=4094).contains(v) || !(1..=4094).contains(i))
            || r.groups().len() > 64
        {
            return Err("Expected at most 64 instances, IDs and VLANs 1-4094");
        }
        r.compute();
        if self.region() == Some(&r) {
            return Ok(());
        }
        self.region = Some(Box::new(r));
        if self.mst {
            self.restart_region();
        }
        Ok(())
    }
    fn restart_region(&mut self) {
        self.instances.clear();
        for p in self.ports.values_mut() {
            *p = Segment {
                automatic_cost: p.automatic_cost,
                cost: p.cost,
                ..Default::default()
            };
        }
        self.root = None;
        self.hello = Duration::ZERO;
        self.notify = true;
        self.awaiting_ack = false;
    }
    pub fn enable_mst(&mut self) {
        if self.mst {
            return;
        }
        self.region.get_or_insert_with(Default::default);
        self.mst = true;
        self.rapid = true;
        self.vlan = 0;
        self.restart_region();
    }
    pub fn mapping(&self, vlan: u16) -> u16 {
        if self.mst {
            self.region()
                .and_then(|r| r.map.get(&vlan))
                .copied()
                .unwrap_or(0)
        } else if self.vlan == 0 {
            0
        } else {
            vlan
        }
    }
    pub(super) fn elect_instances(
        &mut self,
        ctx: &mut NetCtx,
        ports: &[SwitchPort],
        channels: &crate::lacp::Channels,
    ) -> bool {
        let mut changed = false;
        if self.instances.is_empty() {
            for &i in self.region.as_ref().unwrap().map.values() {
                self.instances.entry(i).or_insert_with(|| Tree {
                    rapid: true,
                    msti: true,
                    vlan: i,
                    ..Default::default()
                });
            }
        }
        for (&i, t) in &mut self.instances {
            t.priority = self.mst_priorities.get(&i).copied().unwrap_or(32768);
            for (&j, p) in &self.ports {
                let member = t.ports.entry(j).or_insert_with(|| Segment {
                    automatic_cost: p.automatic_cost,
                    ..Default::default()
                });
                if p.boundary {
                    member.peer = None;
                }
            }
            changed |= t.elect(ctx, ports, channels);
            if t.notify || t.announce || t.transmit_change {
                self.hello = Duration::ZERO;
            }
        }
        changed
    }
    pub(super) fn extend_mst(&self, mut f: Frame, i: u16) -> Frame {
        let b = &mut f.payload;
        let bridge = u64::from_be_bytes(b[20..28].try_into().unwrap());
        b[5] = 3;
        b[20..28].copy_from_slice(&self.regional.to_be_bytes());
        b.extend((64 + 16 * self.instances.len() as u16).to_be_bytes());
        b.extend(self.region().unwrap().identifier());
        b.extend(self.internal.to_be_bytes());
        b.extend(bridge.to_be_bytes());
        b.push(self.hops);
        for (&id, t) in &self.instances {
            let p = &t.ports[&i];
            let priority = self.mst_priorities.get(&id).copied().unwrap_or(32768);
            b.push(p.tx_flags);
            b.extend(t.root.unwrap().to_be_bytes());
            b.extend(t.cost.to_be_bytes());
            b.extend([(priority >> 8) as u8, 0x80, t.hops]);
        }
        f.ethertype = EtherType::Other(b.len() as u16);
        f
    }
    pub(super) fn mst_receive(&mut self, ctx: &mut NetCtx, i: u16, frame: Frame) -> bool {
        let b = &frame.payload;
        if b.len() < 105
            || b[0..7] != [66, 66, 3, 0, 0, 3, 2]
            || b[38] != 0
            || b[41] != 0
            || !frame.vlans.is_empty()
            || frame.ethertype != EtherType::Other(b.len() as u16)
        {
            return false;
        }
        let length = u16::from_be_bytes([b[39], b[40]]) as usize;
        if length + 41 != b.len() || length > 64 + 16 * 64 || !(length - 64).is_multiple_of(16) {
            return false;
        }
        let internal = self.mst && self.region().unwrap().identifier() == b[41..92];
        let mut prev = 0;
        for record in b[105..].as_chunks::<16>().0 {
            let id = u16::from_be_bytes([record[1], record[2]]) & 4095;
            if id <= prev || id > 4094 {
                return false;
            }
            prev = id;
        }
        let mut common = Frame::new(GROUP, frame.src, EtherType::Other(39), b[..39].to_vec());
        common.payload[5] = 2;
        common.ethertype = EtherType::Other(39);
        if Vector::parse(&common).is_none() {
            return false;
        }
        let mut flush = false;
        if internal {
            if b[104] <= 1 {
                return false;
            }
            let address = u64::from_be_bytes(b[96..104].try_into().unwrap()) & 0xffff_ffff_ffff;
            for r in b[105..].as_chunks::<16>().0 {
                let id = u16::from_be_bytes([r[1], r[2]]) & 4095;
                let Some(t) = self.instances.get_mut(&id) else {
                    continue;
                };
                if r[15] <= 1 {
                    continue;
                }
                let v = Vector {
                    root: u64::from_be_bytes(r[1..9].try_into().unwrap()),
                    cost: u32::from_be_bytes(r[9..13].try_into().unwrap()),
                    regional: 0,
                    internal: 0,
                    bridge: address | ((id as u64) << 48) | (((r[13] & 240) as u64) << 56),
                    port: (u16::from(r[14] & 240) << 8)
                        | (u16::from_be_bytes([b[28], b[29]]) & 4095),
                };
                let mut bpdu = v.frame(frame.src, 0);
                bpdu.ethertype = EtherType::Other(39);
                bpdu.payload[5..8].copy_from_slice(&[2, 2, r[0]]);
                bpdu.payload.push(0);
                flush |= t.receive(ctx, i, &bpdu);
                if let Some(port) = t.ports.get_mut(&i) {
                    port.hops = r[15];
                }
            }
        }
        let Some(p) = self.ports.get_mut(&i) else {
            return false;
        };
        if self.mst && p.boundary == internal {
            p.state = State::Blocking;
            p.agreed = false;
            p.role = Role::Disabled;
            self.notify = true;
        }
        p.boundary = (self.mst && !internal) || self.vlan == 1;
        flush |= self.receive(ctx, i, &common);
        if internal {
            let p = self.ports.get_mut(&i).unwrap();
            p.hops = b[104];
            if let Some((v, ..)) = &mut p.peer {
                v.regional = v.bridge;
                v.bridge = u64::from_be_bytes(b[96..104].try_into().unwrap());
                v.internal = u32::from_be_bytes(b[92..96].try_into().unwrap());
            }
        }
        flush
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_digest() {
        assert_eq!(
            Region::default().digest(),
            "ac36177f50283cd4b83821d8ab26de62"
        );
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires TShark"]
fn tshark_decodes_switch_control_frames() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let src = MacAddr([2, 0, 0, 0, 0, 1]);
    let bridge = 0x8000020000000001;
    let mut tree = Tree::default();
    let mut region = Region {
        name: "Ocean".into(),
        revision: 7,
        ..Default::default()
    };
    region.map.insert(25, 3);
    tree.configure_region(region).unwrap();
    tree.regional = bridge;
    let mut instance = Tree {
        root: Some(bridge | (3 << 48)),
        ..Default::default()
    };
    instance.ports.insert(0, Segment::default());
    tree.instances.insert(3, instance);
    let mut bpdu = Vector {
        root: bridge,
        cost: 0,
        regional: bridge,
        internal: 0,
        bridge,
        port: 0x8001,
    }
    .frame(src, 0);
    bpdu.payload[5..7].copy_from_slice(&[2, 2]);
    bpdu.payload.push(0);
    let mut frames = vec![tree.extend_mst(bpdu, 0)];
    frames.extend(sund_packet::vlan::advertisements(
        src,
        "Ocean",
        9,
        &BTreeMap::from([(1, "default".into()), (25, "Blue".into())]),
    ));
    let mut pcap = Vec::new();
    for n in [0xa1b2c3d4u32, 0x00040002, 0, 0, 65535, 1] {
        pcap.extend(n.to_le_bytes());
    }
    for f in frames {
        let bytes = f.encode();
        let len = bytes.len() as u32;
        for n in [0, 0, len, len] {
            pcap.extend(n.to_le_bytes());
        }
        pcap.extend(bytes);
    }
    let mut cmd = Command::new("tshark");
    cmd.args(["-n", "-r", "-", "-T", "fields"]);
    for field in [
        "stp.version",
        "mstp.config_name",
        "mstp.config_revision_level",
        "mstp.msti.msti_id",
        "vtp.version",
        "vtp.code",
        "vtp.conf_rev_num",
        "vtp.vlan_info.isl_vlan_id",
        "_ws.malformed",
    ] {
        cmd.args(["-e", field]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&pcap).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let fields = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        fields,
        "3\tOcean\t7\t3\t\t\t\t\t\n\t\t\t\t0x02\t0x01\t9\t\t\n\t\t\t\t0x02\t0x02\t9\t0x0001,0x0019\t\n"
    );
}
