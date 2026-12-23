//! Sund Binary Format v1. See docs/specifications/sbf.md.
use super::*;
use std::{collections::HashMap, io::Write, net::Ipv4Addr};
mod activity;
mod columns;
mod runs;
use columns::*;
type Result<T> = std::result::Result<T, &'static str>;
const LIMIT: usize = 16 * 1024 * 1024;
const NODES: usize = 65535;
const LINKS: usize = 262144;
const LINES: usize = 262144;
const PREFIXES: [&str; 4] = ["PC", "SW", "R", "H"];
const KINDS: [&str; 4] = ["pc", "switch", "router", "hub"];
const OPS: [&str; 10] = [
    "exit",
    "no shutdown",
    "shutdown",
    "switchport mode trunk",
    "switchport mode access",
    "switchport port-security",
    "switchport port-security violation restrict",
    "interface GigabitEthernet0/0",
    "interface GigabitEthernet0/1",
    "interface FastEthernet0/1",
];

fn put(b: &mut Vec<u8>, mut x: u64) {
    while x >= 128 {
        b.push(x as u8 | 128);
        x >>= 7
    }
    b.push(x as u8)
}
fn string(b: &mut Vec<u8>, s: &str) {
    put(b, s.len() as u64);
    b.extend(s.as_bytes())
}

struct Reader<'a> {
    bytes: &'a [u8],
    budget: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = self.bytes.split_at_checked(n).ok_or("truncated SBF")?;
        self.bytes = b;
        Ok(a)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn var(&mut self) -> Result<u64> {
        let mut n = 0;
        for shift in (0..=63).step_by(7) {
            let b = self.byte()?;
            if shift == 63 && b > 1 {
                return Err("integer overflow");
            }
            n |= ((b & 127) as u64) << shift;
            if b < 128 {
                if shift > 0 && b == 0 {
                    return Err("overlong integer");
                }
                return Ok(n);
            }
        }
        Err("integer overflow")
    }
    fn count(&mut self, max: usize) -> Result<usize> {
        let x = self.var()?;
        if x > max as u64 {
            Err("SBF limit exceeded")
        } else {
            Ok(x as usize)
        }
    }
    fn charge(&mut self, n: usize) -> Result<()> {
        self.budget = self.budget.checked_sub(n).ok_or("expanded string limit")?;
        Ok(())
    }
    fn text(&mut self) -> Result<String> {
        let n = self.count(65535)?;
        self.charge(n)?;
        std::str::from_utf8(self.take(n)?)
            .map(str::to_owned)
            .map_err(|_| "invalid UTF-8")
    }
    fn ip(&mut self) -> Result<Ipv4Addr> {
        let bytes: [u8; 4] = self.take(4)?.try_into().unwrap();
        Ok(bytes.into())
    }
}

#[derive(Debug, Default)]
pub struct Sizes {
    pub header: usize,
    pub devices: usize,
    pub positions: usize,
    pub configuration: usize,
    pub links: usize,
    pub activity: usize,
}
fn model(m: Option<ModelSpec>) -> Vec<u8> {
    match m {
        None => vec![],
        Some(ModelSpec::Profile { id }) => {
            let mut b = vec![];
            put(&mut b, id.into());
            b
        }
        Some(ModelSpec::Switch2960 {
            fast_ports,
            gig_uplinks,
        }) => [fast_ports, gig_uplinks]
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect(),
        Some(ModelSpec::Router2911 {
            gig_ports,
            serial_ports,
        }) => [gig_ports, serial_ports]
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect(),
        Some(ModelSpec::RouterPorts {
            fast_ports,
            gig_ports,
            serial_ports,
        }) => [fast_ports, gig_ports, serial_ports]
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect(),
    }
}
fn op(b: &mut Vec<u8>, s: &str, dict: &mut HashMap<String, u64>) {
    if let Some(i) = OPS.iter().position(|o| *o == s) {
        b.push(2 + i as u8);
        return;
    }
    if let Some(args) = s.strip_prefix("ipconfig /ip ") {
        let words: Vec<_> = args.split(' ').collect();
        if let [ip, "255.255.255.0", rest @ ..] = words.as_slice() {
            if let Ok(ip) = ip.parse::<Ipv4Addr>() {
                match rest {
                    [] => {
                        b.push(12);
                        b.extend(ip.octets());
                        return;
                    }
                    ["/gw", gw] => {
                        if let Ok(gw) = gw.parse::<Ipv4Addr>() {
                            b.push(13);
                            b.extend(ip.octets());
                            b.extend(gw.octets());
                            return;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if let Some(&id) = dict.get(s) {
        b.push(1);
        put(b, id)
    } else {
        b.push(0);
        string(b, s);
        dict.insert(s.to_string(), dict.len() as u64);
    }
}
const PORT_PREFIXES: [&str; 6] = [
    "FastEthernet0/",
    "GigabitEthernet0/",
    "Fa0/",
    "Gi0/",
    "Serial0/0/",
    "Gig0/",
];
fn write_port(b: &mut Vec<u8>, s: &str) {
    if s == "FastEthernet0" {
        b.push(1);
        return;
    }
    if s == "Fa0" {
        b.push(2);
        return;
    }
    for (i, p) in PORT_PREFIXES.iter().enumerate() {
        if let Some(v) = s.strip_prefix(p).and_then(|s| s.parse::<u16>().ok()) {
            if format!("{p}{v}") == s {
                b.push(i as u8 + 3);
                put(b, v as u64);
                return;
            }
        }
    }
    b.push(0);
    string(b, s)
}
fn read_port(r: &mut Reader) -> Result<String> {
    match r.byte()? {
        0 => r.text(),
        1 => Ok("FastEthernet0".into()),
        2 => Ok("Fa0".into()),
        tag @ 3..=8 => Ok(format!(
            "{}{}",
            PORT_PREFIXES[(tag - 3) as usize],
            r.count(65535)?
        )),
        _ => Err("bad interface code"),
    }
}
fn ip_template(nodes: &[NodeSpec]) -> Option<Vec<u8>> {
    let mut ips = vec![];
    let mut b = vec![3];
    pack(
        &mut b,
        nodes.iter().map(|n| u64::from(!n.config.is_empty())),
        1,
    );
    for n in nodes {
        if n.config.is_empty() {
            continue;
        }
        let [line] = n.config.as_slice() else {
            return None;
        };
        let ip = line
            .strip_prefix("ipconfig /ip ")?
            .strip_suffix(" 255.255.255.0")?
            .parse::<Ipv4Addr>()
            .ok()?;
        ips.push(u32::from(ip) as i32);
    }
    if ips.is_empty() {
        return None;
    }
    b.extend(axis(&ips));
    Some(b)
}
fn raw(doc: &TopologySpec, offsets: &mut Vec<usize>) -> Result<(Vec<u8>, Sizes)> {
    if doc.nodes.len() > NODES
        || doc.links.len() > LINKS
        || doc.format != FORMAT_TAG
        || doc.format_version != FORMAT_VERSION
    {
        return Err("unsupported topology or size");
    }
    let mut b = b"SND\x10".to_vec();
    string(&mut b, &doc.name);
    put(&mut b, doc.nodes.len() as u64);
    let mut sizes = Sizes {
        header: b.len(),
        ..Default::default()
    };
    let mut ids = HashMap::new();
    let mut i = 0;
    let mut seq = [0usize; 4];
    while i < doc.nodes.len() {
        let n = &doc.nodes[i];
        let kind = KINDS
            .iter()
            .position(|&s| s == n.kind)
            .ok_or("unsupported device kind")?;
        let m = match (kind, n.model) {
            (_, None) => 0,
            (_, Some(ModelSpec::Profile { .. })) => 3,
            (1, Some(ModelSpec::Switch2960 { .. })) | (2, Some(ModelSpec::Router2911 { .. })) => 1,
            (2, Some(ModelSpec::RouterPorts { .. })) => 2,
            _ => return Err("incompatible hardware"),
        };
        let start = i;
        while i < doc.nodes.len() && doc.nodes[i].kind == n.kind && doc.nodes[i].model == n.model {
            i += 1;
        }
        let mut custom = vec![];
        for (j, node) in doc.nodes[start..i].iter().enumerate() {
            if ids.insert(node.name.as_str(), (start + j) as u64).is_some() {
                return Err("duplicate device");
            }
            if node.name != format!("{}{}", PREFIXES[kind], seq[kind]) {
                custom.push((j, &node.name))
            }
            seq[kind] += 1;
        }
        offsets.push(b.len());
        b.push(kind as u8 | m << 2 | if custom.is_empty() { 0 } else { 16 });
        put(&mut b, (i - start) as u64);
        b.extend(model(n.model));
        if !custom.is_empty() {
            put(&mut b, custom.len() as u64);
            for (j, s) in custom {
                put(&mut b, j as u64);
                string(&mut b, s)
            }
        }
    }
    sizes.devices = b.len() - sizes.header;
    let start = b.len();
    let coords: Vec<_> = doc
        .nodes
        .iter()
        .filter_map(|n| doc.positions.get(&n.name))
        .collect();
    if coords.len() != doc.positions.len() {
        return Err("orphan position");
    }
    if coords.is_empty() {
        b.push(0)
    } else {
        if coords.len() == doc.nodes.len() {
            b.push(1)
        } else {
            b.push(2);
            pack(
                &mut b,
                doc.nodes
                    .iter()
                    .map(|n| u64::from(doc.positions.contains_key(&n.name))),
                1,
            );
        }
        b.extend(axis(&coords.iter().map(|p| p.0).collect::<Vec<_>>()));
        b.extend(axis(&coords.iter().map(|p| p.1).collect::<Vec<_>>()));
    }
    sizes.positions = b.len() - start;
    let start = b.len();
    let mut dict = HashMap::new();
    let active = doc.nodes.iter().filter(|n| !n.config.is_empty()).count();
    let sparse = active + doc.nodes.len().div_ceil(8) < doc.nodes.len();
    b.push(if active == 0 {
        0
    } else if sparse {
        2
    } else {
        1
    });
    if active > 0 {
        if sparse {
            pack(
                &mut b,
                doc.nodes.iter().map(|n| u64::from(!n.config.is_empty())),
                1,
            );
        }
        for n in &doc.nodes {
            if sparse && n.config.is_empty() {
                continue;
            }
            put(&mut b, n.config.len() as u64);
            for s in &n.config {
                op(&mut b, s, &mut dict)
            }
        }
    }
    if let Some(template) = ip_template(&doc.nodes).filter(|v| v.len() < b.len() - start) {
        b.truncate(start);
        b.extend(template)
    }
    sizes.configuration = b.len() - start;
    let start = b.len();
    put(&mut b, doc.links.len() as u64);
    if !doc.links.is_empty() {
        let mut names = HashMap::new();
        let mut ports = vec![];
        let mut devices = vec![];
        for ep in doc.links.iter().flat_map(|l| [&l.a, &l.b]) {
            devices.push(*ids.get(ep.node.as_str()).ok_or("unknown device")?);
            let next = names.len() as u64;
            if !names.contains_key(&ep.port) {
                names.insert(&ep.port, next);
            }
            ports.push(names[&ep.port]);
        }
        let mut table: Vec<_> = names.into_iter().collect();
        table.sort_unstable_by_key(|p| p.1);
        put(&mut b, table.len() as u64);
        for (s, _) in &table {
            write_port(&mut b, s)
        }
        pairs(&mut b, &devices, width((doc.nodes.len() - 1) as u64));
        pairs(&mut b, &ports, width((table.len() - 1) as u64));
        for (k, l) in doc.links.iter().enumerate() {
            let flags = u8::from(l.bandwidth_bps.is_some()) | u8::from(l.latency_us.is_some()) << 1;
            if flags != 0 {
                put(&mut b, ((k as u64) << 2) | flags as u64);
                for v in [l.bandwidth_bps, l.latency_us].into_iter().flatten() {
                    put(&mut b, v)
                }
            }
            // A previously reserved nonzero multiple of four follows
            // this link's optional bandwidth and latency record.
            if let Some(bytes) = l.queue_capacity_bytes {
                put(&mut b, ((k as u64) + 1) << 2);
                put(&mut b, bytes);
            }
        }
        b.push(0);
    }
    sizes.links = b.len() - start;
    if let Some(a) = &doc.activity {
        b[3] |= 2;
        let start = b.len();
        activity::write(&mut b, a)?;
        sizes.activity = b.len() - start;
    }
    if b.len() > LIMIT {
        return Err("SBF exceeds size limit");
    }
    Ok((b, sizes))
}

fn decode_raw(data: &[u8], flags: u8) -> Result<TopologySpec> {
    let mut r = Reader {
        bytes: data,
        budget: LIMIT,
    };
    let mut doc = TopologySpec::new(r.text()?);
    let count = r.count(NODES)?;
    let mut column = if flags & 4 != 0 {
        Some(runs::read(&mut r, count)?.into_iter())
    } else {
        None
    };
    let has_activity = flags & 2 != 0;
    let mut seq = [0; 4];
    let mut total_ports = 0usize;
    while doc.nodes.len() < count {
        let (tag, singleton) = match &mut column {
            Some(tags) => tags.next().ok_or("missing device run")?,
            None => (r.byte()?, false),
        };
        let kind = (tag & 3) as usize;
        if tag > 31 {
            return Err("unknown hardware");
        }
        let n = if singleton {
            1
        } else {
            r.count(count - doc.nodes.len())?
        };
        if n == 0 {
            return Err("empty device run");
        }
        let mut port = || -> Result<u16> { Ok(u16::from_le_bytes(r.take(2)?.try_into().unwrap())) };
        let (m, num) = match (kind, tag >> 2 & 3) {
            (_, 0) => (None, [1, 9, 4, 8][kind]),
            (_, 3) => {
                let id = r.count(65535)? as u16;
                let p = catalog::by_id(id)
                    .filter(|p| p.kind == KINDS[kind])
                    .ok_or("unknown hardware profile")?;
                (
                    Some(ModelSpec::Profile { id }),
                    usize::from(p.fast + p.gig + p.serial),
                )
            }
            (1, 1) => {
                let (a, b) = (port()?, port()?);
                (
                    Some(ModelSpec::Switch2960 {
                        fast_ports: a,
                        gig_uplinks: b,
                    }),
                    usize::from(a) + usize::from(b),
                )
            }
            (2, 1) => {
                let (a, b) = (port()?, port()?);
                (
                    Some(ModelSpec::Router2911 {
                        gig_ports: a,
                        serial_ports: b,
                    }),
                    usize::from(a) + usize::from(b),
                )
            }
            (2, 2) => {
                let (a, b, c) = (port()?, port()?, port()?);
                (
                    Some(ModelSpec::RouterPorts {
                        fast_ports: a,
                        gig_ports: b,
                        serial_ports: c,
                    }),
                    usize::from(a) + usize::from(b) + usize::from(c),
                )
            }
            _ => return Err("invalid model"),
        };
        if num > 1024 {
            return Err("too many ports");
        }
        total_ports += num * n;
        if total_ports > LINKS {
            return Err("port budget exceeded");
        }
        let start = doc.nodes.len();
        for _ in 0..n {
            let mut node = NodeSpec::new(format!("{}{}", PREFIXES[kind], seq[kind]), KINDS[kind]);
            seq[kind] += 1;
            node.model = m;
            doc.nodes.push(node);
        }
        if tag & 16 != 0 {
            for _ in 0..r.count(n)? {
                let j = r.count(n - 1)?;
                doc.nodes[start + j].name = r.text()?;
            }
        }
    }
    if column.is_some_and(|v| v.len() != 0) {
        return Err("extra device runs");
    }
    let mut unique = std::collections::HashSet::new();
    for node in &doc.nodes {
        if !unique.insert(&node.name) {
            return Err("duplicate device");
        }
    }
    let mask = match r.byte()? {
        0 => vec![0; count],
        1 => vec![1; count],
        2 => unpack(&mut r, count, 1)?,
        _ => return Err("position mode"),
    };
    let n = mask.iter().sum::<u64>() as usize;
    if n > 0 {
        let x = read_axis(&mut r, n)?;
        let y = read_axis(&mut r, n)?;
        for ((node, _), p) in doc
            .nodes
            .iter()
            .zip(mask)
            .filter(|(_, bit)| *bit != 0)
            .zip(x.into_iter().zip(y))
        {
            doc.positions.insert(node.name.clone(), p);
        }
    }
    let mut dict: Vec<String> = vec![];
    let mut budget = LINES;
    let configs = match r.byte()? {
        0 => vec![0; count],
        1 => vec![1; count],
        2 => unpack(&mut r, count, 1)?,
        3 => {
            let mask = unpack(&mut r, count, 1)?;
            let n = mask.iter().sum::<u64>() as usize;
            if n == 0 {
                return Err("empty address template");
            }
            let ips = read_axis(&mut r, n)?;
            for ((node, _), ip) in doc
                .nodes
                .iter_mut()
                .zip(mask)
                .filter(|(_, v)| *v != 0)
                .zip(ips)
            {
                node.config.push(format!(
                    "ipconfig /ip {} 255.255.255.0",
                    Ipv4Addr::from(ip as u32)
                ));
            }
            vec![0; count]
        }
        _ => return Err("configuration mode"),
    };
    for (node, active) in doc.nodes.iter_mut().zip(configs) {
        if active == 0 {
            continue;
        }
        let n = r.count(budget)?;
        budget -= n;
        for _ in 0..n {
            let tag = r.byte()?;
            let s = match tag {
                0 => {
                    let s = r.text()?;
                    dict.push(s.clone());
                    s
                }
                1 => {
                    let i = r.count(LINES)?;
                    let s = dict.get(i).ok_or("bad string reference")?;
                    r.charge(s.len())?;
                    s.clone()
                }
                2..=11 => OPS[(tag - 2) as usize].to_string(),
                12 | 13 => {
                    let mut s = format!("ipconfig /ip {} 255.255.255.0", r.ip()?);
                    if tag == 13 {
                        s.push_str(&format!(" /gw {}", r.ip()?))
                    }
                    s
                }
                _ => return Err("unknown opcode"),
            };
            node.config.push(s);
        }
    }
    let links = r.count(LINKS)?;
    if links != 0 {
        let k = r.count(links * 2)?;
        if k == 0 || count == 0 {
            return Err("no endpoints");
        }
        let table = (0..k)
            .map(|_| read_port(&mut r))
            .collect::<Result<Vec<_>>>()?;
        let dev = read_pairs(&mut r, links, width((count - 1) as u64))?;
        let port = read_pairs(&mut r, links, width((k - 1) as u64))?;
        let mut endpoint = |i: usize| -> Result<Endpoint> {
            let name = &doc.nodes.get(dev[i] as usize).ok_or("node index")?.name;
            let p = table.get(port[i] as usize).ok_or("port index")?;
            r.charge(name.len() + p.len())?;
            Ok(Endpoint::new(name, p))
        };
        for i in 0..links {
            doc.links.push(LinkSpec {
                a: endpoint(2 * i)?,
                b: endpoint(2 * i + 1)?,
                bandwidth_bps: None,
                latency_us: None,
                queue_capacity_bytes: None,
            });
        }
        let mut last = None;
        loop {
            let id = r.var()?;
            if id == 0 {
                break;
            }
            let index = (id - 1) >> 2;
            let queue = id & 3 == 0;
            if index >= links as u64 || last.is_some_and(|previous| previous >= (index, queue)) {
                return Err("bad link override");
            }
            last = Some((index, queue));
            let l = &mut doc.links[index as usize];
            if queue {
                l.queue_capacity_bytes = Some(r.var()?);
                continue;
            }
            if id & 1 != 0 {
                l.bandwidth_bps = Some(r.var()?)
            }
            if id & 2 != 0 {
                l.latency_us = Some(r.var()?)
            }
        }
    }
    if has_activity {
        doc.activity = Some(activity::read(&mut r)?)
    }
    if !r.bytes.is_empty() {
        return Err("trailing data");
    }
    Ok(doc)
}
pub fn decode(data: &[u8]) -> Result<TopologySpec> {
    if data.len() > LIMIT || !data.starts_with(b"SND") {
        return Err("invalid SBF header or length");
    }
    match data.get(3) {
        Some(16 | 18 | 20 | 22) => decode_raw(&data[4..], data[3]),
        Some(17 | 19 | 21 | 23) => {
            use flate2::{Decompress, FlushDecompress, Status};
            let mut z = Decompress::new(true);
            let mut out = Vec::new();
            let mut buf = [0; 16384];
            loop {
                let old = z.total_in() as usize;
                let before = z.total_out() as usize;
                let status = z
                    .decompress(&data[4 + old..], &mut buf, FlushDecompress::None)
                    .map_err(|_| "invalid compressed SBF")?;
                let produced = z.total_out() as usize - before;
                if before + produced > LIMIT - 4 {
                    return Err("inflated size limit");
                }
                out.extend_from_slice(&buf[..produced]);
                if status == Status::StreamEnd {
                    if z.total_in() as usize != data.len() - 4 {
                        return Err("compressed trailing data");
                    }
                    break;
                }
                if produced == 0 && old == z.total_in() as usize {
                    return Err("truncated zlib stream");
                }
            }
            decode_raw(&out, data[3])
        }
        _ => Err("unsupported SBF version or flags"),
    }
}

/// Return the canonical raw representation and its byte accounting.
pub fn uncompressed(doc: &TopologySpec) -> Result<(Vec<u8>, Sizes)> {
    let encoded = raw(doc, &mut Vec::new())?;
    if &decode(&encoded.0)? != doc {
        return Err("non-roundtrippable document");
    }
    Ok(encoded)
}
pub fn encode(doc: &TopologySpec) -> Result<Vec<u8>> {
    let mut offsets = Vec::new();
    let (raw, _) = raw(doc, &mut offsets)?;
    let compact = runs::candidate(&raw, &offsets);
    let mut best = compress(raw)?;
    if let Some(other) = compact {
        let alternative = compress(other)?;
        if alternative.len() < best.len() {
            best = alternative;
        }
    }
    if &decode(&best)? != doc {
        return Err("non-roundtrippable document");
    }
    Ok(best)
}
fn compress(raw: Vec<u8>) -> Result<Vec<u8>> {
    let mut z = flate2::write::ZlibEncoder::new(
        vec![83, 78, 68, raw[3] | 1],
        flate2::Compression::default(),
    );
    z.write_all(&raw[4..]).map_err(|_| "compression error")?;
    let compressed = z.finish().map_err(|_| "compression error")?;
    Ok(if compressed.len() < raw.len() {
        compressed
    } else {
        raw
    })
}
impl TopologySpec {
    /// Explicitly lossy coordinate snapping for export only. Half steps round
    /// away from zero. Clamp the grid index before multiplying near i32 limits.
    pub fn quantize_positions(&mut self, step: std::num::NonZeroU16) {
        let grid = i64::from(step.get());
        let snap = |x: i32| {
            let n = i64::from(x);
            let q = (n + n.signum() * (grid / 2)) / grid;
            (q.clamp(i64::from(i32::MIN) / grid, i64::from(i32::MAX) / grid) * grid) as i32
        };
        for (x, y) in self.positions.values_mut() {
            *x = snap(*x);
            *y = snap(*y);
        }
    }
    pub fn from_bytes(data: &[u8]) -> std::result::Result<Self, BuildError> {
        if data.starts_with(b"SND") {
            decode(data).map_err(|e| BuildError::Format(e.into()))
        } else {
            Self::from_json(
                std::str::from_utf8(data)
                    .map_err(|_| BuildError::Format("expected SND or UTF-8 JSON".into()))?,
            )
        }
    }
    pub fn file_bytes(&self, filename: &str) -> std::result::Result<Vec<u8>, BuildError> {
        match filename
            .rsplit('.')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "sbf" => self.to_sbf(),
            "sund" => Ok(self.to_json().into_bytes()),
            _ => Err(BuildError::Format(
                "Use .sbf or .sund for the destination".into(),
            )),
        }
    }
    pub fn to_sbf(&self) -> std::result::Result<Vec<u8>, BuildError> {
        encode(self).map_err(|e| BuildError::Format(e.into()))
    }
}
