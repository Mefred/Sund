//! Sund's point-to-point PAgP simulation profile. Only identity, group
//! capability and peer recognition are modeled. No optional TLVs.
use crate::{EtherType, Frame, MacAddr};
pub const GROUP: MacAddr = MacAddr([1, 0, 12, 204, 204, 204]);
const SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 12, 1, 4];
const LENGTH: u16 = 50;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Identity {
    pub device: MacAddr,
    pub port: u16,
    pub group: u16,
}
impl Identity {
    fn write(self, b: &mut [u8]) {
        b[..6].copy_from_slice(&self.device.0);
        b[8..12].copy_from_slice(&u32::from(self.port).to_be_bytes());
        b[12..16].copy_from_slice(&u32::from(self.group).to_be_bytes());
    }
    fn read(b: &[u8]) -> Option<Self> {
        let device = MacAddr(b[..6].try_into().ok()?);
        let port = u16::try_from(u32::from_be_bytes(b[8..12].try_into().ok()?)).ok()?;
        let group = u16::try_from(u32::from_be_bytes(b[12..16].try_into().ok()?)).ok()?;
        Some(Self {
            device,
            port,
            group,
        })
    }
    fn valid(self) -> bool {
        self.device.0 != [0; 6] && self.device.0[0] & 1 == 0 && self.port != 0 && self.group != 0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advertisement {
    pub local: Identity,
    pub partner: Identity,
    pub desirable: bool,
    pub consistent: bool,
}
impl Advertisement {
    pub fn frame(self, src: MacAddr) -> Frame {
        let mut data = vec![0; LENGTH as usize];
        data[..8].copy_from_slice(&SNAP);
        data[8] = 1;
        data[9] = u8::from(self.desirable) | (u8::from(self.consistent) << 1);
        self.local.write(&mut data[10..30]);
        self.partner.write(&mut data[30..]);
        Frame::new(GROUP, src, EtherType::Other(LENGTH), data)
    }
    pub fn decode(f: &Frame) -> Option<Self> {
        let b = &f.payload;
        if f.dst != GROUP
            || f.ethertype != EtherType::Other(LENGTH)
            || !f.vlans.is_empty()
            || b.len() != LENGTH as usize
            || b[..8] != SNAP
            || b[8] != 1
            || b[9] & !3 != 0
        {
            return None;
        }
        let local = Identity::read(&b[10..30])?;
        let partner = Identity::read(&b[30..])?;
        let consistent = b[9] & 2 != 0;
        if !local.valid() || !(partner.valid() || (!consistent && partner == Identity::default())) {
            return None;
        }
        Some(Self {
            local,
            partner,
            desirable: b[9] & 1 != 0,
            consistent,
        })
    }
}
#[test]
fn rejects_invalid_advertisements() {
    let local = Identity {
        device: MacAddr([2, 0, 0, 0, 0, 1]),
        port: 5,
        group: 12,
    };
    let adv = Advertisement {
        local,
        partner: Identity::default(),
        desirable: true,
        consistent: false,
    };
    let mut f = adv.frame(local.device);
    assert_eq!(Advertisement::decode(&f), Some(adv));
    for i in 0..f.payload.len() {
        let mut bad = f.clone();
        bad.payload.truncate(i);
        assert!(Advertisement::decode(&bad).is_none());
    }
    f.payload[9] |= 2;
    assert!(Advertisement::decode(&f).is_none());
    f.payload[9] = 1;
    f.payload[7] = 0;
    assert!(Advertisement::decode(&f).is_none());
}
