//! Recompute UDP checksums so malformed input reaches the DHCPv6 parser.
use sund_packet::{
    MacAddr,
    dhcp6::{Kind, Message},
    udp::UdpDatagram,
};

#[test]
fn checksummed_bad_options_are_rejected() {
    let src = "fe80::1".parse().unwrap();
    let dst = "fe80::2".parse().unwrap();
    let msg = Message {
        kind: Kind::Reply,
        xid: 1,
        client: MacAddr([2, 0, 0, 0, 0, 1]),
        server: Some(MacAddr([2, 0, 0, 0, 0, 2])),
        iaid: 1,
        address: Some("2001:db8::100".parse().unwrap()),
        t1: 60,
        t2: 96,
        preferred: 100,
        valid: 120,
    };
    let packet = msg.packet(src, dst);
    let payload = UdpDatagram::decode(&packet.data).unwrap().payload;
    let parse = |bytes: &[u8]| {
        let mut p = packet.clone();
        p.data = UdpDatagram::new(547, 546, bytes.to_vec())
            .with_checksum(src.into(), dst.into())
            .encode();
        Message::decode(&p)
    };
    assert_eq!(parse(&payload), Some(msg));
    for end in 0..payload.len() {
        assert!(parse(&payload[..end]).is_none());
    }
    // Client ID, server ID, IA_NA and its nested IA Address.
    for (start, end) in [(4, 18), (18, 32), (32, 76), (48, 76)] {
        let mut duplicate = payload.clone();
        duplicate.extend_from_slice(&payload[start..end]);
        assert!(parse(&duplicate).is_none());
        for len in [0u16, 1, 255, u16::MAX] {
            let mut bad = payload.clone();
            bad[start + 2..start + 4].copy_from_slice(&len.to_be_bytes());
            assert!(parse(&bad).is_none());
        }
    }
}
