//! DHCPv4 wire format (BOOTP fixed header + DHCP option overload).
//!
//! This module implements the parts of RFC 2131/RFC 2132 that Sund's
//! deterministic DHCP exchange needs. It is a pure codec: no sockets, no
//! timers, and no device state. Encoding is canonical and deterministic;
//! decoding tolerates the padding Ethernet adds to short frames.
//!
//! Not implemented: DHCP relay (`giaddr` is decoded but not acted on),
//! option overload field 52,BOOTP file/sname option overloading, FQDN and
//! vendor-specific options beyond opaque `Unknown` storage.

use std::net::Ipv4Addr;

/// DHCP server UDP port (RFC 2131).
pub const DHCP_SERVER_PORT: u16 = 67;
/// DHCP client UDP port (RFC 2131).
pub const DHCP_CLIENT_PORT: u16 = 68;
/// BOOTP magic cookie preceding DHCP options.
pub const MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

const FIXED_LEN: usize = 236;
const CHADDR_LEN: usize = 16;
const SNAME_LEN: usize = 64;
const FILE_LEN: usize = 128;

/// BOOTP op code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    /// Client → server.
    BootRequest = 1,
    /// Server → client.
    BootReply = 2,
}

/// DHCP message type (option 53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

/// A parsed DHCP option. Common options get typed variants; everything
/// else is retained as opaque bytes so no information is lost on decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DhcpOption {
    /// Option 53.
    MessageType(MessageType),
    /// Option 54.
    ServerIdentifier(Ipv4Addr),
    /// Option 1.
    SubnetMask(Ipv4Addr),
    /// Option 3 (may appear multiple times).
    Router(Ipv4Addr),
    /// Option 6 (may appear multiple times).
    DnsServer(Ipv4Addr),
    /// Option 51, in seconds.
    LeaseTime(u32),
    /// Option 50.
    RequestedIp(Ipv4Addr),
    /// Option 55.
    ParameterRequestList(Vec<u8>),
    /// Option 61, client identifier (usually MAC prefixed by hardware type).
    ClientIdentifier(Vec<u8>),
    /// End option (255). Only present in decoded messages; encoders add it.
    End,
    /// Padding option (0). Only present in decoded messages.
    Pad,
    /// Any other option.
    Unknown {
        /// DHCP option code.
        code: u8,
        /// Raw option payload.
        data: Vec<u8>,
    },
}

impl DhcpOption {
    fn code(&self) -> u8 {
        match self {
            DhcpOption::MessageType(_) => 53,
            DhcpOption::ServerIdentifier(_) => 54,
            DhcpOption::SubnetMask(_) => 1,
            DhcpOption::Router(_) => 3,
            DhcpOption::DnsServer(_) => 6,
            DhcpOption::LeaseTime(_) => 51,
            DhcpOption::RequestedIp(_) => 50,
            DhcpOption::ParameterRequestList(_) => 55,
            DhcpOption::ClientIdentifier(_) => 61,
            DhcpOption::End => 255,
            DhcpOption::Pad => 0,
            DhcpOption::Unknown { code, .. } => *code,
        }
    }

    fn data(&self) -> Vec<u8> {
        match self {
            DhcpOption::MessageType(t) => vec![*t as u8],
            DhcpOption::ServerIdentifier(ip)
            | DhcpOption::SubnetMask(ip)
            | DhcpOption::Router(ip)
            | DhcpOption::DnsServer(ip)
            | DhcpOption::RequestedIp(ip) => ip.octets().to_vec(),
            DhcpOption::LeaseTime(seconds) => seconds.to_be_bytes().to_vec(),
            DhcpOption::ParameterRequestList(list) | DhcpOption::ClientIdentifier(list) => {
                list.clone()
            }
            DhcpOption::End | DhcpOption::Pad => Vec::new(),
            DhcpOption::Unknown { data, .. } => data.clone(),
        }
    }
}

/// Errors from decoding a DHCP message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DhcpError {
    /// The fixed BOOTP header is shorter than 236 bytes.
    #[error("truncated DHCP header: {0} bytes")]
    TruncatedHeader(usize),
    /// The DHCP magic cookie is missing or wrong (likely a BOOTP frame).
    #[error("invalid DHCP magic cookie")]
    MagicCookie,
    /// An option header or its payload extends past the frame.
    #[error("truncated DHCP option at offset {0}")]
    TruncatedOption(usize),
}

/// A DHCPv4 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpMessage {
    /// BOOTP operation.
    pub op: Op,
    /// Hardware address type (1 = Ethernet).
    pub htype: u8,
    /// Hardware address length (6 for Ethernet).
    pub hlen: u8,
    /// Relay hops.
    pub hops: u8,
    /// Transaction identifier, chosen deterministically by the client.
    pub xid: u32,
    /// Seconds since client began address acquisition.
    pub secs: u16,
    /// Flags (broadcast bit is 0x8000).
    pub flags: u16,
    /// Client's current address, if any.
    pub ciaddr: Ipv4Addr,
    /// Address offered/assigned to the client.
    pub yiaddr: Ipv4Addr,
    /// Next server address (BOOTP).
    pub siaddr: Ipv4Addr,
    /// Relay agent address.
    pub giaddr: Ipv4Addr,
    /// Client hardware address, padded to 16 bytes.
    pub chaddr: [u8; CHADDR_LEN],
    /// BOOTP server name field, retained verbatim.
    pub sname: [u8; SNAME_LEN],
    /// BOOTP boot file field, retained verbatim.
    pub file: [u8; FILE_LEN],
    /// DHCP options in encoded order.
    pub options: Vec<DhcpOption>,
}

impl DhcpMessage {
    /// Creates an empty client request with the standard Ethernet fields.
    pub fn new(op: Op, xid: u32, mac: [u8; 6]) -> Self {
        let mut chaddr = [0u8; CHADDR_LEN];
        chaddr[..6].copy_from_slice(&mac);
        DhcpMessage {
            op,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid,
            secs: 0,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr,
            sname: [0u8; SNAME_LEN],
            file: [0u8; FILE_LEN],
            options: Vec::new(),
        }
    }

    /// Creates a DISCOVER with requested-IP and parameter-list options.
    pub fn discover(xid: u32, mac: [u8; 6], requested: Option<Ipv4Addr>) -> Self {
        let mut msg = Self::new(Op::BootRequest, xid, mac);
        msg.options.push(DhcpOption::MessageType(MessageType::Discover));
        if let Some(ip) = requested {
            msg.options.push(DhcpOption::RequestedIp(ip));
        }
        msg.options.push(DhcpOption::ParameterRequestList(vec![
            1, 3, 6, 51, 54,
        ]));
        msg
    }

    /// Creates a REQUEST for an offered address.
    pub fn request(xid: u32, mac: [u8; 6], requested: Ipv4Addr, server: Ipv4Addr) -> Self {
        let mut msg = Self::new(Op::BootRequest, xid, mac);
        msg.options.push(DhcpOption::MessageType(MessageType::Request));
        msg.options.push(DhcpOption::RequestedIp(requested));
        msg.options.push(DhcpOption::ServerIdentifier(server));
        msg
    }

    /// Creates a reply of the given type (OFFER/ACK/NAK) with the common
    /// configuration options. `None` values are omitted.
    pub fn reply(
        op: Op,
        kind: MessageType,
        xid: u32,
        mac: [u8; 6],
        yiaddr: Ipv4Addr,
        server: Ipv4Addr,
    ) -> Self {
        let mut msg = Self::new(op, xid, mac);
        msg.op = op;
        msg.yiaddr = yiaddr;
        msg.siaddr = server;
        msg.options.push(DhcpOption::MessageType(kind));
        msg.options.push(DhcpOption::ServerIdentifier(server));
        msg
    }

    /// Appends an option.
    pub fn with_option(mut self, option: DhcpOption) -> Self {
        self.options.push(option);
        self
    }

    /// First option payload for `code`, if present.
    pub fn option(&self, code: u8) -> Option<Vec<u8>> {
        self.options.iter().find_map(|o| {
            if o.code() == code && !matches!(o, DhcpOption::End | DhcpOption::Pad) {
                Some(o.data())
            } else {
                None
            }
        })
    }

    /// DHCP message type, if present and well formed.
    pub fn message_type(&self) -> Option<MessageType> {
        match self.option(53)?.first() {
            Some(1) => Some(MessageType::Discover),
            Some(2) => Some(MessageType::Offer),
            Some(3) => Some(MessageType::Request),
            Some(4) => Some(MessageType::Decline),
            Some(5) => Some(MessageType::Ack),
            Some(6) => Some(MessageType::Nak),
            Some(7) => Some(MessageType::Release),
            Some(8) => Some(MessageType::Inform),
            _ => None,
        }
    }

    /// Server identifier (option 54).
    pub fn server_identifier(&self) -> Option<Ipv4Addr> {
        read_ip(&self.option(54)?)
    }

    /// Subnet mask (option 1).
    pub fn subnet_mask(&self) -> Option<Ipv4Addr> {
        read_ip(&self.option(1)?)
    }

    /// Default routers (option 3), in option order.
    pub fn routers(&self) -> Vec<Ipv4Addr> {
        read_ips(&self.options, 3)
    }

    /// DNS servers (option 6), in option order.
    pub fn dns_servers(&self) -> Vec<Ipv4Addr> {
        read_ips(&self.options, 6)
    }

    /// Lease time in seconds (option 51).
    pub fn lease_time(&self) -> Option<u32> {
        let bytes = self.option(51)?;
        Some(u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?))
    }

    /// Requested address (option 50).
    pub fn requested_ip(&self) -> Option<Ipv4Addr> {
        read_ip(&self.option(50)?)
    }

    /// Client Ethernet address (first six bytes of `chaddr`).
    pub fn client_mac(&self) -> [u8; 6] {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&self.chaddr[..6]);
        mac
    }

    /// Encodes the message, adding the End option and a zero terminator.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED_LEN + 4 + self.options.len() * 3 + 1);
        out.push(self.op as u8);
        out.push(self.htype);
        out.push(self.hlen);
        out.push(self.hops);
        out.extend_from_slice(&self.xid.to_be_bytes());
        out.extend_from_slice(&self.secs.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.ciaddr.octets());
        out.extend_from_slice(&self.yiaddr.octets());
        out.extend_from_slice(&self.siaddr.octets());
        out.extend_from_slice(&self.giaddr.octets());
        out.extend_from_slice(&self.chaddr);
        out.extend_from_slice(&self.sname);
        out.extend_from_slice(&self.file);
        out.extend_from_slice(&MAGIC_COOKIE);
        for option in &self.options {
            if matches!(option, DhcpOption::End | DhcpOption::Pad) {
                continue;
            }
            out.push(option.code());
            let data = option.data();
            out.push(data.len() as u8);
            out.extend_from_slice(&data);
        }
        out.push(255); // END
        out
    }

    /// Decodes a DHCP message. Trailing Ethernet padding after END is
    /// ignored; options after END are not interpreted.
    pub fn decode(bytes: &[u8]) -> Result<Self, DhcpError> {
        if bytes.len() < FIXED_LEN + 4 {
            return Err(DhcpError::TruncatedHeader(bytes.len()));
        }
        if bytes[FIXED_LEN..FIXED_LEN + 4] != MAGIC_COOKIE {
            return Err(DhcpError::MagicCookie);
        }
        let op = match bytes[0] {
            1 => Op::BootRequest,
            2 => Op::BootReply,
            _ => return Err(DhcpError::TruncatedHeader(bytes.len())),
        };
        let ip = |offset: usize| {
            Ipv4Addr::new(
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            )
        };
        let mut chaddr = [0u8; CHADDR_LEN];
        chaddr.copy_from_slice(&bytes[28..28 + CHADDR_LEN]);
        let mut sname = [0u8; SNAME_LEN];
        sname.copy_from_slice(&bytes[44..44 + SNAME_LEN]);
        let mut file = [0u8; FILE_LEN];
        file.copy_from_slice(&bytes[108..108 + FILE_LEN]);

        let mut options = Vec::new();
        let mut i = FIXED_LEN + 4;
        while i < bytes.len() {
            let code = bytes[i];
            i += 1;
            if code == 255 {
                options.push(DhcpOption::End);
                break;
            }
            if code == 0 {
                options.push(DhcpOption::Pad);
                continue;
            }
            let len = *bytes.get(i).ok_or(DhcpError::TruncatedOption(i))? as usize;
            i += 1;
            let data = bytes.get(i..i + len).ok_or(DhcpError::TruncatedOption(i))?;
            i += len;
            options.push(parse_option(code, data));
        }
        Ok(DhcpMessage {
            op,
            htype: bytes[1],
            hlen: bytes[2],
            hops: bytes[3],
            xid: u32::from_be_bytes(bytes[4..8].try_into().unwrap()),
            secs: u16::from_be_bytes(bytes[8..10].try_into().unwrap()),
            flags: u16::from_be_bytes(bytes[10..12].try_into().unwrap()),
            ciaddr: ip(12),
            yiaddr: ip(16),
            siaddr: ip(20),
            giaddr: ip(24),
            chaddr,
            sname,
            file,
            options,
        })
    }
}

fn read_ip(bytes: &[u8]) -> Option<Ipv4Addr> {
    Some(Ipv4Addr::new(
        *bytes.get(0)?,
        *bytes.get(1)?,
        *bytes.get(2)?,
        *bytes.get(3)?,
    ))
}

fn read_ips(options: &[DhcpOption], code: u8) -> Vec<Ipv4Addr> {
    options
        .iter()
        .filter_map(|o| match o {
            DhcpOption::Router(ip) if code == 3 => Some(*ip),
            DhcpOption::DnsServer(ip) if code == 6 => Some(*ip),
            DhcpOption::Unknown { code: c, data } if *c == code => read_ip(data),
            _ => None,
        })
        .collect()
}

fn parse_option(code: u8, data: &[u8]) -> DhcpOption {
    match code {
        1 => read_ip(data).map(DhcpOption::SubnetMask),
        3 => read_ip(data).map(DhcpOption::Router),
        6 => read_ip(data).map(DhcpOption::DnsServer),
        50 => read_ip(data).map(DhcpOption::RequestedIp),
        51 => data
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map(|b| DhcpOption::LeaseTime(u32::from_be_bytes(b))),
        53 => data
            .first()
            .and_then(|t| match t {
                1 => Some(MessageType::Discover),
                2 => Some(MessageType::Offer),
                3 => Some(MessageType::Request),
                4 => Some(MessageType::Decline),
                5 => Some(MessageType::Ack),
                6 => Some(MessageType::Nak),
                7 => Some(MessageType::Release),
                8 => Some(MessageType::Inform),
                _ => None,
            })
            .map(DhcpOption::MessageType),
        54 => read_ip(data).map(DhcpOption::ServerIdentifier),
        55 => Some(DhcpOption::ParameterRequestList(data.to_vec())),
        61 => Some(DhcpOption::ClientIdentifier(data.to_vec())),
        _ => None,
    }
    .unwrap_or(DhcpOption::Unknown {
        code,
        data: data.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x02, 0x53, 0x4e, 0x00, 0x00, 0x01];

    #[test]
    fn fixed_header_layout_matches_bootp() {
        let msg = DhcpMessage::new(Op::BootRequest, 0x1122_3344, MAC);
        let bytes = msg.encode();
        assert_eq!(bytes.len(), FIXED_LEN + 4 + 1);
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[1], 1);
        assert_eq!(bytes[2], 6);
        assert_eq!(&bytes[4..8], &0x1122_3344u32.to_be_bytes());
        assert_eq!(&bytes[28..34], &MAC);
        assert_eq!(&bytes[236..240], &MAGIC_COOKIE);
        assert_eq!(bytes[240], 255);
    }

    #[test]
    fn discover_round_trips() {
        let msg = DhcpMessage::discover(7, MAC, Some(Ipv4Addr::new(192, 0, 2, 9)));
        let bytes = msg.encode();
        let decoded = DhcpMessage::decode(&bytes).expect("decode");
        assert_eq!(decoded.message_type(), Some(MessageType::Discover));
        assert_eq!(decoded.requested_ip(), Some(Ipv4Addr::new(192, 0, 2, 9)));
        assert_eq!(decoded.client_mac(), MAC);
        assert_eq!(decoded.xid, 7);
        assert_eq!(decoded.option(55), Some(vec![1u8, 3, 6, 51, 54]));
    }

    #[test]
    fn offer_with_options_round_trips() {
        let msg = DhcpMessage::reply(
            Op::BootReply,
            MessageType::Offer,
            9,
            MAC,
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 1),
        )
        .with_option(DhcpOption::SubnetMask(Ipv4Addr::new(255, 255, 255, 0)))
        .with_option(DhcpOption::Router(Ipv4Addr::new(192, 0, 2, 1)))
        .with_option(DhcpOption::DnsServer(Ipv4Addr::new(192, 0, 2, 1)))
        .with_option(DhcpOption::LeaseTime(3600));
        let decoded = DhcpMessage::decode(&msg.encode()).expect("decode");
        assert_eq!(decoded.yiaddr, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(decoded.server_identifier(), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(decoded.subnet_mask(), Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(decoded.routers(), vec![Ipv4Addr::new(192, 0, 2, 1)]);
        assert_eq!(decoded.dns_servers(), vec![Ipv4Addr::new(192, 0, 2, 1)]);
        assert_eq!(decoded.lease_time(), Some(3600));
    }

    #[test]
    fn ethernet_padding_after_end_is_ignored() {
        let mut bytes = DhcpMessage::discover(1, MAC, None).encode();
        bytes.extend_from_slice(&[0u8; 16]);
        let decoded = DhcpMessage::decode(&bytes).expect("decode");
        assert_eq!(decoded.message_type(), Some(MessageType::Discover));
    }

    #[test]
    fn unknown_options_are_preserved() {
        let msg = DhcpMessage::new(Op::BootRequest, 3, MAC)
            .with_option(DhcpOption::Unknown { code: 240, data: vec![1, 2, 3] });
        let decoded = DhcpMessage::decode(&msg.encode()).expect("decode");
        assert_eq!(decoded.option(240), Some(vec![1u8, 2, 3]));
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        assert!(matches!(
            DhcpMessage::decode(&[0u8; 20]),
            Err(DhcpError::TruncatedHeader(20))
        ));
        let mut bytes = DhcpMessage::discover(1, MAC, None).encode();
        bytes[236] = 0;
        assert!(matches!(DhcpMessage::decode(&bytes), Err(DhcpError::MagicCookie)));
        let mut bytes = DhcpMessage::discover(1, MAC, None).encode();
        bytes.truncate(bytes.len() - 2);
        assert!(matches!(DhcpMessage::decode(&bytes), Err(DhcpError::TruncatedOption(_))));
    }

    #[test]
    fn request_carries_server_and_requested_ip() {
        let msg = DhcpMessage::request(
            42,
            MAC,
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(10, 0, 0, 1),
        );
        let decoded = DhcpMessage::decode(&msg.encode()).expect("decode");
        assert_eq!(decoded.message_type(), Some(MessageType::Request));
        assert_eq!(decoded.requested_ip(), Some(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(decoded.server_identifier(), Some(Ipv4Addr::new(10, 0, 0, 1)));
    }
}
