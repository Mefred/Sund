//! Internet checksum (RFC 1071) used by IPv4, ICMP, TCP and UDP.

/// Computes the 16-bit ones-complement checksum over `data`.
///
/// If the byte length is odd, the final byte is padded with zero. The
/// returned value is already complemented; a header whose checksum field
/// is pre-zeroed yields the value to store in that field.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = sum_words(data);
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Verifies `data` whose checksum field is already included: valid data
/// sums to `0xFFFF` (complement zero).
pub fn checksum_ok(data: &[u8]) -> bool {
    internet_checksum(data) == 0
}

/// Computes the TCP/UDP checksum including the pseudo-header.
///
/// `src`/`dst` are network-order address octets (4 for IPv4, 16 for IPv6),
/// `protocol` is the IP protocol number, and `payload` is the UDP/TCP
/// segment *including* its own header with the checksum field zeroed.
pub fn pseudo_header_checksum(
    src: &[u8],
    dst: &[u8],
    protocol: u8,
    payload: &[u8],
) -> u16 {
    debug_assert_eq!(src.len(), dst.len());
    let mut sum = sum_words(src);
    sum = (sum & 0xFFFF) + (sum >> 16);
    let mut total = sum + sum_words(dst);
    total = (total & 0xFFFF) + (total >> 16);
    // Protocol (padded) and payload length.
    total += ((protocol as u32) << 8) + (payload.len() as u32 & 0xFFFF);
    total = (total & 0xFFFF) + (total >> 16);

    let mut full = Vec::with_capacity(payload.len());
    full.extend_from_slice(payload);
    if full.len() % 2 == 1 {
        full.push(0);
    }
    total += sum_words(&full);
    while total >> 16 != 0 {
        total = (total & 0xFFFF) + (total >> 16);
    }
    !(total as u16)
}

fn sum_words(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [odd] = chunks.remainder() {
        sum += u16::from_be_bytes([*odd, 0]) as u32;
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // The worked example from RFC 1071 section 3.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&data), 0x220d);
    }

    #[test]
    fn checksum_roundtrip() {
        let mut hdr = [0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x00, 0x00, 0x40, 0x01, 0, 0,
                       10, 0, 0, 1, 10, 0, 0, 2];
        let cks = internet_checksum(&hdr);
        hdr[10..12].copy_from_slice(&cks.to_be_bytes());
        assert!(checksum_ok(&hdr));
    }

    #[test]
    fn odd_length_is_padded() {
        let data = [0x01, 0x02, 0x03];
        // 0x0102 + 0x0300 = 0x0402, complement = 0xfbfd
        assert_eq!(internet_checksum(&data), 0xfbfd);
    }

    #[test]
    fn pseudo_header_matches_known_value() {
        // UDP over IPv4: src 10.0.0.1 dst 10.0.0.2, protocol 17,
        // 8-byte UDP header (len 8, checksum zero).
        // Pseudo sum 0x1403 + proto/len 0x1108 + header 0x0072 = 0x257d,
        // complement 0xda82.
        let udp = [0x00, 0x35, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00];
        let cks = pseudo_header_checksum(&[10, 0, 0, 1], &[10, 0, 0, 2], 17, &udp);
        assert_eq!(cks, 0xda82);
    }
}
