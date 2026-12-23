//! Optional static Huffman column for mixed hardware runs. Retain all model
//! and name bytes verbatim. The regular format still wins for long groups.
use super::*;

pub(super) fn candidate(raw: &[u8], offsets: &[usize]) -> Option<Vec<u8>> {
    if offsets.len() < 2 {
        return None;
    }
    let mut b = raw[..offsets[0]].to_vec();
    b[3] |= 4;
    put(&mut b, offsets.len() as u64);
    let mut bits = 0;
    for &i in offsets {
        let kind = raw[i] & 3;
        // In transmission order PC=0, switch=10, router=11.
        let (code, len) = match kind {
            0 => (0, 1),
            1 => (1, 2),
            2 => (3, 2),
            _ => return None, // The legacy prefix code has no hub symbol.
        };
        let flags = (raw[i] >> 2) | (u8::from(raw[i + 1] == 1) << 3);
        let tag = code | (flags << len);
        for j in 0..len + 4 {
            if bits % 8 == 0 {
                b.push(0);
            }
            *b.last_mut().unwrap() |= ((tag >> j) & 1) << (bits % 8);
            bits += 1;
        }
    }
    for (k, &i) in offsets.iter().enumerate() {
        let start = i + 1 + usize::from(raw[i + 1] == 1);
        b.extend_from_slice(&raw[start..offsets.get(k + 1).copied().unwrap_or(raw.len())]);
    }
    (b.len() <= LIMIT).then_some(b)
}

pub(super) fn read(r: &mut Reader, count: usize) -> Result<Vec<(u8, bool)>> {
    let n = r.count(count)?;
    if n == 0 {
        return Err("empty run column");
    }
    let mut runs = Vec::with_capacity(n);
    let (mut byte, mut left) = (0u8, 0u8);
    let mut bit = || -> Result<u8> {
        if left == 0 {
            byte = r.byte()?;
            left = 8;
        }
        left -= 1;
        let value = byte & 1;
        byte >>= 1;
        Ok(value)
    };
    for _ in 0..n {
        let kind = if bit()? == 0 { 0 } else { 1 + bit()? };
        let tag = kind | (bit()? << 2) | (bit()? << 3) | (bit()? << 4);
        runs.push((tag, bit()? == 1));
    }
    if byte != 0 {
        return Err("nonzero run padding");
    }
    Ok(runs)
}
