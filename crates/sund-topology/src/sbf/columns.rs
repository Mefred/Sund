//! Integer columns. Every candidate includes its own decoding metadata.
use super::*;

pub(super) fn width(v: u64) -> u8 {
    (64 - v.leading_zeros()) as u8
}
pub(super) fn pack(out: &mut Vec<u8>, values: impl IntoIterator<Item = u64>, bits: u8) {
    let (mut word, mut used) = (0u128, 0u8);
    for n in values {
        word |= (n as u128) << used;
        used += bits;
        while used >= 8 {
            out.push(word as u8);
            word >>= 8;
            used -= 8;
        }
    }
    if used > 0 {
        out.push(word as u8)
    }
}
pub(super) fn unpack(r: &mut Reader, n: usize, bits: u8) -> Result<Vec<u64>> {
    if bits > 63 {
        return Err("invalid column width");
    }
    let (mut word, mut used) = (0u128, 0u8);
    let mut col = Vec::with_capacity(n);
    for _ in 0..n {
        while used < bits {
            word |= (r.byte()? as u128) << used;
            used += 8;
        }
        col.push(word as u64 & ((1u64 << bits) - 1));
        word >>= bits;
        used -= bits;
    }
    if word != 0 {
        return Err("nonzero padding");
    }
    Ok(col)
}
fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b)
    }
    a
}
fn zig(x: i64) -> u64 {
    ((x << 1) ^ (x >> 63)) as u64
}
fn unzig(x: u64) -> i64 {
    ((x >> 1) as i64) ^ -((x & 1) as i64)
}
pub(super) fn axis(values: &[i32]) -> Vec<u8> {
    let origin = i64::from(values[0]);
    let mut head = vec![];
    put(&mut head, zig(origin));
    let steps: Vec<_> = values
        .windows(2)
        .map(|p| i64::from(p[1]) - i64::from(p[0]))
        .collect();
    let mut best = vec![0];
    for &x in &steps {
        put(&mut best, zig(x))
    }
    let scale = steps.iter().fold(0, |a, x| gcd(a, x.unsigned_abs())).max(1);
    if steps.iter().all(|v| v == &steps[0]) {
        let mut linear = vec![1];
        put(&mut linear, zig(steps.first().copied().unwrap_or(0)));
        if linear.len() < best.len() {
            best = linear
        }
    }
    for (mode, base) in [(2, 1), (3, scale)] {
        let data: Vec<_> = steps.iter().map(|x| zig(x / base as i64)).collect();
        let bits = width(data.iter().copied().max().unwrap_or(0));
        let mut candidate = vec![mode, bits];
        if mode == 3 {
            put(&mut candidate, base)
        }
        pack(&mut candidate, data, bits);
        if candidate.len() < best.len() {
            best = candidate
        }
    }
    // Repeated strides, with sparse overrides at row boundaries.
    if let Some(&stride) = steps.first() {
        let mut sparse = vec![4];
        put(&mut sparse, zig(stride));
        let mut previous = 0;
        for (j, &step) in steps.iter().enumerate() {
            if step != stride {
                put(&mut sparse, (j + 1 - previous) as u64);
                put(&mut sparse, zig(step));
                previous = j + 1;
            }
        }
        sparse.push(0);
        if sparse.len() < best.len() {
            best = sparse
        }
    }
    head.extend(best);
    head
}
pub(super) fn read_axis(r: &mut Reader, n: usize) -> Result<Vec<i32>> {
    let mut x = unzig(r.var()?);
    let mut values = vec![i32::try_from(x).map_err(|_| "origin")?];
    let mode = r.byte()?;
    let (mut scale, mut data) = (1i64, Vec::new());
    match mode {
        0 => {
            for _ in 1..n {
                data.push(r.var()?)
            }
        }
        1 => data = vec![r.var()?; n - 1],
        2 | 3 => {
            let bits = r.byte()?;
            if mode == 3 {
                scale = r.count(u32::MAX as usize)? as i64;
                if scale == 0 {
                    return Err("scale");
                }
            }
            data = unpack(r, n - 1, bits)?;
        }
        4 => {
            data = vec![r.var()?; n - 1];
            let mut index = 0;
            loop {
                let gap = r.count(n - 1 - index)?;
                if gap == 0 {
                    break;
                }
                index += gap;
                data[index - 1] = r.var()?;
            }
        }
        _ => return Err("axis mode"),
    }
    for v in data {
        x = unzig(v)
            .checked_mul(scale)
            .and_then(|v| x.checked_add(v))
            .ok_or("delta overflow")?;
        values.push(i32::try_from(x).map_err(|_| "coordinate overflow")?);
    }
    Ok(values)
}

/// A flat packed pair stream or two independently encoded integer columns.
pub(super) fn pairs(out: &mut Vec<u8>, v: &[u64], bits: u8) {
    let mut packed = vec![0];
    pack(&mut packed, v.iter().copied(), bits);
    let mut split = vec![1];
    for offset in 0..2 {
        let col: Vec<_> = v
            .iter()
            .skip(offset)
            .step_by(2)
            .map(|&x| x as i32)
            .collect();
        split.extend(axis(&col));
    }
    out.extend(if split.len() < packed.len() {
        split
    } else {
        packed
    });
}
pub(super) fn read_pairs(r: &mut Reader, n: usize, bits: u8) -> Result<Vec<u64>> {
    match r.byte()? {
        0 => unpack(r, n * 2, bits),
        1 => Ok(read_axis(r, n)?
            .into_iter()
            .zip(read_axis(r, n)?)
            .flat_map(|(a, b)| [a as u64, b as u64])
            .collect()),
        _ => Err("bad pair mode"),
    }
}
