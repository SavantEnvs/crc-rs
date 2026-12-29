//! User-defined Algorithm<W> (width/poly/init/refin/refout/xorout from the input) through
//! table generation and checksum; all implementations must agree.
//! Precondition (crc-catalog's Algorithm docs): `width` is the CRC width in bits, so
//! 1 <= width <= bits(W) and poly/init/xorout fit in `width` bits; other inputs are rejected.
#![no_main]
use crc::*;
use libfuzzer_sys::{fuzz_target, Corpus};

macro_rules! custom {
    ($w:ty, $bits:expr, $width:expr, $refin:expr, $refout:expr, $p:expr, $i:expr, $x:expr, $data:expr) => {{
        let width: u8 = $width;
        if width == 0 || width as u32 > $bits {
            return Corpus::Reject;
        }
        let fits = |v: u128| width as u32 >= 128 || v >> width == 0;
        if !fits($p) || !fits($i) || !fits($x) {
            return Corpus::Reject;
        }
        // `Crc::new` wants a `&'static Algorithm`; hand it a raw allocation and reclaim it below,
        // after every `Crc` borrowing it is dropped, so nothing is kept between inputs.
        let raw: *mut Algorithm<$w> = Box::into_raw(Box::new(Algorithm {
            width,
            poly: $p as $w,
            init: $i as $w,
            refin: $refin,
            refout: $refout,
            xorout: $x as $w,
            check: 0,
            residue: 0,
        }));
        {
        // SAFETY: `raw` is a live allocation until the `Box::from_raw` below; no `Crc` outlives this block.
        let alg: &'static Algorithm<$w> = unsafe { &*raw };
        let expected = Crc::<$w, NoTable>::new(alg).checksum($data);
        assert_eq!(Crc::<$w, Table<1>>::new(alg).checksum($data), expected);
        assert_eq!(Crc::<$w, Table<16>>::new(alg).checksum($data), expected);
        let c = Crc::<$w, Table<4>>::new(alg);
        let mut d = c.digest();
        d.update($data);
        assert_eq!(d.finalize(), expected);
        }
        // SAFETY: all borrows of `raw` ended with the block above.
        drop(unsafe { Box::from_raw(raw) });
    }};
}

fn u128_at(d: &[u8], o: usize) -> u128 {
    u128::from_le_bytes(d[o..o + 16].try_into().unwrap())
}

fuzz_target!(|data: &[u8]| -> Corpus {
    if data.len() < 3 + 48 {
        return Corpus::Reject;
    }
    let width = data[1];
    let refin = data[2] & 1 != 0;
    let refout = data[2] & 2 != 0;
    let (p, i, x) = (u128_at(data, 3), u128_at(data, 19), u128_at(data, 35));
    let body = &data[51..];
    match data[0] % 5 {
        0 => custom!(u8, 8, width, refin, refout, p, i, x, body),
        1 => custom!(u16, 16, width, refin, refout, p, i, x, body),
        2 => custom!(u32, 32, width, refin, refout, p, i, x, body),
        3 => custom!(u64, 64, width, refin, refout, p, i, x, body),
        _ => custom!(u128, 128, width, refin, refout, p, i, x, body),
    }
    Corpus::Keep
});
