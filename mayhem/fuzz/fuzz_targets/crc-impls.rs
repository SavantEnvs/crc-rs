//! Differential: every table implementation (NoTable, Table<1>, <4>, <16>) must agree on
//! checksum and digest for every catalog algorithm and arbitrary data.
#![no_main]
use crc::*;
use libfuzzer_sys::{fuzz_target, Corpus};

include!("../algs.rs");

macro_rules! diff {
    ($w:ty, $algs:expr, $idx:expr, $data:expr) => {{
        let alg: &'static Algorithm<$w> = &$algs[$idx % $algs.len()];
        let base = Crc::<$w, NoTable>::new(alg);
        let expected = base.checksum($data);
        assert_eq!(Crc::<$w, Table<1>>::new(alg).checksum($data), expected);
        assert_eq!(Crc::<$w, Table<4>>::new(alg).checksum($data), expected);
        let t16 = Crc::<$w, Table<16>>::new(alg);
        assert_eq!(t16.checksum($data), expected);
        let mut d = t16.digest();
        d.update($data);
        assert_eq!(d.finalize(), expected);
    }};
}

fuzz_target!(|data: &[u8]| -> Corpus {
    if data.len() < 2 {
        return Corpus::Reject;
    }
    let idx = data[1] as usize;
    let body = &data[2..];
    match data[0] % 5 {
        0 => diff!(u8, U8_ALGORITHMS, idx, body),
        1 => diff!(u16, U16_ALGORITHMS, idx, body),
        2 => diff!(u32, U32_ALGORITHMS, idx, body),
        3 => diff!(u64, U64_ALGORITHMS, idx, body),
        _ => diff!(u128, U128_ALGORITHMS, idx, body),
    }
    Corpus::Keep
});
