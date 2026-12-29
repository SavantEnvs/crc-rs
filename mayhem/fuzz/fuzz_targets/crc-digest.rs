//! Incremental Digest::update over fuzz-chosen split points must equal the one-shot checksum;
//! cloned digests are independent.
#![no_main]
use crc::*;
use libfuzzer_sys::{fuzz_target, Corpus};

include!("../algs.rs");

macro_rules! split {
    ($w:ty, $algs:expr, $idx:expr, $a:expr, $b:expr, $data:expr) => {{
        let alg: &'static Algorithm<$w> = &$algs[$idx % $algs.len()];
        let crc = Crc::<$w, Table<4>>::new(alg);
        let expected = crc.checksum($data);
        let n = $data.len();
        let (mut i, mut j) = ($a % (n + 1), $b % (n + 1));
        if i > j {
            core::mem::swap(&mut i, &mut j);
        }
        let mut d = crc.digest();
        d.update(&$data[..i]);
        let snapshot = d.clone();
        d.update(&$data[i..j]);
        d.update(&$data[j..]);
        assert_eq!(d.finalize(), expected);
        let mut s = snapshot;
        s.update(&$data[i..]);
        assert_eq!(s.finalize(), expected);
        // digest_with_initial(algorithm init) is the same as digest()
        let mut e = crc.digest_with_initial(alg.init);
        e.update($data);
        assert_eq!(e.finalize(), expected);
    }};
}

fuzz_target!(|data: &[u8]| -> Corpus {
    if data.len() < 6 {
        return Corpus::Reject;
    }
    let idx = data[1] as usize;
    let a = u16::from_le_bytes([data[2], data[3]]) as usize;
    let b = u16::from_le_bytes([data[4], data[5]]) as usize;
    let body = &data[6..];
    match data[0] % 5 {
        0 => split!(u8, U8_ALGORITHMS, idx, a, b, body),
        1 => split!(u16, U16_ALGORITHMS, idx, a, b, body),
        2 => split!(u32, U32_ALGORITHMS, idx, a, b, body),
        3 => split!(u64, U64_ALGORITHMS, idx, a, b, body),
        _ => split!(u128, U128_ALGORITHMS, idx, a, b, body),
    }
    Corpus::Keep
});
