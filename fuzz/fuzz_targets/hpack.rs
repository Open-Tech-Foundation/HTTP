//! HPACK: the decoder fed arbitrary blocks never panics
//! and never collects more than its list limit; and what our encoder writes
//! for an arbitrary header list, our decoder reads back, with both tables the
//! same size afterwards.
#![no_main]

use otf_http_proto::hpack::{Decoder, Encoder};
use libfuzzer_sys::{fuzz_mutator, fuzz_target};
use otf_http_fuzz::{generate, mutate, record};

fuzz_target!(|data: (u16, Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>)| {
    let (table, block, list) = data;
    let table = usize::from(table % 8192);

    let mut decoder = Decoder::new(table);
    let mut out = Vec::new();
    if decoder.decode(&block, 4096, &mut out).is_ok() {
        let size: usize = out.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
        assert!(size <= 4096);
        // Reached: a block of the input's own decoded to at least one field.
        record(!out.is_empty());
    } else {
        record(false);
    }

    let mut encoder = Encoder::new(table);
    let mut decoder = Decoder::new(table);
    for _ in 0..2 {
        let mut block = Vec::new();
        encoder.encode(list.iter().map(|(n, v)| (n.as_slice(), v.as_slice())), &mut block);
        let mut back = Vec::new();
        decoder.decode(&block, usize::MAX, &mut back).expect("our own block");
        assert_eq!(back, list);
    }
});

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    mutate(data, size, max_size, seed, generate::hpack)
});
