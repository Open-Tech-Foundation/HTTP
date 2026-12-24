//! Reads arbitrary bytes as a DNS response. Every count and length in a
//! response is untrusted, names compress through pointers that could loop or
//! point past the end, and each record type has its own layout.
#![no_main]

use libfuzzer_sys::{fuzz_mutator, fuzz_target};
use otf_http_fuzz::{generate, mutate, record};

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    mutate(data, size, max_size, seed, generate::dns_response)
});

fuzz_target!(|input: &[u8]| {
    // Reached: a response with at least one record of the type it asks for.
    record(otf_http_net::fuzzing::dns_response(input));
});
