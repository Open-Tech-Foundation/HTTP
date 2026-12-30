//! Reads arbitrary bytes as a proxy's answer to `CONNECT`, a byte at a time and
//! no further than the end of its head.
#![no_main]

use libfuzzer_sys::{fuzz_mutator, fuzz_target};
use otf_http_fuzz::{generate, mutate, record};

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    mutate(data, size, max_size, seed, generate::connect_answer)
});

fuzz_target!(|input: &[u8]| {
    // Reached: a whole head with a status.
    record(otf_http_net::fuzzing::connect_answer(input));
});
