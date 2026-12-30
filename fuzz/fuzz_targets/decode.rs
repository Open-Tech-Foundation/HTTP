//! Decodes arbitrary bytes as a response body in one of the four codings: a
//! malformed body is an error, never a panic, output past the limit, or a
//! different result when the body arrives in other pieces.
#![no_main]

use libfuzzer_sys::{fuzz_mutator, fuzz_target};
use otf_http_fuzz::{generate, mutate, record};

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    mutate(data, size, max_size, seed, generate::coded_body)
});

fuzz_target!(|input: &[u8]| {
    // Reached: some of the body was decoded.
    record(otf_http_client::fuzzing::decode(input));
});
