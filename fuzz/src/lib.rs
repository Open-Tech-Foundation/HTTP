//! What the fuzz targets share: the count of inputs that got as far as what
//! a target is for, and a mutator that also writes well-formed messages.
#![forbid(unsafe_code)]

pub mod generate;

use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Tally {
    inputs: u64,
    reached: u64,
    printed: Option<Instant>,
}

static TALLY: Mutex<Tally> = Mutex::new(Tally {
    inputs: 0,
    reached: 0,
    printed: None,
});

/// Counts an input, and whether it reached what the target tests. The totals
/// go to stderr about once a second, as libFuzzer ends the process without a
/// chance to do it last. `scripts/fuzz.sh` fails a target under a fifth.
pub fn record(reached: bool) {
    let mut tally = TALLY.lock().unwrap();
    tally.inputs += 1;
    tally.reached += u64::from(reached);
    if tally
        .printed
        .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
    {
        tally.printed = Some(Instant::now());
        eprintln!(
            "reach: {} of {} inputs, {}%",
            tally.reached,
            tally.inputs,
            tally.reached * 100 / tally.inputs
        );
    }
}

/// A target's mutator. Blind mutation almost never writes a whole head, chunk
/// or field block, so a target using only that tests the refusals at the front
/// of a parser and little behind them. One input in three is a message from
/// `generate`, one in six such a message damaged by libFuzzer's own mutation,
/// and the rest are libFuzzer's mutations of the corpus.
pub fn mutate(
    data: &mut [u8],
    size: usize,
    max_size: usize,
    seed: u32,
    generate: fn(&mut generate::Rng) -> Vec<u8>,
) -> usize {
    let mut rng = generate::Rng::new(seed);
    let choice = rng.below(6);
    if choice < 3 {
        let message = generate(&mut rng);
        if message.len() <= max_size {
            data[..message.len()].copy_from_slice(&message);
            if choice < 2 {
                return message.len();
            }
            return libfuzzer_sys::fuzzer_mutate(data, message.len(), max_size);
        }
    }
    libfuzzer_sys::fuzzer_mutate(data, size, max_size)
}
