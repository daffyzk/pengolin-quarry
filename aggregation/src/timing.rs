//! Median-of-N wall-clock timing.

use std::time::{Duration, Instant};

/// Run `f` `reps` times (after one warm-up) and return the last result and the median time.
pub fn median<T>(reps: usize, mut f: impl FnMut() -> T) -> (T, Duration) {
    let mut out = f();
    let mut ts: Vec<Duration> = (0..reps)
        .map(|_| {
            let t = Instant::now();
            out = f();
            t.elapsed()
        })
        .collect();
    ts.sort();
    (out, ts[ts.len() / 2])
}
