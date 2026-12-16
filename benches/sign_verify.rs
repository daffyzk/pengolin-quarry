//! Signature size and sign / verify time per configuration.
//!
//! `cargo bench` prints a Markdown table. Plain timing loop (median of N runs), no
//! external harness, so the numbers are indicative rather than statistically rigorous.

use std::time::Instant;

use pengolin_quarry::config::{EF4, EF8};
use pengolin_quarry::params::Params;
use pengolin_quarry::{Hiding, NonHiding, ProofMode, keygen, sign_with, verify_with};
use rand::SeedableRng;
use rand::rngs::StdRng;

const RUNS: usize = 15;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn bench<M: ProofMode>(p: &Params) {
    let mut rng = StdRng::seed_from_u64(42);
    let (sk, pk) = keygen(&mut rng);
    let msg = b"benchmark message";
    let mut sign_ms = Vec::new();
    let mut verify_ms = Vec::new();
    let mut size = 0;
    for _ in 0..RUNS {
        let t = Instant::now();
        let sig = sign_with::<M, _>(p, &sk, &pk, msg, &mut rng).unwrap();
        sign_ms.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        verify_with::<M>(p, &pk, msg, &sig).unwrap();
        verify_ms.push(t.elapsed().as_secs_f64() * 1e3);
        size = sig.0.len();
    }
    println!(
        "| {} | {} | {} | {} | {:.1} | {:.2} |",
        M::NAME,
        1usize << p.log_height(M::EXT_DEGREE),
        p.num_queries,
        size,
        median(sign_ms),
        median(verify_ms)
    );
}

fn main() {
    // `cargo bench` passes `--bench`; ignore arguments.
    println!("| config | trace rows | queries | signature (bytes) | sign (ms) | verify (ms) |");
    println!("|---|---|---|---|---|---|");
    let d = Params::DEFAULT;
    // Same trace height for every config so the comparison is like for like:
    // the default (both bounds, 512 rows), then the library-only minimum (128 rows).
    for log_h in [d.min_log_height(8), d.library_min_log_height(8)] {
        let p = Params {
            log_trace_height: Some(log_h),
            ..d
        };
        bench::<Hiding<EF4>>(&p);
        bench::<Hiding<EF8>>(&p);
        bench::<NonHiding<EF4>>(&p);
        bench::<NonHiding<EF8>>(&p);
    }
}
