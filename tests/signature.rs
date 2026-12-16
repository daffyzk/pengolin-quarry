#![allow(
    deprecated,
    reason = "p3-poseidon2-air column structs are deprecated upstream"
)]

//! Stage 1: keygen / sign / verify, negative tests and Fiat-Shamir message binding.

use p3_matrix::Matrix;
use pengolin_quarry::air::{HALF_FULL_ROUNDS, P2Cols, PK_LEN, PreimageAir};
use pengolin_quarry::config::{EF4, EF8};
use pengolin_quarry::params::Params;
use pengolin_quarry::recording::Event;
use pengolin_quarry::*;
use rand::SeedableRng;
use rand::rngs::StdRng;

const MSG: &[u8] = b"post-quantum hello";

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

fn roundtrip<M: ProofMode>() {
    let p = Params::DEFAULT;
    let mut r = rng(1);
    let (sk, pk) = keygen(&mut r);
    let sig = sign_with::<M, _>(&p, &sk, &pk, MSG, &mut r).unwrap();
    verify_with::<M>(&p, &pk, MSG, &sig).unwrap();
}

#[test]
fn roundtrip_hiding_ef4() {
    roundtrip::<Hiding<EF4>>();
}
#[test]
fn roundtrip_hiding_ef8() {
    roundtrip::<Hiding<EF8>>();
}
#[test]
fn roundtrip_non_hiding_ef4() {
    roundtrip::<NonHiding<EF4>>();
}
#[test]
fn roundtrip_non_hiding_ef8() {
    roundtrip::<NonHiding<EF8>>();
}

#[test]
fn default_api() {
    let mut r = rng(2);
    let (sk, pk) = keygen(&mut r);
    let sig = sign(&sk, &pk, MSG, &mut r);
    assert!(verify(&pk, MSG, &sig));
    assert!(!verify(&pk, b"other", &sig));
}

#[test]
fn air_matches_native_permutation() {
    let mut r = rng(3);
    let (sk, pk) = keygen(&mut r);
    let air = PreimageAir::default();
    let trace = air.generate_trace(&sk.0, 3, 0);
    let row0: Vec<_> = trace.row(0).unwrap().into_iter().collect();
    let cols: &P2Cols<_> = std::borrow::Borrow::borrow(&row0[..]);
    assert_eq!(
        cols.ending_full_rounds[HALF_FULL_ROUNDS - 1].post[..PK_LEN],
        pk.0
    );
    assert_eq!(cols.inputs[..8], sk.0);
}

#[test]
fn key_mismatch_is_refused() {
    let mut r = rng(4);
    let (sk, _) = keygen(&mut r);
    let (_, other_pk) = keygen(&mut r);
    let err = sign_with::<Hiding<EF4>, _>(&Params::DEFAULT, &sk, &other_pk, MSG, &mut r);
    assert!(matches!(err, Err(Error::KeyMismatch)));
}

#[test]
fn signing_is_randomized() {
    let p = Params::DEFAULT;
    let mut r = rng(5);
    let (sk, pk) = keygen(&mut r);
    let a = sign_with::<Hiding<EF4>, _>(&p, &sk, &pk, MSG, &mut r).unwrap();
    let b = sign_with::<Hiding<EF4>, _>(&p, &sk, &pk, MSG, &mut r).unwrap();
    assert_ne!(a, b);
}

mod negative {
    use super::*;

    fn setup() -> (Params, PublicKey, Signature) {
        let p = Params::DEFAULT;
        let mut r = rng(6);
        let (sk, pk) = keygen(&mut r);
        let sig = sign_with::<Hiding<EF4>, _>(&p, &sk, &pk, MSG, &mut r).unwrap();
        (p, pk, sig)
    }

    #[test]
    fn wrong_message() {
        let (p, pk, sig) = setup();
        assert!(verify_with::<Hiding<EF4>>(&p, &pk, b"post-quantum hellp", &sig).is_err());
    }

    #[test]
    fn wrong_pk() {
        let (p, _, sig) = setup();
        let (_, other) = keygen(&mut rng(99));
        assert!(verify_with::<Hiding<EF4>>(&p, &other, MSG, &sig).is_err());
    }

    #[test]
    fn flipped_byte() {
        let (p, pk, sig) = setup();
        let n = sig.0.len();
        // Flip one byte at a spread of positions: each tampered signature must be rejected.
        for k in 0..32 {
            let mut bad = sig.clone();
            let i = k * n / 32 + 7;
            bad.0[i.min(n - 1)] ^= 0x01;
            assert!(
                verify_with::<Hiding<EF4>>(&p, &pk, MSG, &bad).is_err(),
                "flip at byte {i} accepted"
            );
        }
    }

    #[test]
    fn non_hiding_proof_to_hiding_verifier() {
        let p = Params::DEFAULT;
        let mut r = rng(7);
        let (sk, pk) = keygen(&mut r);
        let sig = sign_with::<NonHiding<EF4>, _>(&p, &sk, &pk, MSG, &mut r).unwrap();
        assert!(verify_with::<Hiding<EF4>>(&p, &pk, MSG, &sig).is_err());
    }

    #[test]
    fn wrong_params() {
        let (p, pk, sig) = setup();
        let q = Params {
            num_queries: p.num_queries + 1,
            ..p
        };
        assert!(verify_with::<Hiding<EF4>>(&q, &pk, MSG, &sig).is_err());
    }
}

/// The first Fiat-Shamir challenge (alpha) is drawn after the public values are observed,
/// so changing only `msg_digest` must change it.
fn first_challenge<M: ProofMode>(msg: &[u8]) -> Vec<pengolin_quarry::config::Val> {
    let p = Params::DEFAULT;
    // Same seed for both messages: identical key and identical masks, so the trace
    // commitment is identical and only the message differs.
    let mut r = rng(8);
    let (sk, pk) = keygen(&mut r);
    let sig = sign_with::<M, _>(&p, &sk, &pk, msg, &mut r).unwrap();
    let pv = public_values(&pk, &msg_digest(msg));
    let events = M::verify_recording(&p, &pv, &sig.0).unwrap();
    let Event::Elem(first) = &events[0] else {
        panic!("first challenge should be a field element")
    };
    first.clone()
}

#[test]
fn message_moves_first_challenge() {
    assert_ne!(
        first_challenge::<NonHiding<EF4>>(b"a"),
        first_challenge::<NonHiding<EF4>>(b"b")
    );
    assert_ne!(
        first_challenge::<Hiding<EF4>>(b"a"),
        first_challenge::<Hiding<EF4>>(b"b")
    );
    // And it is a pure function of the transcript.
    assert_eq!(
        first_challenge::<NonHiding<EF4>>(b"a"),
        first_challenge::<NonHiding<EF4>>(b"a")
    );
}

#[test]
fn msg_digest_is_injective_on_padding() {
    assert_ne!(msg_digest(b""), msg_digest(b"\0"));
    assert_ne!(msg_digest(b"ab"), msg_digest(b"ab\0"));
    assert_ne!(msg_digest(&[0; 24]), msg_digest(&[0; 25]));
}

/// Real keys and signatures use an RNG seeded from the OS (the README example).
#[test]
fn os_rng_example() {
    use rand::rngs::SysRng;
    let mut rng = StdRng::try_from_rng(&mut SysRng).unwrap();
    let (sk, pk) = keygen(&mut rng);
    let sig = sign(&sk, &pk, b"msg", &mut rng);
    assert!(verify(&pk, b"msg", &sig));
}
