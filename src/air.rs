//! The preimage AIR: "I know `sk` such that the first 8 outputs of
//! `Poseidon2([sk_0..sk_7, DOMAIN_TAG, 0, ..., 0])` equal `pk`".
//!
//! One Poseidon2 permutation per row, reusing `p3-poseidon2-air` for the round columns.
//! Row 0 holds the real permutation; boundary constraints pin its input lanes 8..16
//! and its first 8 outputs. Every other row is a valid permutation of the all-zero
//! input (padding), which the round constraints check like any other row.
#![allow(
    deprecated,
    reason = "p3-poseidon2-air is deprecated upstream but still the canonical Poseidon2 AIR at the pinned commit"
)]

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
    KOALABEAR_S_BOX_DEGREE, KoalaBear,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{Poseidon2Air, Poseidon2Cols, RoundConstants, generate_trace_rows};

use crate::params::DOMAIN_TAG_KEY;

pub const WIDTH: usize = 16;
pub const SBOX_DEGREE: u64 = KOALABEAR_S_BOX_DEGREE;
pub const SBOX_REGISTERS: usize = 0;
pub const HALF_FULL_ROUNDS: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
pub const PARTIAL_ROUNDS: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16;

/// Secret key length in field elements.
pub const SK_LEN: usize = 8;
/// Public key length in field elements.
pub const PK_LEN: usize = 8;
/// Message digest length in field elements.
pub const DIGEST_LEN: usize = 8;
/// Public values: `pk || msg_digest`.
pub const NUM_PUBLIC_VALUES: usize = PK_LEN + DIGEST_LEN;

pub type P2Air = Poseidon2Air<
    KoalaBear,
    GenericPoseidon2LinearLayersKoalaBear,
    WIDTH,
    SBOX_DEGREE,
    SBOX_REGISTERS,
    HALF_FULL_ROUNDS,
    PARTIAL_ROUNDS,
>;

pub type P2Cols<T> =
    Poseidon2Cols<T, WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>;

/// Plonky3's canonical KoalaBear width-16 constants, the same ones
/// `default_koalabear_poseidon2_16()` uses natively.
pub fn round_constants() -> RoundConstants<KoalaBear, WIDTH, HALF_FULL_ROUNDS, PARTIAL_ROUNDS> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_16_INTERNAL,
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

pub fn domain_tag() -> KoalaBear {
    KoalaBear::from_u32(DOMAIN_TAG_KEY)
}

/// The permutation input the key derivation uses.
pub fn key_input(sk: &[KoalaBear; SK_LEN]) -> [KoalaBear; WIDTH] {
    let mut input = [KoalaBear::ZERO; WIDTH];
    input[..SK_LEN].copy_from_slice(sk);
    input[SK_LEN] = domain_tag();
    input
}

#[derive(Clone)]
pub struct PreimageAir {
    inner: P2Air,
}

impl Default for PreimageAir {
    fn default() -> Self {
        Self {
            inner: P2Air::new(round_constants()),
        }
    }
}

impl PreimageAir {
    /// Number of trace columns.
    pub fn width(&self) -> usize {
        <P2Air as BaseAir<KoalaBear>>::width(&self.inner)
    }

    /// Build the trace: row 0 proves `Poseidon2(key_input(sk))`, the remaining
    /// `2^log_height - 1` rows are valid permutations of the zero state.
    pub fn generate_trace(
        &self,
        sk: &[KoalaBear; SK_LEN],
        log_height: usize,
        extra_capacity_bits: usize,
    ) -> RowMajorMatrix<KoalaBear> {
        let n = 1usize << log_height;
        let mut inputs = vec![[KoalaBear::ZERO; WIDTH]; n];
        inputs[0] = key_input(sk);
        generate_trace_rows::<
            KoalaBear,
            GenericPoseidon2LinearLayersKoalaBear,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >(inputs, &round_constants(), extra_capacity_bits)
    }
}

/// Column index of input lane `i` (so `sk_i` lives at row 0, column `input_col(i)`).
pub const fn input_col(i: usize) -> usize {
    // `inputs` is the first field of the `repr(C)` column struct.
    i
}

impl BaseAir<KoalaBear> for PreimageAir {
    fn width(&self) -> usize {
        <P2Air as BaseAir<KoalaBear>>::width(&self.inner)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        <P2Air as BaseAir<KoalaBear>>::max_constraint_degree(&self.inner)
    }
}

impl<AB: AirBuilder<F = KoalaBear>> Air<AB> for PreimageAir {
    fn eval(&self, builder: &mut AB) {
        // Round constraints for every row.
        self.inner.eval(builder);

        let pk: Vec<AB::Expr> = builder.public_values()[..PK_LEN]
            .iter()
            .map(|&v| v.into())
            .collect();

        let main = builder.main();
        let local: &P2Cols<AB::Var> = main.current_slice().borrow();
        let inputs = local.inputs;
        let outputs = local.ending_full_rounds[HALF_FULL_ROUNDS - 1].post;

        let mut first = builder.when_first_row();
        // Lanes 0..8 (sk) are free. Lane 8 is the tag, lanes 9..16 are zero.
        first.assert_eq(inputs[SK_LEN], AB::Expr::from(domain_tag()));
        for &x in &inputs[SK_LEN + 1..] {
            first.assert_zero(x);
        }
        for (&out, pk_i) in outputs[..PK_LEN].iter().zip(pk) {
            first.assert_eq(out, pk_i);
        }
        // msg_digest (public values 8..16) is deliberately unconstrained: it is bound by
        // Fiat-Shamir, because uni-stark observes all public values before sampling alpha.
    }
}
