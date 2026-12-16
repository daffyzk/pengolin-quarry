//! Hiding and non-hiding STARK configurations sharing one AIR.
//!
//! Both use KoalaBear, Poseidon2 (width 16) for Merkle hashing and the Fiat-Shamir
//! duplex sponge, and a binomial extension (degree 4 by default) as the challenge field.

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear, default_koalabear_poseidon2_16};
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand::rngs::StdRng;
use rand::{CryptoRng, SeedableRng};

use crate::params::{Params, SALT_ELEMS};

pub type Val = KoalaBear;
pub type Packing = <Val as Field>::Packing;
pub type EF4 = BinomialExtensionField<Val, 4>;
pub type EF8 = BinomialExtensionField<Val, 8>;

pub type Perm = Poseidon2KoalaBear<16>;
pub type MyHash = PaddingFreeSponge<Perm, 16, 8, 8>;
pub type MyCompress = TruncatedPermutation<Perm, 2, 8, 16>;
pub type Challenger = DuplexChallenger<Val, Perm, 16, 8>;
pub type Dft = Radix2DitParallel<Val>;

pub type ValMmcs = MerkleTreeMmcs<Packing, Packing, MyHash, MyCompress, 2, 8>;
pub type HidingValMmcs =
    MerkleTreeHidingMmcs<Packing, Packing, MyHash, MyCompress, StdRng, 2, 8, SALT_ELEMS>;

pub type NonHidingPcs<EF> = TwoAdicFriPcs<Val, Dft, ValMmcs, ExtensionMmcs<Val, EF, ValMmcs>>;
pub type HidingPcs<EF> =
    HidingFriPcs<Val, Dft, HidingValMmcs, ExtensionMmcs<Val, EF, HidingValMmcs>, StdRng>;

pub type NonHidingConfig<EF = EF4, Ch = Challenger> = StarkConfig<NonHidingPcs<EF>, EF, Ch>;
pub type HidingConfig<EF = EF4, Ch = Challenger> = StarkConfig<HidingPcs<EF>, EF, Ch>;

pub fn perm() -> Perm {
    default_koalabear_poseidon2_16()
}

pub fn challenger() -> Challenger {
    Challenger::new(perm())
}

fn fri_params<M>(p: &Params, mmcs: M) -> FriParameters<M> {
    FriParameters {
        log_blowup: p.log_blowup,
        log_final_poly_len: p.log_final_poly_len,
        max_log_arity: 1,
        num_queries: p.num_queries,
        batch_proof_of_work_bits: p.batch_pow_bits,
        commit_proof_of_work_bits: p.commit_pow_bits,
        query_proof_of_work_bits: p.query_pow_bits,
        mmcs,
    }
}

pub fn non_hiding_pcs<EF>(p: &Params) -> NonHidingPcs<EF>
where
    EF: p3_field::ExtensionField<Val>,
{
    let val_mmcs = ValMmcs::new(MyHash::new(perm()), MyCompress::new(perm()), 0);
    let challenge_mmcs = ExtensionMmcs::new(val_mmcs.clone());
    NonHidingPcs::new(Dft::default(), val_mmcs, fri_params(p, challenge_mmcs))
}

/// A hiding PCS whose salts and masks are seeded from `rng`.
///
/// For signing, `rng` must be a cryptographic RNG seeded from the OS: anyone who can
/// reproduce the stream can strip the masks. Verifiers never use the randomness, so
/// [`hiding_pcs_for_verifier`] seeds with a constant.
pub fn hiding_pcs<EF, R>(p: &Params, rng: &mut R) -> HidingPcs<EF>
where
    EF: p3_field::ExtensionField<Val> + p3_field::TwoAdicField,
    R: CryptoRng + ?Sized,
{
    let val_mmcs = HidingValMmcs::new(
        MyHash::new(perm()),
        MyCompress::new(perm()),
        0,
        StdRng::from_rng(rng),
    );
    let challenge_mmcs = ExtensionMmcs::new(val_mmcs.clone());
    HidingPcs::new::<EF>(
        Dft::default(),
        val_mmcs,
        fri_params(p, challenge_mmcs),
        p.random_codewords(EF::DIMENSION),
        StdRng::from_rng(rng),
    )
}

pub fn hiding_pcs_for_verifier<EF>(p: &Params) -> HidingPcs<EF>
where
    EF: p3_field::ExtensionField<Val> + p3_field::TwoAdicField,
{
    hiding_pcs(p, &mut StdRng::seed_from_u64(0))
}
