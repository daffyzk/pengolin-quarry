//! Groth16 side of the aggregation test.
//!
//! - [`batch_verify_bn254`]: check N BN254 signature proofs with one multi-pairing
//!   (random linear combination). Proofs are still sent individually.
//! - [`recursive`]: real recursion. N inner Groth16 proofs of the same signature statement
//!   on BLS12-377, verified inside one outer Groth16 circuit on BW6-761, whose scalar field
//!   is BLS12-377's base field, so the inner pairing check is native arithmetic.
//!
//! **Benchmark only.** Every setup here runs locally, so its toxic waste is known.

use ark_crypto_primitives::snark::constraints::SNARKGadget;
use ark_crypto_primitives::snark::{BooleanInputVar, SNARK};
use ark_crypto_primitives::sponge::Absorb;
use ark_crypto_primitives::sponge::CryptographicSponge;
use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
use ark_crypto_primitives::sponge::poseidon::{
    PoseidonConfig, PoseidonSponge, find_poseidon_ark_and_mds,
};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{BigInteger, PrimeField, UniformRand, Zero};
use ark_groth16::constraints::{Groth16VerifierGadget, ProofVar, VerifyingKeyVar};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_r1cs_std::GR1CSVar;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::gr1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError,
};
use ark_std::rand::{CryptoRng, RngCore};

// ------------------------------------------------------------------ batch verification

/// Verify many Groth16 proofs under one key with a single multi-pairing.
///
/// Each proof satisfies `e(A,B) = e(α,β)·e(L,γ)·e(C,δ)`. With random 128-bit `r_i`:
/// `Π e(r_i·A_i, B_i) · e(-Σr_i·α, β) · e(Σr_i·L_i, -γ) · e(Σr_i·C_i, -δ) = 1`.
/// N + 3 Miller loops and one final exponentiation instead of N·(3 Miller loops + 1 final exp).
/// `-γ`, `-δ` reuse the prepared key's precomputed line coefficients.
pub fn batch_verify<E: Pairing, R: RngCore>(
    pvk: &PreparedVerifyingKey<E>,
    items: &[(Vec<E::ScalarField>, Proof<E>)],
    rng: &mut R,
) -> bool {
    let vk = &pvk.vk;
    let rs: Vec<E::ScalarField> = items
        .iter()
        .map(|_| E::ScalarField::from(((rng.next_u64() as u128) << 64) | rng.next_u64() as u128))
        .collect();
    let r_sum: E::ScalarField = rs.iter().copied().sum();

    let mut g1: Vec<E::G1Prepared> = Vec::with_capacity(items.len() + 3);
    let mut g2: Vec<E::G2Prepared> = Vec::with_capacity(items.len() + 3);
    let mut acc_l = E::G1::zero();
    let mut acc_c = E::G1::zero();
    for ((inputs, proof), r) in items.iter().zip(&rs) {
        if inputs.len() + 1 != vk.gamma_abc_g1.len() {
            return false;
        }
        let l =
            vk.gamma_abc_g1[0].into_group() + E::G1::msm_unchecked(&vk.gamma_abc_g1[1..], inputs);
        acc_l += l * r;
        acc_c += proof.c * r;
        g1.push((proof.a * r).into_affine().into());
        g2.push(proof.b.into());
    }
    g1.push((vk.alpha_g1 * -r_sum).into_affine().into());
    g2.push(vk.beta_g2.into());
    g1.push(acc_l.into_affine().into());
    g2.push(pvk.gamma_g2_neg_pc.clone());
    g1.push(acc_c.into_affine().into());
    g2.push(pvk.delta_g2_neg_pc.clone());
    E::final_exponentiation(E::multi_miller_loop(g1, g2)).is_some_and(|x| x.is_zero())
}

// ------------------------------------------------------------------ generic signature circuit

const TAG_KEY: u64 = 0x534B31; // same tag as bn254-baseline

pub fn poseidon_config<F: PrimeField>() -> PoseidonConfig<F> {
    // Same parameters as bn254-baseline: rate 2, alpha 5, 8 full / 57 partial rounds.
    let (ark, mds) = find_poseidon_ark_and_mds::<F>(F::MODULUS_BIT_SIZE as u64, 2, 8, 57, 0);
    PoseidonConfig::new(8, 57, 5, mds, ark, 2, 1)
}

pub fn hash<F: PrimeField + Absorb>(cfg: &PoseidonConfig<F>, inputs: &[F]) -> F {
    let mut s = PoseidonSponge::new(cfg);
    s.absorb(&inputs.to_vec());
    s.squeeze_field_elements::<F>(1)[0]
}

/// `pk = Poseidon(TAG, sk)`, message bound as a public input. Same as the BN254 baseline,
/// generic over the scalar field.
#[derive(Clone)]
pub struct SigCircuit<F: PrimeField> {
    pub cfg: PoseidonConfig<F>,
    pub sk: F,
    pub pk: F,
    pub msg: F,
}

impl<F: PrimeField> ConstraintSynthesizer<F> for SigCircuit<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        let pk = FpVar::new_input(cs.clone(), || Ok(self.pk))?;
        let msg = FpVar::new_input(cs.clone(), || Ok(self.msg))?;
        let sk = FpVar::new_witness(cs.clone(), || Ok(self.sk))?;
        let mut s = PoseidonSpongeVar::new(cs.clone(), &self.cfg);
        s.absorb(&vec![FpVar::Constant(F::from(TAG_KEY)), sk])?;
        s.squeeze_field_elements(1)?.remove(0).enforce_equal(&pk)?;
        // Bind the otherwise unconstrained message input.
        let sq = FpVar::new_witness(cs, || Ok(msg.value().unwrap_or_default().square()))?;
        sq.enforce_equal(&(&msg * &msg))
    }
}

// ------------------------------------------------------------------ recursion

pub mod recursive {
    use super::*;
    use ark_bls12_377::{Bls12_377, constraints::PairingVar as Bls377PairingVar};
    use ark_bw6_761::BW6_761;

    pub type Inner = Bls12_377;
    pub type InnerFr = <Bls12_377 as Pairing>::ScalarField;
    pub type OuterFr = <BW6_761 as Pairing>::ScalarField; // = BLS12-377 base field
    pub type InnerG16 = Groth16<Inner>;
    pub type OuterG16 = Groth16<BW6_761>;
    type Gadget = Groth16VerifierGadget<Inner, Bls377PairingVar>;

    /// One inner signature: public inputs `[pk, msg]` and its proof.
    #[derive(Clone)]
    pub struct InnerSig {
        pub inputs: Vec<InnerFr>,
        pub proof: Proof<Inner>,
    }

    /// Outer circuit: verify `n` inner proofs under a fixed inner vk. Public inputs are the
    /// inner public inputs, so the outer proof binds every `(pk, msg)`.
    #[derive(Clone)]
    pub struct AggCircuit {
        pub vk: VerifyingKey<Inner>,
        pub sigs: Vec<InnerSig>,
    }

    impl ConstraintSynthesizer<OuterFr> for AggCircuit {
        fn generate_constraints(
            self,
            cs: ConstraintSystemRef<OuterFr>,
        ) -> Result<(), SynthesisError> {
            let vk =
                VerifyingKeyVar::<Inner, Bls377PairingVar>::new_constant(cs.clone(), &self.vk)?;
            for sig in &self.sigs {
                let inputs = BooleanInputVar::<InnerFr, OuterFr>::new_input(cs.clone(), || {
                    Ok(sig.inputs.clone())
                })?;
                let proof = ProofVar::<Inner, Bls377PairingVar>::new_witness(cs.clone(), || {
                    Ok(sig.proof.clone())
                })?;
                <Gadget as SNARKGadget<InnerFr, OuterFr, InnerG16>>::verify(&vk, &inputs, &proof)?
                    .enforce_equal(&Boolean::TRUE)?;
            }
            Ok(())
        }
    }

    /// Outer public inputs, packed exactly as `BooleanInputVar::new_input` does per signature:
    /// the inner inputs' big-endian bits, concatenated, cut into 376-bit BW6-761 scalars.
    /// `[pk, msg]` = 506 bits -> 2 outer inputs per signature.
    pub fn outer_inputs(sigs: &[InnerSig]) -> Vec<OuterFr> {
        let fbits = InnerFr::MODULUS_BIT_SIZE as usize;
        let cap = OuterFr::MODULUS_BIT_SIZE as usize - 1;
        let mut out = Vec::new();
        for s in sigs {
            let mut bits = Vec::new();
            for x in &s.inputs {
                let mut b = x.into_bigint().to_bits_le();
                b.resize(fbits, false);
                b.reverse();
                bits.extend(b);
            }
            for chunk in bits.chunks(cap) {
                out.push(
                    OuterFr::from_bigint(<OuterFr as PrimeField>::BigInt::from_bits_be(chunk))
                        .unwrap(),
                );
            }
        }
        out
    }

    pub fn num_constraints(c: AggCircuit) -> usize {
        let cs = ConstraintSystem::<OuterFr>::new_ref();
        c.generate_constraints(cs.clone()).unwrap();
        cs.finalize();
        assert!(cs.is_satisfied().unwrap());
        cs.num_constraints()
    }

    pub fn inner_sig<R: RngCore + CryptoRng>(
        pk_g16: &ark_groth16::ProvingKey<Inner>,
        cfg: &PoseidonConfig<InnerFr>,
        msg: InnerFr,
        rng: &mut R,
    ) -> InnerSig {
        let sk = InnerFr::rand(rng);
        let pk = hash(cfg, &[InnerFr::from(TAG_KEY), sk]);
        let proof = InnerG16::prove(
            pk_g16,
            SigCircuit {
                cfg: cfg.clone(),
                sk,
                pk,
                msg,
            },
            rng,
        )
        .unwrap();
        InnerSig {
            inputs: vec![pk, msg],
            proof,
        }
    }

    pub fn inner_setup<R: RngCore + CryptoRng>(
        cfg: &PoseidonConfig<InnerFr>,
        rng: &mut R,
    ) -> (ark_groth16::ProvingKey<Inner>, VerifyingKey<Inner>) {
        let dummy = SigCircuit {
            cfg: cfg.clone(),
            sk: InnerFr::zero(),
            pk: InnerFr::zero(),
            msg: InnerFr::zero(),
        };
        InnerG16::circuit_specific_setup(dummy, rng).unwrap()
    }

    pub fn prepare_outer(vk: &VerifyingKey<BW6_761>) -> PreparedVerifyingKey<BW6_761> {
        OuterG16::process_vk(vk).unwrap()
    }
}
