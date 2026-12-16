//! A hash-based post-quantum signature: a zero-knowledge STARK proof of knowledge of a
//! Poseidon2 preimage, with the message bound in through Fiat-Shamir.
//!
//! **Research code. Not production cryptography.**
//!
//! - `sk`: 8 uniformly random KoalaBear elements.
//! - `pk`: first 8 outputs of `Poseidon2([sk, DOMAIN_TAG, 0, ..., 0])`.
//! - signature: a Plonky3 `uni-stark` proof of the [`air::PreimageAir`] statement with
//!   public values `pk || msg_digest(msg)`.

pub mod air;
pub mod config;
pub mod params;
pub mod recording;

use core::marker::PhantomData;

use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_symmetric::Permutation;
use p3_uni_stark::{Proof, StarkConfig};
use rand::distr::StandardUniform;
use rand::{CryptoRng, RngExt};

use crate::air::{DIGEST_LEN, NUM_PUBLIC_VALUES, PK_LEN, PreimageAir, SK_LEN, key_input};
use crate::config::{
    Challenger, EF4, EF8, HidingPcs, NonHidingPcs, Val, challenger, hiding_pcs,
    hiding_pcs_for_verifier, non_hiding_pcs, perm,
};
use crate::params::{DOMAIN_TAG_MSG, Params};
use crate::recording::{Event, RecordingChallenger};

#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey(pub [Val; SK_LEN]);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey(pub [Val; PK_LEN]);

/// A serialized proof (postcard encoding of `p3_uni_stark::Proof`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature(pub Vec<u8>);

#[derive(Debug)]
pub enum Error {
    /// The secret key does not match the public key.
    KeyMismatch,
    Prove(String),
    Decode(String),
    Verify(String),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::KeyMismatch => f.write_str("secret key does not match public key"),
            Self::Prove(e) => write!(f, "proving failed: {e}"),
            Self::Decode(e) => write!(f, "signature decoding failed: {e}"),
            Self::Verify(e) => write!(f, "verification failed: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// `pk = Poseidon2(key_input(sk))[..8]`.
pub fn derive_pk(sk: &SecretKey) -> PublicKey {
    let out = perm().permute(key_input(&sk.0));
    PublicKey(out[..PK_LEN].try_into().unwrap())
}

/// Hash message bytes to 8 field elements, outside the AIR.
///
/// Poseidon2 sponge, rate 8 / capacity 8, overwrite mode. Bytes are packed 3 per element
/// (24 bits < p). The capacity carries a domain tag and the byte length, so the zero
/// padding of the last block is unambiguous.
pub fn msg_digest(msg: &[u8]) -> [Val; DIGEST_LEN] {
    let perm = perm();
    let mut state = [Val::ZERO; 16];
    state[8] = Val::from_u32(DOMAIN_TAG_MSG);
    let len = msg.len() as u64;
    state[9] = Val::from_u32((len & 0xFF_FFFF) as u32);
    state[10] = Val::from_u32(((len >> 24) & 0xFF_FFFF) as u32);
    state[11] = Val::from_u32((len >> 48) as u32);

    let elems: Vec<Val> = msg
        .chunks(3)
        .map(|c| {
            let mut b = [0u8; 4];
            b[..c.len()].copy_from_slice(c);
            Val::from_u32(u32::from_le_bytes(b))
        })
        .collect();

    if elems.is_empty() {
        perm.permute_mut(&mut state);
    }
    for block in elems.chunks(8) {
        for (i, lane) in state[..8].iter_mut().enumerate() {
            *lane = block.get(i).copied().unwrap_or(Val::ZERO);
        }
        perm.permute_mut(&mut state);
    }
    state[..DIGEST_LEN].try_into().unwrap()
}

/// `pk || msg_digest`.
pub fn public_values(pk: &PublicKey, digest: &[Val; DIGEST_LEN]) -> Vec<Val> {
    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&pk.0);
    pv.extend_from_slice(digest);
    pv
}

/// A proof configuration: hiding or not, and the challenge field.
pub trait ProofMode {
    const NAME: &'static str;
    const HIDING: bool;
    const EXT_DEGREE: usize;
    type EF: p3_field::ExtensionField<Val>;
    type Proof: serde::Serialize + serde::de::DeserializeOwned;

    fn prove<R: CryptoRng + ?Sized>(
        params: &Params,
        sk: &SecretKey,
        public: &[Val],
        rng: &mut R,
    ) -> Result<Self::Proof, Error>;

    fn verify(params: &Params, public: &[Val], proof: &Self::Proof) -> Result<(), Error>;

    /// Verify a serialized proof with a recording challenger and return every challenge drawn
    /// (used to test Fiat-Shamir message binding).
    fn verify_recording(
        params: &Params,
        public: &[Val],
        bytes: &[u8],
    ) -> Result<Vec<Event>, Error>;

    fn encode(proof: &Self::Proof) -> Vec<u8> {
        postcard::to_allocvec(proof).expect("proof serialization cannot fail")
    }

    fn decode(bytes: &[u8]) -> Result<Self::Proof, Error> {
        postcard::from_bytes(bytes).map_err(|e| Error::Decode(e.to_string()))
    }
}

/// Zero-knowledge configuration: `HidingFriPcs` + `MerkleTreeHidingMmcs`.
pub struct Hiding<EF>(PhantomData<EF>);
/// Plain configuration: `TwoAdicFriPcs` + `MerkleTreeMmcs`.
pub struct NonHiding<EF>(PhantomData<EF>);

macro_rules! impl_mode {
    (
        $mode:ty, $name:literal, $ef:ty, $hiding:expr, $pcs:ty,
        prover_pcs: |$p1:ident, $rng:ident| $prover_pcs:expr,
        verifier_pcs: |$p2:ident| $verifier_pcs:expr $(,)?
    ) => {
        impl ProofMode for $mode {
            const NAME: &'static str = $name;
            const HIDING: bool = $hiding;
            const EXT_DEGREE: usize = <$ef as BasedVectorSpace<Val>>::DIMENSION;
            type EF = $ef;
            type Proof = Proof<StarkConfig<$pcs, $ef, Challenger>>;

            fn prove<R: CryptoRng + ?Sized>(
                params: &Params,
                sk: &SecretKey,
                public: &[Val],
                rng: &mut R,
            ) -> Result<Self::Proof, Error> {
                let pcs = {
                    let $p1 = params;
                    let $rng = rng;
                    $prover_pcs
                };
                let config = StarkConfig::new(pcs, challenger());
                let air = PreimageAir::default();
                let trace = air.generate_trace(
                    &sk.0,
                    params.log_height(Self::EXT_DEGREE),
                    params.log_blowup + 1,
                );
                p3_uni_stark::prove(&config, &air, trace, public)
                    .map_err(|e| Error::Prove(format!("{e:?}")))
            }

            fn verify(
                params: &Params,
                public: &[Val],
                proof: &Self::Proof,
            ) -> Result<(), Error> {
                let pcs = {
                    let $p2 = params;
                    $verifier_pcs
                };
                let config = StarkConfig::new(pcs, challenger());
                p3_uni_stark::verify(&config, &PreimageAir::default(), proof, public)
                    .map_err(|e| Error::Verify(format!("{e:?}")))
            }

            fn verify_recording(
                params: &Params,
                public: &[Val],
                bytes: &[u8],
            ) -> Result<Vec<Event>, Error> {
                let pcs = {
                    let $p2 = params;
                    $verifier_pcs
                };
                let rec = RecordingChallenger::new(challenger());
                let log = rec.clone();
                let config = StarkConfig::new(pcs, rec);
                let proof: Proof<StarkConfig<$pcs, $ef, RecordingChallenger<Challenger>>> =
                    postcard::from_bytes(bytes).map_err(|e| Error::Decode(e.to_string()))?;
                p3_uni_stark::verify(&config, &PreimageAir::default(), &proof, public)
                    .map_err(|e| Error::Verify(format!("{e:?}")))?;
                Ok(log.events())
            }

        }
    };
}

impl_mode!(
    Hiding<EF4>, "hiding-ef4", EF4, true, HidingPcs<EF4>,
    prover_pcs: |p, rng| hiding_pcs::<EF4, R>(p, rng),
    verifier_pcs: |p| hiding_pcs_for_verifier::<EF4>(p),
);
impl_mode!(
    Hiding<EF8>, "hiding-ef8", EF8, true, HidingPcs<EF8>,
    prover_pcs: |p, rng| hiding_pcs::<EF8, R>(p, rng),
    verifier_pcs: |p| hiding_pcs_for_verifier::<EF8>(p),
);
impl_mode!(
    NonHiding<EF4>, "non-hiding-ef4", EF4, false, NonHidingPcs<EF4>,
    prover_pcs: |p, _rng| non_hiding_pcs::<EF4>(p),
    verifier_pcs: |p| non_hiding_pcs::<EF4>(p),
);
impl_mode!(
    NonHiding<EF8>, "non-hiding-ef8", EF8, false, NonHidingPcs<EF8>,
    prover_pcs: |p, _rng| non_hiding_pcs::<EF8>(p),
    verifier_pcs: |p| non_hiding_pcs::<EF8>(p),
);

/// The default signature scheme: hiding mode, degree-4 challenge field.
pub type DefaultMode = Hiding<EF4>;

/// Sample a fresh key pair. Use an OS-seeded RNG for real keys.
pub fn keygen<R: CryptoRng + ?Sized>(rng: &mut R) -> (SecretKey, PublicKey) {
    let sk = SecretKey(core::array::from_fn(|_| rng.sample(StandardUniform)));
    let pk = derive_pk(&sk);
    (sk, pk)
}

/// Sign with the default (hiding) configuration and default parameters.
///
/// # Panics
/// If `sk` does not match `pk`, or proving fails.
pub fn sign<R: CryptoRng + ?Sized>(
    sk: &SecretKey,
    pk: &PublicKey,
    msg: &[u8],
    rng: &mut R,
) -> Signature {
    sign_with::<DefaultMode, R>(&Params::DEFAULT, sk, pk, msg, rng).expect("signing failed")
}

/// Verify with the default (hiding) configuration and default parameters.
pub fn verify(pk: &PublicKey, msg: &[u8], sig: &Signature) -> bool {
    verify_with::<DefaultMode>(&Params::DEFAULT, pk, msg, sig).is_ok()
}

pub fn sign_with<M: ProofMode, R: CryptoRng + ?Sized>(
    params: &Params,
    sk: &SecretKey,
    pk: &PublicKey,
    msg: &[u8],
    rng: &mut R,
) -> Result<Signature, Error> {
    if derive_pk(sk) != *pk {
        return Err(Error::KeyMismatch);
    }
    let pv = public_values(pk, &msg_digest(msg));
    let proof = M::prove(params, sk, &pv, rng)?;
    Ok(Signature(M::encode(&proof)))
}

pub fn verify_with<M: ProofMode>(
    params: &Params,
    pk: &PublicKey,
    msg: &[u8],
    sig: &Signature,
) -> Result<(), Error> {
    let pv = public_values(pk, &msg_digest(msg));
    let proof = M::decode(&sig.0)?;
    M::verify(params, &pv, &proof)
}
