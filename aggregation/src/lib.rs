//! Recursive aggregation of pengolin-quarry signature proofs.
//!
//! **Research test, not production code.**
//!
//! Each leaf is the same statement as `pengolin_quarry::sign`: a hiding (ZK) uni-stark
//! proof of a Poseidon2 preimage over KoalaBear, public values `pk || msg_digest`, 512 rows.
//! The leaves are folded pairwise by Plonky3-recursion: every aggregation step is a
//! STARK proof that two input proofs verify. The root proves all N leaves verify.
//!
//! The leaf AIR source is shared with the parent crate (`../src/air.rs`). The config is
//! Plonky3-recursion's built-in `KoalaBearD4Poseidon2Salted` suite, which is the same
//! construction as the parent's `HidingConfig<EF4>` (hiding FRI, salted Merkle leaves,
//! 4 salt elements, Poseidon2-16 sponge/compression, duplex challenger), but built
//! against Plonky3 0.9.0-rc.2. So these proofs are not byte-compatible with `pqsig` ones.

#![allow(deprecated)] // p3-poseidon2-air

pub mod groth16;
pub mod timing;

#[path = "../../src/params.rs"]
#[allow(dead_code)]
mod params;

#[path = "../../src/air.rs"]
pub mod air;

use std::time::{Duration, Instant};

use air::{DIGEST_LEN, NUM_PUBLIC_VALUES, PK_LEN, PreimageAir, SK_LEN, key_input};
use p3_circuit_prover::CircuitVerifier;
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{KoalaBear, default_koalabear_poseidon2_16};
use p3_recursion::builtin_config::{
    FriConfigV1, KoalaBearD4Poseidon2BinaryConfig, KoalaBearD4Poseidon2SaltedConfig, SuiteIdV1,
    koala_bear_d4_poseidon2_binary, koala_bear_d4_poseidon2_salted,
};
use p3_recursion::{
    BatchOnly, FriRecursionBackend, FriRecursionBackendForExt, Poseidon2Config,
    ProveNextLayerParams, RecursionOutput, TrustedPreparedAggregation, TrustedPreparedInput,
    TrustedPreparedSource, VerifierLimits,
};
use p3_uni_stark::Proof;
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};

pub type Val = KoalaBear;
pub type Config = KoalaBearD4Poseidon2SaltedConfig<StdRng>;
pub type Leaf = Proof<Config>;
/// Aggregation layers: same FRI parameters, but non-hiding. Their witness is only the inner
/// proofs, which are already zero knowledge, so hiding again buys nothing. (It would also cost:
/// Plonky3-recursion proves hiding layers on a single thread as a guard for Plonky3#2368.)
pub type NodeConfig = KoalaBearD4Poseidon2BinaryConfig;
pub type Node = RecursionOutput<NodeConfig>;

/// Leaf trace height: the parent crate's 512-row default (stricter of library and H-K bound).
pub const LOG_HEIGHT: usize = 9;

/// Same FRI settings as `pengolin_quarry::params::Params::DEFAULT`: rate 1/4, 42 queries,
/// 16 bits query grinding, final poly 1, 4 random codewords (= extension degree), 4 salts.
pub fn descriptor() -> FriConfigV1 {
    descriptor_for(SuiteIdV1::KoalaBearD4Poseidon2SaltedFri, 4, 4)
}

fn descriptor_for(suite: SuiteIdV1, random_codewords: u32, salts: u32) -> FriConfigV1 {
    FriConfigV1::new(
        suite,
        2,  // log_blowup
        0,  // log_final_poly_len
        1,  // max_log_arity
        42, // num_queries
        0,  // commit pow bits
        16, // query pow bits
        0,  // input cap height
        0,  // commit cap height
        random_codewords,
        salts,
    )
}

/// A fresh config. Hiding randomness comes from `rng`.
pub fn config(rng: &mut impl Rng) -> Config {
    koala_bear_d4_poseidon2_salted(
        &descriptor(),
        &VerifierLimits::default(),
        StdRng::from_rng(rng),
        StdRng::from_rng(rng),
        StdRng::from_rng(rng),
    )
    .expect("descriptor is valid")
}

/// Config for aggregation layers.
pub fn node_config() -> NodeConfig {
    koala_bear_d4_poseidon2_binary(
        &descriptor_for(SuiteIdV1::KoalaBearD4Poseidon2BinaryFri, 0, 0),
        &VerifierLimits::default(),
    )
    .expect("descriptor is valid")
}

pub fn params() -> ProveNextLayerParams {
    ProveNextLayerParams::default()
}

fn perm_out(input: [Val; 16]) -> [Val; 16] {
    use p3_symmetric::Permutation as _;
    default_koalabear_poseidon2_16().permute(input)
}

/// `pk` = first 8 outputs of Poseidon2(key_input(sk)), as in the parent crate.
pub fn derive_pk(sk: &[Val; SK_LEN]) -> [Val; PK_LEN] {
    perm_out(key_input(sk))[..PK_LEN].try_into().unwrap()
}

/// Copy of `pengolin_quarry::msg_digest` (Poseidon2 overwrite sponge, 3 bytes/element).
pub fn msg_digest(msg: &[u8]) -> [Val; DIGEST_LEN] {
    let mut state = [Val::ZERO; 16];
    state[8] = Val::from_u32(params::DOMAIN_TAG_MSG);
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
    for block in elems.chunks(8) {
        state[..block.len()].copy_from_slice(block);
        state[block.len()..8].fill(Val::ZERO);
        state = perm_out(state);
    }
    if elems.is_empty() {
        state = perm_out(state);
    }
    state[..DIGEST_LEN].try_into().unwrap()
}

/// One signer's leaf: key, message, public values and the hiding proof.
pub struct Signed {
    pub pk: [Val; PK_LEN],
    pub msg: Vec<u8>,
    pub public_values: Vec<Val>,
    pub proof: Leaf,
}

/// Sign `msg` under a fresh random key: one hiding leaf proof.
pub fn sign_fresh(cfg: &Config, msg: &[u8], rng: &mut impl Rng) -> Signed {
    let sk: [Val; SK_LEN] =
        core::array::from_fn(|_| Val::from_u32(rng.random_range(0..0x7F00_0001)));
    let pk = derive_pk(&sk);
    let mut pv = Vec::with_capacity(NUM_PUBLIC_VALUES);
    pv.extend_from_slice(&pk);
    pv.extend_from_slice(&msg_digest(msg));
    let air = PreimageAir::default();
    let trace = air.generate_trace(&sk, LOG_HEIGHT, 0);
    let proof = p3_uni_stark::prove(cfg, &air, trace, &pv).expect("leaf proves");
    Signed {
        pk,
        msg: msg.to_vec(),
        public_values: pv,
        proof,
    }
}

pub fn verify_leaf(cfg: &Config, s: &Signed) -> bool {
    p3_uni_stark::verify(cfg, &PreimageAir::default(), &s.proof, &s.public_values).is_ok()
}

pub fn leaf_bytes(p: &Leaf) -> usize {
    postcard::to_allocvec(p).expect("serializes").len()
}

pub fn node_bytes(n: &Node) -> usize {
    postcard::to_allocvec(&n.0).expect("serializes").len()
}

/// An aggregation node: its proof, the verifier that fixes its relation, and its statement
/// (the public values of every leaf below it, left to right).
pub struct Agg {
    pub out: Node,
    pub verifier: CircuitVerifier<NodeConfig>,
    pub statement: Vec<Val>,
}

impl Agg {
    /// Check the proof against the relation and an independently supplied statement.
    pub fn verify(&self, expected_statement: &[Val]) -> bool {
        self.verifier
            .verify(&self.out.0, expected_statement)
            .is_ok()
    }
}

/// Timing of one tree level.
pub struct Level {
    pub inputs: usize,
    pub merges: usize,
    pub carried: usize,
    /// Building and preparing the verifier circuits (once per shape, reusable).
    pub prepare: Duration,
    /// Proving the merges.
    pub prove: Duration,
    pub max_node_bytes: usize,
}

type Backend = FriRecursionBackendForExt<4, 16, 8, Poseidon2Config>;

fn backend() -> Backend {
    FriRecursionBackend::<16, 8, _>::new(Poseidon2Config::KOALA_BEAR_D4_W16)
        .for_extension_degree::<4>()
}

fn merge_nodes(node_cfg: &NodeConfig, l: &Agg, r: &Agg) -> (Agg, Duration) {
    let t = Instant::now();
    let owner =
        TrustedPreparedAggregation::<NodeConfig, NodeConfig, BatchOnly, BatchOnly, _, 4>::new(
            TrustedPreparedSource::BatchStark {
                verifier: l.verifier.clone(),
                proof: &l.out.0,
                statement: &l.statement,
            },
            TrustedPreparedSource::BatchStark {
                verifier: r.verifier.clone(),
                proof: &r.out.0,
                statement: &r.statement,
            },
            node_cfg.clone(),
            backend(),
            params(),
        )
        .expect("node pair prepares");
    let prep = t.elapsed();
    let out = owner
        .prove(
            TrustedPreparedInput::BatchStark {
                proof: &l.out.0,
                statement: &l.statement,
            },
            TrustedPreparedInput::BatchStark {
                proof: &r.out.0,
                statement: &r.statement,
            },
        )
        .expect("node pair aggregates");
    let statement = [l.statement.as_slice(), r.statement.as_slice()].concat();
    (
        Agg {
            out,
            verifier: owner.verifier(),
            statement,
        },
        prep,
    )
}

/// The statement a root over `leaves` proves: every leaf's `pk || msg_digest`, in order.
/// With an odd count the last leaf is paired with itself, so it appears twice.
pub fn expected_statement(leaves: &[Signed]) -> Vec<Val> {
    let mut v: Vec<Val> = leaves
        .iter()
        .flat_map(|l| l.public_values.iter().copied())
        .collect();
    if leaves.len() % 2 == 1 {
        v.extend_from_slice(&leaves.last().unwrap().public_values);
    }
    v
}

/// Fold leaves pairwise into one root. Level 1 verifies hiding leaves and emits non-hiding
/// nodes; higher levels fold nodes. An odd leaf is paired with itself; an odd node carries up.
/// Each merge circuit is prepared once per shape and reused for every pair of that shape.
pub fn aggregate(cfg: &Config, node_cfg: &NodeConfig, leaves: &[Signed]) -> (Agg, Vec<Level>) {
    assert!(leaves.len() >= 2);
    let air = PreimageAir::default();
    let mut levels = Vec::new();

    // Level 1: one prepared owner for every leaf pair (all leaves share one shape).
    let t = Instant::now();
    fn src<'a>(
        cfg: &Config,
        air: &'a PreimageAir,
        s: &'a Signed,
    ) -> TrustedPreparedSource<'a, 'a, Config, PreimageAir> {
        TrustedPreparedSource::UniStark {
            config: cfg.clone(),
            air,
            preprocessed_commit: None,
            proof: &s.proof,
            public_inputs: &s.public_values,
        }
    }
    fn input(s: &Signed) -> TrustedPreparedInput<'_, Config> {
        TrustedPreparedInput::UniStark {
            proof: &s.proof,
            public_inputs: &s.public_values,
        }
    }
    let owner =
        TrustedPreparedAggregation::<Config, NodeConfig, PreimageAir, PreimageAir, _, 4>::new(
            src(cfg, &air, &leaves[0]),
            src(cfg, &air, &leaves[1]),
            node_cfg.clone(),
            backend(),
            params(),
        )
        .expect("leaf pair prepares");
    let verifier = owner.verifier();
    let prepare = t.elapsed();
    let t = Instant::now();
    let mut nodes: Vec<Agg> = leaves
        .chunks(2)
        .map(|pair| {
            let (l, r) = (&pair[0], pair.get(1).unwrap_or(&pair[0]));
            let out = owner
                .prove(input(l), input(r))
                .expect("leaf pair aggregates");
            let statement = [l.public_values.as_slice(), r.public_values.as_slice()].concat();
            Agg {
                out,
                verifier: verifier.clone(),
                statement,
            }
        })
        .collect();
    levels.push(Level {
        inputs: leaves.len(),
        merges: nodes.len(),
        carried: 0,
        prepare,
        prove: t.elapsed(),
        max_node_bytes: nodes.iter().map(|a| node_bytes(&a.out)).max().unwrap(),
    });

    // Higher levels. Children of different heights have different relations, so each
    // merge prepares its own owner here (still correct, just not reused).
    while nodes.len() > 1 {
        let carried = nodes.len() % 2;
        let inputs = nodes.len();
        let mut prepare = Duration::ZERO;
        let t = Instant::now();
        let mut next: Vec<Agg> = nodes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[l, r]| {
                let (agg, prep) = merge_nodes(node_cfg, l, r);
                prepare += prep;
                agg
            })
            .collect();
        let prove = t.elapsed() - prepare;
        let merges = next.len();
        if carried == 1 {
            next.push(nodes.pop().unwrap());
        }
        levels.push(Level {
            inputs,
            merges,
            carried,
            prepare,
            prove,
            max_node_bytes: next.iter().map(|a| node_bytes(&a.out)).max().unwrap(),
        });
        nodes = next;
    }
    (nodes.pop().unwrap(), levels)
}
