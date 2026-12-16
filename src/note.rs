//! A Tornado-style private note: "I own some commitment in this tree, and this is its
//! nullifier", proven without revealing which commitment.
//!
//! **Research code. Not production cryptography.**
//!
//! - Secrets: `nk` (nullifier key) and `r` (blinding), 8 elements each.
//! - Commitment: `cm = Sponge(TAG_CM; nk, r)`, a Poseidon2 overwrite sponge with rate 8, so
//!   two permutations.
//! - Nullifier: `nf = Poseidon2([nk, TAG_NF, 0…])[..8]`, one permutation.
//! - Tree: one binary Merkle tree of depth [`NOTE_TREE_DEPTH`]. A node is
//!   `Poseidon2([left, right])[..8]` and an empty leaf is all zeros.
//!
//! Public values are `root || nf || context`. `context` is a digest of the recipient. Only
//! Fiat–Shamir binds it, so a proof cannot be redirected to another recipient.
//!
//! The trace has one permutation per row:
//!
//! ```text
//! row 0        nf row:   in = [nk, TAG_NF, 0…]          out[..8] = nf (public)
//! row 1        cm row 1: in = [nk, TAG_CM, 0…]          same nk as row 0
//! row 2        cm row 2: in = [r, row1.out[8..16]]      out[..8] = cm
//! rows 3..3+D  levels:   in = bit ? [sib, cur] : [cur, sib], cur = previous out[..8]
//! last level             out[..8] = root (public)
//! remaining rows: padding (valid permutations of zero, all selectors 0)
//! ```
//!
//! Selector columns mark the row types. Constraints force their layout, so the prover cannot
//! skip or reorder rows. A level counter forces exactly `D` levels.
#![allow(
    deprecated,
    reason = "p3-poseidon2-air is deprecated upstream but still the canonical Poseidon2 AIR at the pinned commit"
)]

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::GenericPoseidon2LinearLayersKoalaBear;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{generate_trace_rows, num_cols};
use p3_symmetric::Permutation;
use p3_uni_stark::{Proof, StarkConfig, SubAirBuilder};
use rand::distr::StandardUniform;
use rand::{CryptoRng, RngExt};
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::air::{
    HALF_FULL_ROUNDS, P2Air, P2Cols, PARTIAL_ROUNDS, SBOX_DEGREE, SBOX_REGISTERS, WIDTH,
    round_constants,
};
use crate::config::{
    Challenger, EF4, HidingPcs, Val, challenger, hiding_pcs, hiding_pcs_for_verifier, perm,
};
use crate::params::{DOMAIN_TAG_NOTE_CM, DOMAIN_TAG_NOTE_NF, NOTE_TREE_DEPTH, Params};

pub type Digest = [Val; 8];

pub const DEPTH: usize = NOTE_TREE_DEPTH;
pub const NUM_PUBLIC_VALUES: usize = 24;

const P2W: usize =
    num_cols::<WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>();
const S_NF: usize = P2W;
const S_CM1: usize = P2W + 1;
const S_CM2: usize = P2W + 2;
const S_LVL: usize = P2W + 3;
const S_ROOT: usize = P2W + 4;
const BIT: usize = P2W + 5;
const LEVEL: usize = P2W + 6;
pub const NOTE_WIDTH: usize = P2W + 7;

/// Points the trace is opened at: zeta and g·zeta, because constraints read the next row.
const OPENING_POINTS: usize = 2;

type NoteConfig = StarkConfig<HidingPcs<EF4>, EF4, Challenger>;

// ---------------------------------------------------------------- native hashing

fn tag_cm() -> Val {
    Val::from_u32(DOMAIN_TAG_NOTE_CM)
}
fn tag_nf() -> Val {
    Val::from_u32(DOMAIN_TAG_NOTE_NF)
}

fn first8(s: &[Val; 16]) -> Digest {
    s[..8].try_into().unwrap()
}

fn with_tag(x: &Digest, tag: Val) -> [Val; 16] {
    let mut s = [Val::ZERO; 16];
    s[..8].copy_from_slice(x);
    s[8] = tag;
    s
}

/// A note's secret: whoever holds it can spend the note once.
#[derive(Clone, PartialEq, Eq)]
pub struct NoteSecret {
    pub nk: Digest,
    pub r: Digest,
}

impl core::fmt::Debug for NoteSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NoteSecret(..)")
    }
}

impl NoteSecret {
    pub fn random<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self {
            nk: core::array::from_fn(|_| rng.sample(StandardUniform)),
            r: core::array::from_fn(|_| rng.sample(StandardUniform)),
        }
    }

    /// The two permutation states of the commitment sponge: (row 1 output, row 2 input).
    fn cm_states(&self) -> ([Val; 16], [Val; 16]) {
        let p = perm();
        let s1 = p.permute(with_tag(&self.nk, tag_cm()));
        let mut s2_in = s1;
        s2_in[..8].copy_from_slice(&self.r);
        (s1, s2_in)
    }

    pub fn commitment(&self) -> Digest {
        first8(&perm().permute(self.cm_states().1))
    }

    pub fn nullifier(&self) -> Digest {
        first8(&perm().permute(with_tag(&self.nk, tag_nf())))
    }
}

pub fn compress(left: &Digest, right: &Digest) -> Digest {
    let mut s = [Val::ZERO; 16];
    s[..8].copy_from_slice(left);
    s[8..].copy_from_slice(right);
    first8(&perm().permute(s))
}

/// The one note tree: leaves in deposit order, empty slots are zero.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    pub leaves: Vec<Digest>,
}

impl Tree {
    /// Hashes of an empty subtree at each height.
    fn zeros() -> [Digest; DEPTH + 1] {
        let mut z = [[Val::ZERO; 8]; DEPTH + 1];
        for h in 1..=DEPTH {
            z[h] = compress(&z[h - 1], &z[h - 1]);
        }
        z
    }

    /// Append a commitment and return its index.
    pub fn insert(&mut self, cm: Digest) -> Result<usize, Error> {
        if self.leaves.len() == 1 << DEPTH {
            return Err(Error::Prove("note tree is full".into()));
        }
        self.leaves.push(cm);
        Ok(self.leaves.len() - 1)
    }

    /// All tree levels, bottom up, each padded to even length with the empty-subtree hash.
    fn levels(&self) -> Vec<Vec<Digest>> {
        let zeros = Self::zeros();
        let mut levels = vec![self.leaves.clone()];
        for h in 0..DEPTH {
            let mut cur = levels[h].clone();
            if cur.len() % 2 == 1 {
                cur.push(zeros[h]);
            }
            let next = cur.chunks(2).map(|p| compress(&p[0], &p[1])).collect();
            levels[h] = cur;
            levels.push(next);
        }
        levels
    }

    pub fn root(&self) -> Digest {
        if self.leaves.is_empty() {
            return Self::zeros()[DEPTH];
        }
        self.levels()[DEPTH][0]
    }

    /// Siblings and direction bits (1 = current node is a right child), leaf to root.
    pub fn path(&self, index: usize) -> Vec<(Digest, bool)> {
        let zeros = Self::zeros();
        let levels = self.levels();
        (0..DEPTH)
            .map(|h| {
                let i = index >> h;
                let sib = levels[h].get(i ^ 1).copied().unwrap_or(zeros[h]);
                (sib, i & 1 == 1)
            })
            .collect()
    }

    pub fn position(&self, cm: &Digest) -> Option<usize> {
        self.leaves.iter().position(|l| l == cm)
    }
}

// ---------------------------------------------------------------- AIR

pub struct NoteAir {
    p2: P2Air,
}

impl Default for NoteAir {
    fn default() -> Self {
        Self {
            p2: P2Air::new(round_constants()),
        }
    }
}

impl BaseAir<Val> for NoteAir {
    fn width(&self) -> usize {
        NOTE_WIDTH
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        // Next-row reads: the permutation inputs and the selector/counter columns.
        (0..WIDTH).chain(S_NF..NOTE_WIDTH).collect()
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for NoteAir {
    fn eval(&self, builder: &mut AB) {
        // Poseidon2 round constraints on every row, over the first P2W columns.
        {
            let mut sub = SubAirBuilder::<AB, P2Air, AB::Var>::new(builder, 0..P2W);
            self.p2.eval(&mut sub);
        }

        let pis: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let (root, nf) = (&pis[0..8], &pis[8..16]);
        // pis[16..24] = context: bound by Fiat–Shamir only.

        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let lc: &P2Cols<AB::Var> = local[..P2W].borrow();
        let nc: &P2Cols<AB::Var> = next[..P2W].borrow();
        let l_out = lc.ending_full_rounds[HALF_FULL_ROUNDS - 1].post;
        let l_in = lc.inputs;
        let n_in = nc.inputs;

        let e = |v: AB::Var| -> AB::Expr { v.into() };
        let one = AB::Expr::ONE;
        let (s_nf, s_cm1, s_cm2, s_lvl, s_root) = (
            e(local[S_NF]),
            e(local[S_CM1]),
            e(local[S_CM2]),
            e(local[S_LVL]),
            e(local[S_ROOT]),
        );
        let (lvl, n_lvl_ctr) = (e(local[LEVEL]), e(next[LEVEL]));
        let (n_nf, n_cm1, n_cm2, n_lvl, n_bit) = (
            e(next[S_NF]),
            e(next[S_CM1]),
            e(next[S_CM2]),
            e(next[S_LVL]),
            e(next[BIT]),
        );

        for c in [S_NF, S_CM1, S_CM2, S_LVL, S_ROOT, BIT] {
            builder.assert_bool(local[c]);
        }

        // Row 0: the nullifier permutation.
        {
            let mut f = builder.when_first_row();
            f.assert_one(s_nf.clone());
            f.assert_zero(s_cm1.clone());
            f.assert_zero(s_cm2.clone());
            f.assert_zero(s_lvl.clone());
            f.assert_eq(l_in[8], AB::Expr::from(tag_nf()));
            for &x in &l_in[9..] {
                f.assert_zero(x);
            }
            for i in 0..8 {
                f.assert_eq(l_out[i], nf[i].clone());
            }
        }

        // The path must have reached the root by the last row.
        builder.when_last_row().assert_zero(s_lvl.clone());

        // Root row: a level row at depth D-1 whose output is the public root.
        builder.assert_zero(s_root.clone() * (one.clone() - s_lvl.clone()));
        builder.assert_zero(s_root.clone() * (lvl.clone() - AB::Expr::from_usize(DEPTH - 1)));
        for i in 0..8 {
            builder.assert_zero(s_root.clone() * (e(l_out[i]) - root[i].clone()));
        }

        let mut t = builder.when_transition();

        // Selector layout: nf -> cm1 -> cm2 -> D levels -> padding.
        t.assert_zero(n_nf);
        t.assert_eq(n_cm1, s_nf.clone());
        t.assert_eq(n_cm2, s_cm1.clone());
        t.assert_eq(
            n_lvl.clone(),
            s_cm2.clone() + s_lvl.clone() - s_root.clone(),
        );

        // Level counter: 0 on the first level, +1 per level.
        t.assert_zero(s_cm2.clone() * n_lvl_ctr.clone());
        t.assert_zero(s_lvl.clone() * (one.clone() - s_root) * (n_lvl_ctr - lvl - one.clone()));

        for i in 0..8 {
            // nf row -> cm row 1: same nk, commitment tag, zero lanes.
            t.assert_zero(s_nf.clone() * (e(n_in[i]) - e(l_in[i])));
            // cm row 1 -> cm row 2: carry the sponge capacity.
            t.assert_zero(s_cm1.clone() * (e(n_in[8 + i]) - e(l_out[8 + i])));
            // Into a level row: the current node goes left (bit 0) or right (bit 1).
            t.assert_zero(
                n_lvl.clone() * (one.clone() - n_bit.clone()) * (e(n_in[i]) - e(l_out[i])),
            );
            t.assert_zero(n_lvl.clone() * n_bit.clone() * (e(n_in[8 + i]) - e(l_out[i])));
        }
        t.assert_zero(s_nf.clone() * (e(n_in[8]) - AB::Expr::from(tag_cm())));
        for &x in &n_in[9..] {
            t.assert_zero(s_nf.clone() * e(x));
        }
    }
}

impl NoteAir {
    /// Build the trace for spending `note`, whose commitment sits at `index` in `tree`.
    pub fn generate_trace(
        &self,
        note: &NoteSecret,
        tree: &Tree,
        index: usize,
        log_height: usize,
    ) -> RowMajorMatrix<Val> {
        let n = 1usize << log_height;
        assert!(n > 3 + DEPTH, "trace too short for the note layout");
        let p = perm();

        let mut inputs = vec![[Val::ZERO; WIDTH]; n];
        let mut extra = vec![[Val::ZERO; 7]; n]; // s_nf s_cm1 s_cm2 s_lvl s_root bit level

        inputs[0] = with_tag(&note.nk, tag_nf());
        extra[0][0] = Val::ONE;
        inputs[1] = with_tag(&note.nk, tag_cm());
        extra[1][1] = Val::ONE;
        let (_, s2_in) = note.cm_states();
        inputs[2] = s2_in;
        extra[2][2] = Val::ONE;

        let mut cur = first8(&p.permute(s2_in));
        for (h, (sib, bit)) in tree.path(index).into_iter().enumerate() {
            let row = 3 + h;
            let mut s = [Val::ZERO; WIDTH];
            let (l, r) = if bit { (sib, cur) } else { (cur, sib) };
            s[..8].copy_from_slice(&l);
            s[8..].copy_from_slice(&r);
            inputs[row] = s;
            extra[row][3] = Val::ONE;
            extra[row][4] = Val::from_bool(h == DEPTH - 1);
            extra[row][5] = Val::from_bool(bit);
            extra[row][6] = Val::from_usize(h);
            cur = first8(&p.permute(s));
        }

        let p2_trace = generate_trace_rows::<
            Val,
            GenericPoseidon2LinearLayersKoalaBear,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >(inputs, &round_constants(), 0);

        let mut values = Vec::with_capacity(n * NOTE_WIDTH);
        for (row, ex) in p2_trace.rows().zip(&extra) {
            values.extend(row);
            values.extend_from_slice(ex);
        }
        RowMajorMatrix::new(values, NOTE_WIDTH)
    }
}

// ---------------------------------------------------------------- prove / verify

/// A spend: the public claim (root, nullifier) and the proof. The context (recipient)
/// is not stored: the verifier supplies it, so the proof only verifies for that recipient.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Spend {
    pub root: [u32; 8],
    pub nf: [u32; 8],
    pub proof: Vec<u8>,
}

fn to_u32(d: &Digest) -> [u32; 8] {
    d.map(|x| x.as_canonical_u32())
}

fn from_u32(d: &[u32; 8]) -> Result<Digest, Error> {
    if d.iter().any(|&x| x >= Val::ORDER_U32) {
        return Err(Error::Decode("element out of range".into()));
    }
    Ok(d.map(Val::from_u32))
}

impl Spend {
    pub fn root(&self) -> Result<Digest, Error> {
        from_u32(&self.root)
    }
    pub fn nullifier(&self) -> Result<Digest, Error> {
        from_u32(&self.nf)
    }
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("serialization cannot fail")
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        postcard::from_bytes(bytes).map_err(|e| Error::Decode(e.to_string()))
    }
}

/// Digest of the recipient (or any spend context), bound into the proof by Fiat–Shamir.
pub fn context_digest(recipient: &[u8]) -> Digest {
    crate::msg_digest(recipient)
}

fn public_values(root: &Digest, nf: &Digest, context: &Digest) -> Vec<Val> {
    [root.as_slice(), nf, context].concat()
}

/// Trace height: enough rows for the layout, and both hiding bounds for two opening points.
pub fn log_height(params: &Params) -> usize {
    let layout = (4 + DEPTH).next_power_of_two().trailing_zeros() as usize;
    params
        .library_min_log_height_for(4, OPENING_POINTS)
        .max(params.hk_min_log_height_for(4, OPENING_POINTS))
        .max(layout)
}

/// Prove that `note` is in `tree` and bind the spend to `recipient`.
pub fn spend<R: CryptoRng + ?Sized>(
    params: &Params,
    note: &NoteSecret,
    tree: &Tree,
    recipient: &[u8],
    rng: &mut R,
) -> Result<Spend, Error> {
    let index = tree
        .position(&note.commitment())
        .ok_or_else(|| Error::Prove("note commitment is not in the tree".into()))?;
    let root = tree.root();
    let nf = note.nullifier();
    let pv = public_values(&root, &nf, &context_digest(recipient));

    let air = NoteAir::default();
    let trace = air.generate_trace(note, tree, index, log_height(params));
    let config = NoteConfig::new(hiding_pcs::<EF4, R>(params, rng), challenger());
    let proof = p3_uni_stark::prove(&config, &air, trace, &pv)
        .map_err(|e| Error::Prove(format!("{e:?}")))?;
    Ok(Spend {
        root: to_u32(&root),
        nf: to_u32(&nf),
        proof: postcard::to_allocvec(&proof).expect("serialization cannot fail"),
    })
}

/// Check a spend proof against an expected root and recipient.
///
/// This checks membership and the nullifier derivation only. The caller must also check
/// that the nullifier has not been seen before (double spend).
pub fn verify_spend(
    params: &Params,
    expected_root: &Digest,
    recipient: &[u8],
    spend: &Spend,
) -> Result<(), Error> {
    let root = spend.root()?;
    if root != *expected_root {
        return Err(Error::Verify("proof is for a different tree root".into()));
    }
    let pv = public_values(&root, &spend.nullifier()?, &context_digest(recipient));
    let proof: Proof<NoteConfig> =
        postcard::from_bytes(&spend.proof).map_err(|e| Error::Decode(e.to_string()))?;
    let config = NoteConfig::new(hiding_pcs_for_verifier::<EF4>(params), challenger());
    p3_uni_stark::verify(&config, &NoteAir::default(), &proof, &pv)
        .map_err(|e| Error::Verify(format!("{e:?}")))
}
