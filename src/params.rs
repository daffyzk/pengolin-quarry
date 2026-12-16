//! Every tunable parameter of the scheme, in one place.
//!
//! Change values here (or build a [`Params`] by hand) so runs stay reproducible.

/// Plonky3 commit the project is pinned to. Includes PR #2368 (hiding-mode deadlock fix).
pub const PLONKY3_REV: &str = "0d803737b681774186cd283b1fd2d8e493655c82";

/// Domain-separation tag placed in lane 8 of the key-derivation permutation input.
pub const DOMAIN_TAG_KEY: u32 = 0x0053_4B31; // "SK1"
/// Domain-separation tag for the message-digest sponge (capacity lane 0).
pub const DOMAIN_TAG_MSG: u32 = 0x004D_5347; // "MSG"

/// Domain-separation tags for the private note (capacity lane of each permutation).
pub const DOMAIN_TAG_NOTE_CM: u32 = 0x004E_434D; // "NCM"
pub const DOMAIN_TAG_NOTE_NF: u32 = 0x004E_4E46; // "NNF"

/// Depth of the note Merkle tree: 2^8 = 256 notes.
pub const NOTE_TREE_DEPTH: usize = 8;

/// Field elements of salt per Merkle leaf in the hiding MMCS (4 x 31 bits = 124 bits).
pub const SALT_ELEMS: usize = 4;

/// Maximum constraint degree of the preimage AIR (Poseidon2 S-box `x^3`, no extra registers).
pub const CONSTRAINT_DEGREE: usize = 3;

/// Points the trace is opened at: zeta only, because the AIR reads no next row.
pub const OPENING_POINTS: usize = 1;

fn log2_ceil(n: usize) -> usize {
    n.next_power_of_two().trailing_zeros() as usize
}

/// Runtime parameters for one proof configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// log2 of the FRI blowup factor (rate = 2^-log_blowup).
    pub log_blowup: usize,
    /// Number of FRI query rounds.
    pub num_queries: usize,
    /// Grinding bits before sampling query indices.
    pub query_pow_bits: usize,
    /// Grinding bits before the batching challenge.
    pub batch_pow_bits: usize,
    /// Grinding bits before each folding challenge.
    pub commit_pow_bits: usize,
    /// log2 of the FRI final polynomial length.
    pub log_final_poly_len: usize,
    /// Random codewords mixed into the FRI batch (hiding mode only).
    /// `None` means "the extension degree", the minimum the PCS accepts.
    pub num_random_codewords: Option<usize>,
    /// log2 of the trace height. `None` means "the smallest height the hiding
    /// PCS accepts for these parameters" (see [`Params::min_log_height`]).
    pub log_trace_height: Option<usize>,
}

impl Params {
    /// Defaults: rate 1/4, 42 queries, 16 bits of query grinding.
    ///
    /// Conjectured (ethSTARK-style) security is about `log_blowup * num_queries + query_pow_bits`
    /// = 2 * 42 + 16 = 100 bits, capped by the 124-bit degree-4 challenge field.
    pub const DEFAULT: Self = Self {
        log_blowup: 2,
        num_queries: 42,
        query_pow_bits: 16,
        batch_pow_bits: 0,
        commit_pow_bits: 0,
        log_final_poly_len: 0,
        num_random_codewords: None,
        log_trace_height: None,
    };

    /// Conjectured security in bits from the simple ethSTARK formula.
    pub const fn conjectured_bits(&self) -> usize {
        self.log_blowup * self.num_queries + self.query_pow_bits
    }

    /// Smallest log trace height that passes the hiding PCS's own budget check
    /// `N >= 2 * (num_queries + ext_degree * opening_points)` with one opening point
    /// (the preimage AIR reads no next row, so the trace is opened at zeta only).
    pub fn library_min_log_height(&self, ext_degree: usize) -> usize {
        self.library_min_log_height_for(ext_degree, OPENING_POINTS)
    }

    /// As [`Self::library_min_log_height`], for an AIR opened at `points` points.
    pub fn library_min_log_height_for(&self, ext_degree: usize, points: usize) -> usize {
        log2_ceil(2 * (self.num_queries + ext_degree * points))
    }

    /// Smallest log trace height meeting the Haböck–Kindi bound
    /// `2 d (e n_DEEP + n_FRI) + n_FRI <= h`, with `h = N` (the hiding PCS adds `N`
    /// random rows) and `d` = [`CONSTRAINT_DEGREE`], taken conservatively as the full
    /// constraint degree.
    pub fn hk_min_log_height(&self, ext_degree: usize) -> usize {
        self.hk_min_log_height_for(ext_degree, OPENING_POINTS)
    }

    /// As [`Self::hk_min_log_height`], for an AIR opened at `points` points.
    pub fn hk_min_log_height_for(&self, ext_degree: usize, points: usize) -> usize {
        let q = self.num_queries;
        log2_ceil(2 * CONSTRAINT_DEGREE * (ext_degree * points + q) + q)
    }

    /// Default trace height: the stricter of the library check and the Haböck–Kindi bound.
    /// At the defaults that is 2^9 = 512 rows (the library alone would allow 128).
    pub fn min_log_height(&self, ext_degree: usize) -> usize {
        self.library_min_log_height(ext_degree)
            .max(self.hk_min_log_height(ext_degree))
    }

    /// The trace height to use for a given extension degree.
    pub fn log_height(&self, ext_degree: usize) -> usize {
        self.log_trace_height
            .unwrap_or_else(|| self.min_log_height(ext_degree))
    }

    pub fn random_codewords(&self, ext_degree: usize) -> usize {
        self.num_random_codewords.unwrap_or(ext_degree)
    }
}

impl Default for Params {
    fn default() -> Self {
        Self::DEFAULT
    }
}
