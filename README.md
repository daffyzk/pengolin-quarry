# pengolin-quarry

A hash-based post-quantum signature built on [Plonky3](https://github.com/Plonky3/Plonky3).
A signature is a zero-knowledge STARK proof of the statement "I know `sk` such that
`Poseidon2(sk) = pk`", with the message bound in through Fiat–Shamir. The only cryptographic
assumption is the hash function: no elliptic curves, no lattices.

> **Research code. Not production cryptography.** Do not protect anything real with it.
> The zero-knowledge property rests on Plonky3's hiding mode, which has no written proof yet.

## Quick start

```sh
cargo build --release --bin pqsig
alias pqsig=$PWD/target/release/pqsig

pqsig keygen alice                                # alice.sk (secret, mode 600) + alice.pk
pqsig sign alice.sk "hello world" -o hello.sig
pqsig verify alice.pk "hello world" hello.sig     # VALID   (exit 0)
pqsig verify alice.pk "hello world!" hello.sig    # INVALID (exit 1)

pqsig sign alice.sk -f doc.txt -o doc.sig         # sign a file
pqsig verify alice.pk -f doc.txt doc.sig
```

- Keys are 64 hex characters (8 KoalaBear field elements).
- Signatures are about 110 KB and take about 70 ms to produce.
- Signing is randomized: two signatures of the same message differ, and both verify.
- Keys and signing randomness come from the OS RNG.

## As a library

```rust
use rand::{SeedableRng, rngs::{StdRng, SysRng}};
let mut rng = StdRng::try_from_rng(&mut SysRng).unwrap();
let (sk, pk) = pengolin_quarry::keygen(&mut rng);
let sig = pengolin_quarry::sign(&sk, &pk, b"hello", &mut rng);
assert!(pengolin_quarry::verify(&pk, b"hello", &sig));
```

To use other configurations (non-hiding, degree-8 challenge field, custom parameters), call
`sign_with::<Mode, _>` and `verify_with::<Mode>`.

## How it works

- **Keys.** `sk` is 8 random KoalaBear elements. `pk` is the first 8 outputs of
  `Poseidon2([sk, DOMAIN_TAG, 0, …])`, using Plonky3's width-16 constants.
- **Statement.** The public values are `pk ‖ msg_digest`. Row 0 of the trace is the key
  permutation, checked by `p3-poseidon2-air`. Boundary constraints pin its tag lane, its zero
  lanes and its first 8 outputs. The other rows are valid permutations of the zero state.
- **Message binding.** `msg_digest` is a Poseidon2 sponge over the message bytes, computed
  outside the AIR. Plonky3's `uni-stark` takes in all public values before drawing the first
  challenge, and a test checks that the message moves that challenge.
- **Zero knowledge.** `HidingFriPcs` adds `N` random rows to the trace and random codewords to
  the FRI batch, and masks the quotient chunks. `MerkleTreeHidingMmcs` salts every leaf with 4
  field elements.

## Parameters (`src/params.rs`)

| Item | Default |
|---|---|
| Field | KoalaBear (31-bit), degree-4 extension for challenges |
| Hash | Poseidon2 width 16 (statement, Merkle tree, transcript) |
| FRI | rate 1/4, 42 queries, 16 bits of query grinding (about 100 bits, conjectured) |
| Trace | 512 rows |
| Plonky3 | git rev `0d803737`, which includes the hiding-mode deadlock fix (#2368) |

Why 512 rows: Plonky3's own hiding check would accept 128. The Haböck–Kindi bound
`2·d·(e·n_DEEP + n_FRI) + n_FRI ≤ N` needs 512 for this AIR. We use the stricter of the two
until it is settled which bound applies.

## Leakage results

A separate experiment attacked proofs with linear algebra over everything they reveal:

- **Non-hiding proofs give up `sk` immediately.** This works even for large traces, because the
  padding rows are public.
- **Hiding proofs leaked nothing** at any height Plonky3 accepts.

The attack ignores the quotient openings, so this is evidence, not a proof of zero knowledge.

## Development

```sh
cargo test     # 16 tests: round trips, negative cases, Fiat–Shamir binding, AIR vs native Poseidon2
cargo bench    # signature size and sign/verify time per configuration
```

## License

GPL-3.0, see [LICENSE](LICENSE). Plonky3 is MIT/Apache-2.0.
